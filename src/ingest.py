"""Multi-hop Etherscan ingestion.

Starting from a seed address, breadth-first crawl up to ``max_hops`` hops,
pulling three transfer types per address from the Etherscan V2 API:

* ``txlist``          normal ETH transactions
* ``txlistinternal``  internal ETH transfers (contract -> address)
* ``tokentx``         ERC-20 Transfer events

Zero-value, failed, dust, and spam-token transfers are filtered out. Addresses
in ``data/threat_intel.json`` (mixers, bridges, CEX wallets, sanctioned
actors) are terminal: we record the edge into them but never expand them,
because a CEX hot wallet has millions of unrelated counterparties.

Usage::

    python -m src.ingest 0xSEED --hops 3 --direction out
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Callable, Iterable, Literal

import pandas as pd
import requests

from src.threat_intel import UNATTRIBUTED, ThreatIntel

log = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent.parent
ETHERSCAN_V2_URL = "https://api.etherscan.io/v2/api"
ETHERSCAN_MAX_WINDOW = 10_000  # page * offset may not exceed this

Direction = Literal["out", "in", "both"]

# --------------------------------------------------------------------------
# Token allowlist + spam heuristics
# --------------------------------------------------------------------------

# Verified mainnet tokens and the amount below which a transfer is dust.
VERIFIED_TOKENS: dict[str, dict[str, Any]] = {
    "0xdAC17F958D2ee523a2206206994597C13D831ec7": {"symbol": "USDT", "dust": 1.0},
    "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48": {"symbol": "USDC", "dust": 1.0},
    "0x6B175474E89094C44Da98b954EedeAC495271d0F": {"symbol": "DAI", "dust": 1.0},
    "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2": {"symbol": "WETH", "dust": 0.001},
    "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599": {"symbol": "WBTC", "dust": 0.00005},
    "0xEB4C2781e4ebA804CE9a9803C67d0893436bB27D": {"symbol": "renBTC", "dust": 0.00005},
}
_VERIFIED_BY_ADDR = {a.lower(): v for a, v in VERIFIED_TOKENS.items()}
# Symbols that scammers clone for address-poisoning / fake-transfer spam.
_IMPERSONATED_SYMBOLS = {v["symbol"].upper() for v in VERIFIED_TOKENS.values()} | {"ETH"}

_SPAM_TEXT = re.compile(
    r"(https?://|www\.|t\.me/|\.(com|io|org|net|xyz|app|site|top|finance|gift|vip|cc|me|pro)\b"
    r"|visit|claim|reward|airdrop|voucher|bonus|redeem|\$\s?\d|[<>{}])",
    re.IGNORECASE,
)


def classify_token(contract: str, symbol: str, name: str) -> tuple[bool, str | None]:
    """Return ``(verified, spam_reason)`` for an ERC-20 contract."""
    if contract.lower() in _VERIFIED_BY_ADDR:
        return True, None
    sym = (symbol or "").strip()
    if sym.upper() in _IMPERSONATED_SYMBOLS:
        return False, "impersonated_symbol"
    if _SPAM_TEXT.search(sym) or _SPAM_TEXT.search(name or ""):
        return False, "bait_text"
    return False, None


# --------------------------------------------------------------------------
# Etherscan client
# --------------------------------------------------------------------------


class EtherscanError(RuntimeError):
    pass


class EtherscanClient:
    """Thin Etherscan V2 client with rate limiting, retries and a disk cache."""

    def __init__(
        self,
        api_key: str,
        *,
        chain_id: int = 1,
        base_url: str = ETHERSCAN_V2_URL,
        sleep_seconds: float = 0.25,
        max_retries: int = 4,
        cache_dir: str | Path | None = None,
        session: requests.Session | None = None,
        timeout: float = 30.0,
    ):
        if not api_key:
            raise EtherscanError("ETHERSCAN_API_KEY is not set (see .env.example)")
        self.api_key = api_key
        self.chain_id = chain_id
        self.base_url = base_url
        self.sleep_seconds = sleep_seconds
        self.max_retries = max_retries
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.session = session or requests.Session()
        self.timeout = timeout
        self.api_calls = 0
        self._last_request = 0.0

    # -- public endpoints ---------------------------------------------------

    def txlist(self, address: str, **kw) -> list[dict]:
        return self._account("txlist", address, **kw)

    def txlistinternal(self, address: str, **kw) -> list[dict]:
        return self._account("txlistinternal", address, **kw)

    def tokentx(self, address: str, **kw) -> list[dict]:
        return self._account("tokentx", address, **kw)

    # -- internals ------------------------------------------------------------

    def _account(
        self,
        action: str,
        address: str,
        *,
        start_block: int = 0,
        end_block: int = 99_999_999,
        limit: int = 1000,
    ) -> list[dict]:
        params = {
            "chainid": self.chain_id,
            "module": "account",
            "action": action,
            "address": address.lower(),
            "startblock": start_block,
            "endblock": end_block,
            "page": 1,
            "offset": min(limit, ETHERSCAN_MAX_WINDOW),
            "sort": "asc",
        }
        cached = self._cache_get(params)
        if cached is not None:
            return cached
        result = self._request(params)
        self._cache_put(params, result)
        return result

    def _throttle(self) -> None:
        wait = self.sleep_seconds - (time.monotonic() - self._last_request)
        if wait > 0:
            time.sleep(wait)
        self._last_request = time.monotonic()

    def _request(self, params: dict) -> list[dict]:
        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            if attempt:
                backoff = min(2 ** attempt, 30)
                log.warning("Retrying %s (%s) in %ss: %s",
                            params["action"], params["address"], backoff, last_err)
                time.sleep(backoff)
            self._throttle()
            self.api_calls += 1
            try:
                resp = self.session.get(
                    self.base_url, params={**params, "apikey": self.api_key}, timeout=self.timeout
                )
                resp.raise_for_status()
                body = resp.json()
            except (requests.RequestException, ValueError) as exc:
                last_err = exc
                continue

            result = body.get("result")
            if body.get("status") == "1" and isinstance(result, list):
                return result
            message = str(body.get("message", ""))
            if isinstance(result, list) and message.startswith("No transactions found"):
                return []
            text = f"{message}: {result}"
            if "rate limit" in text.lower():
                last_err = EtherscanError(text)
                continue
            # Invalid key, bad address, deprecated endpoint, etc: not retryable.
            raise EtherscanError(text)
        raise EtherscanError(f"Giving up after {self.max_retries + 1} attempts: {last_err}")

    def _cache_path(self, params: dict) -> Path | None:
        if not self.cache_dir:
            return None
        key = json.dumps(params, sort_keys=True)
        digest = hashlib.sha256(key.encode()).hexdigest()[:24]
        return self.cache_dir / f"{params['action']}_{params['address']}_{digest}.json"

    def _cache_get(self, params: dict) -> list[dict] | None:
        path = self._cache_path(params)
        if path and path.exists():
            return json.loads(path.read_text())
        return None

    def _cache_put(self, params: dict, result: list[dict]) -> None:
        path = self._cache_path(params)
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(result))


# --------------------------------------------------------------------------
# Normalization + filtering
# --------------------------------------------------------------------------


@dataclass
class IngestConfig:
    max_hops: int = 3
    direction: Direction = "out"
    min_eth: float = 0.001                 # ETH / internal-ETH dust threshold
    include_unverified_tokens: bool = True  # keep non-spam tokens not on the allowlist
    max_branch: int = 25                    # counterparties expanded per address
    max_addresses: int = 200                # total addresses expanded (bounds API calls)
    max_txs_per_address: int = 1000         # a full page => high-activity service, stop
    start_block: int = 0
    end_block: int = 99_999_999


@dataclass
class Transfer:
    kind: str            # normal | internal | erc20
    tx_hash: str
    block: int
    timestamp: int
    from_addr: str
    to_addr: str
    asset: str
    token_address: str | None
    decimals: int
    value_raw: str
    value: float
    verified_token: bool
    sub_id: str = ""     # traceId / logIndex: disambiguates several transfers in one tx

    @property
    def key(self) -> tuple:
        return (self.kind, self.tx_hash, self.from_addr, self.to_addr,
                self.token_address, self.value_raw, self.sub_id)


def _scale(raw: str, decimals: int) -> float | None:
    try:
        return float(Decimal(raw) / (Decimal(10) ** decimals))
    except (InvalidOperation, ValueError):
        return None


def normalize(raw: dict, kind: str, cfg: IngestConfig) -> tuple[Transfer | None, str | None]:
    """Turn an Etherscan row into a Transfer, or return ``(None, drop_reason)``."""
    frm = (raw.get("from") or "").lower()
    to = (raw.get("to") or "").lower()
    if not frm or not to:
        return None, "contract_creation"
    if frm == to:
        return None, "self_transfer"
    if raw.get("isError", "0") == "1" or raw.get("txreceipt_status") == "0":
        return None, "failed"

    value_raw = str(raw.get("value") or "0")
    if value_raw in ("0", ""):
        return None, "zero_value"

    if kind == "erc20":
        contract = (raw.get("contractAddress") or "").lower()
        verified, spam = classify_token(contract, raw.get("tokenSymbol", ""), raw.get("tokenName", ""))
        if spam:
            return None, f"spam_{spam}"
        if not verified and not cfg.include_unverified_tokens:
            return None, "unverified_token"
        try:
            decimals = int(raw.get("tokenDecimal") or 0)
        except ValueError:
            decimals = 0
        value = _scale(value_raw, decimals)
        if value is None:
            return None, "bad_value"
        dust = _VERIFIED_BY_ADDR.get(contract, {}).get("dust")
        if dust is not None and value < dust:
            return None, "dust"
        asset = raw.get("tokenSymbol") or contract[:10]
        token_address, sub_id = contract, str(raw.get("logIndex", ""))
    else:
        decimals, verified = 18, True
        value = _scale(value_raw, 18)
        if value is None:
            return None, "bad_value"
        if value < cfg.min_eth:
            return None, "dust"
        asset, token_address, sub_id = "ETH", None, str(raw.get("traceId", ""))

    return Transfer(
        kind=kind,
        tx_hash=raw.get("hash", ""),
        block=int(raw.get("blockNumber") or 0),
        timestamp=int(raw.get("timeStamp") or 0),
        from_addr=frm,
        to_addr=to,
        asset=asset,
        token_address=token_address,
        decimals=decimals,
        value_raw=value_raw,
        value=value,
        verified_token=verified,
        sub_id=sub_id,
    ), None


def first_funder(address: str, normal: Iterable[dict], internal: Iterable[dict]) -> dict | None:
    """Earliest successful, non-zero incoming ETH transfer: who paid for this wallet's gas.

    Deliberately ignores the dust filter: gas top-ups are often small.
    """
    addr = address.lower()
    best = None
    for kind, rows in (("normal", normal), ("internal", internal)):
        for r in rows:
            if (r.get("to") or "").lower() != addr or r.get("isError", "0") == "1":
                continue
            if str(r.get("value") or "0") == "0":
                continue
            cand = (int(r.get("blockNumber") or 0), int(r.get("timeStamp") or 0), kind, r)
            if best is None or cand[:2] < best[:2]:
                best = cand
    if best is None:
        return None
    _, ts, kind, r = best
    return {
        "first_funder": r["from"].lower(),
        "first_funded_at": ts,
        "first_funding_eth": _scale(str(r["value"]), 18),
        "first_funding_tx": r.get("hash"),
        "first_funding_kind": kind,
    }


# --------------------------------------------------------------------------
# Multi-hop tracer
# --------------------------------------------------------------------------


@dataclass
class Node:
    address: str
    hop: int
    parent: str | None
    expanded: bool = False
    stop_reason: str | None = None
    raw_tx_count: int = 0
    funding: dict = field(default_factory=dict)


@dataclass
class TraceResult:
    seed: str
    config: IngestConfig
    edges: pd.DataFrame
    nodes: pd.DataFrame
    stats: dict

    def flagged(self) -> pd.DataFrame:
        """Nodes that hit the threat-intel DB, with the path from the seed."""
        if self.nodes.empty:
            return self.nodes
        return self.nodes[self.nodes["category"] != UNATTRIBUTED].sort_values("hop")

    def save(self, out_dir: str | Path) -> Path:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        self.edges.to_csv(out / "edges.csv", index=False)
        self.nodes.to_csv(out / "nodes.csv", index=False)
        (out / "meta.json").write_text(json.dumps(
            {"seed": self.seed, "config": asdict(self.config), "stats": self.stats},
            indent=2, default=str,
        ))
        return out


class Tracer:
    def __init__(self, client: EtherscanClient, intel: ThreatIntel | None = None,
                 config: IngestConfig | None = None):
        self.client = client
        self.intel = intel or ThreatIntel()
        self.cfg = config or IngestConfig()

    # -- fetching -----------------------------------------------------------

    def _fetch(self, address: str) -> tuple[list[Transfer], dict, int, bool]:
        kw = dict(start_block=self.cfg.start_block, end_block=self.cfg.end_block,
                  limit=self.cfg.max_txs_per_address)
        normal = self.client.txlist(address, **kw)
        internal = self.client.txlistinternal(address, **kw)
        tokens = self.client.tokentx(address, **kw)

        truncated = any(len(r) >= self.cfg.max_txs_per_address for r in (normal, internal, tokens))
        transfers: list[Transfer] = []
        for kind, rows in (("normal", normal), ("internal", internal), ("erc20", tokens)):
            for row in rows:
                t, reason = normalize(row, kind, self.cfg)
                if t:
                    transfers.append(t)
                else:
                    self._dropped[reason] += 1
        funding = first_funder(address, normal, internal) or {}
        return transfers, funding, len(normal) + len(internal) + len(tokens), truncated

    def _relevant(self, t: Transfer, address: str) -> str | None:
        """Return the counterparty if ``t`` runs in the traced direction."""
        if self.cfg.direction in ("out", "both") and t.from_addr == address:
            return t.to_addr
        if self.cfg.direction in ("in", "both") and t.to_addr == address:
            return t.from_addr
        return None

    @staticmethod
    def _rank(pairs: list[tuple[str, Transfer]]) -> list[str]:
        """Rank counterparties by their largest transfer's share of the biggest
        transfer of that asset. Scale-free across assets; unverified tokens
        don't drive expansion."""
        max_by_asset: dict[str, float] = defaultdict(float)
        for _, t in pairs:
            if t.verified_token:
                k = t.token_address or "ETH"
                max_by_asset[k] = max(max_by_asset[k], t.value)
        score: dict[str, float] = defaultdict(float)
        count: Counter = Counter()
        for cp, t in pairs:
            count[cp] += 1
            if t.verified_token and max_by_asset[t.token_address or "ETH"] > 0:
                share = t.value / max_by_asset[t.token_address or "ETH"]
                score[cp] = max(score[cp], share)
        return sorted(count, key=lambda cp: (-score[cp], -count[cp], cp))

    # -- crawl ----------------------------------------------------------------

    def run(self, seed: str,
            progress: Callable[[int, int, int, str], None] | None = None) -> TraceResult:
        """Crawl from ``seed``. ``progress(hop, expanded, max_addresses, address)``
        is called before each address is fetched."""
        seed = seed.lower()
        if not re.fullmatch(r"0x[0-9a-f]{40}", seed):
            raise ValueError(f"Not an Ethereum address: {seed}")
        self._dropped: Counter = Counter()
        nodes: dict[str, Node] = {seed: Node(seed, 0, None)}
        edges: dict[tuple, tuple[int, Transfer]] = {}
        frontier = [seed]
        expanded = 0

        for hop in range(self.cfg.max_hops):
            next_frontier: list[str] = []
            queued: set[str] = set()
            for addr in frontier:
                node = nodes[addr]
                if expanded >= self.cfg.max_addresses:
                    node.stop_reason = "address_cap"
                    continue
                log.info("hop %d  expanding %s (%d/%d)", hop, addr, expanded + 1, self.cfg.max_addresses)
                if progress:
                    progress(hop, expanded, self.cfg.max_addresses, addr)
                transfers, funding, raw_count, truncated = self._fetch(addr)
                expanded += 1
                node.expanded, node.funding, node.raw_tx_count = True, funding, raw_count
                if truncated:
                    node.stop_reason = "high_activity"

                pairs: list[tuple[str, Transfer]] = []
                for t in transfers:
                    cp = self._relevant(t, addr)
                    if cp is None:
                        continue
                    edges.setdefault(t.key, (hop + 1, t))
                    pairs.append((cp, t))
                    if cp not in nodes:
                        nodes[cp] = Node(cp, hop + 1, addr)

                # A high-activity non-seed address is almost certainly a service
                # (DEX router, unlabeled exchange): record its edges, don't follow them.
                if truncated and addr != seed:
                    continue

                branched = 0
                for cp in self._rank(pairs):
                    child = nodes[cp]
                    if child.hop != hop + 1 or child.expanded or cp in queued:
                        continue  # already reached at an earlier hop, or already queued
                    if cp in self.intel:
                        child.stop_reason = "known_entity"
                    elif hop + 1 >= self.cfg.max_hops:
                        child.stop_reason = "max_hops"
                    elif branched >= self.cfg.max_branch:
                        child.stop_reason = child.stop_reason or "branch_cap"
                    else:
                        child.stop_reason = None
                        next_frontier.append(cp)
                        queued.add(cp)
                        branched += 1
            frontier = next_frontier

        for addr in frontier:  # anything still queued when the hop budget ran out
            nodes[addr].stop_reason = nodes[addr].stop_reason or "max_hops"

        return TraceResult(
            seed=seed,
            config=self.cfg,
            edges=self._edges_frame(edges),
            nodes=self._nodes_frame(nodes),
            stats={
                "addresses_expanded": expanded,
                "addresses_seen": len(nodes),
                "edges": len(edges),
                "api_calls": self.client.api_calls,
                "dropped": dict(self._dropped),
                "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            },
        )

    # -- output -------------------------------------------------------------

    def _tag(self, address: str) -> dict:
        ent = self.intel.lookup(address)
        return {
            "category": ent.category if ent else UNATTRIBUTED,
            "label": ent.label if ent else "",
            "entity": ent.entity if ent else "",
        }

    def _edges_frame(self, edges: dict) -> pd.DataFrame:
        rows = []
        for hop, t in edges.values():
            f, to = self._tag(t.from_addr), self._tag(t.to_addr)
            rows.append({
                "hop": hop,
                "kind": t.kind,
                "tx_hash": t.tx_hash,
                "block": t.block,
                "timestamp": t.timestamp,
                "datetime_utc": datetime.fromtimestamp(t.timestamp, timezone.utc).isoformat(),
                "from": t.from_addr,
                "to": t.to_addr,
                "asset": t.asset,
                "token_address": t.token_address,
                "value": t.value,
                "value_raw": t.value_raw,
                "verified_token": t.verified_token,
                "from_category": f["category"], "from_label": f["label"],
                "to_category": to["category"], "to_label": to["label"],
            })
        cols = ["hop", "kind", "tx_hash", "block", "timestamp", "datetime_utc", "from", "to",
                "asset", "token_address", "value", "value_raw", "verified_token",
                "from_category", "from_label", "to_category", "to_label"]
        df = pd.DataFrame(rows, columns=cols)
        return df.sort_values(["hop", "block", "tx_hash"]).reset_index(drop=True)

    def _nodes_frame(self, nodes: dict[str, Node]) -> pd.DataFrame:
        rows = []
        for n in nodes.values():
            path, cur = [], n.address
            while cur is not None:
                path.append(cur)
                cur = nodes[cur].parent
            rows.append({
                "address": n.address,
                "hop": n.hop,
                **self._tag(n.address),
                "parent": n.parent,
                "path_from_seed": " -> ".join(reversed(path)),
                "expanded": n.expanded,
                "stop_reason": n.stop_reason,
                "raw_tx_count": n.raw_tx_count,
                "first_funder": n.funding.get("first_funder"),
                "first_funded_at": n.funding.get("first_funded_at"),
                "first_funding_eth": n.funding.get("first_funding_eth"),
                "first_funding_tx": n.funding.get("first_funding_tx"),
            })
        return pd.DataFrame(rows).sort_values(["hop", "address"]).reset_index(drop=True)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def client_from_env(cache: bool = True) -> EtherscanClient:
    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env")
    except ImportError:
        pass
    return EtherscanClient(
        os.getenv("ETHERSCAN_API_KEY", ""),
        chain_id=int(os.getenv("ETHERSCAN_CHAIN_ID", "1")),
        base_url=os.getenv("ETHERSCAN_BASE_URL", ETHERSCAN_V2_URL),
        sleep_seconds=float(os.getenv("REQUEST_SLEEP_SECONDS", "0.25")),
        cache_dir=ROOT / "data" / "cache" if cache else None,
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Multi-hop Ethereum fund-flow ingestion")
    p.add_argument("seed", help="seed address (0x...)")
    p.add_argument("--hops", type=int, default=int(os.getenv("MAX_HOPS", "3")))
    p.add_argument("--direction", choices=["out", "in", "both"], default="out",
                   help="out = follow funds forward, in = trace sources")
    p.add_argument("--min-eth", type=float, default=0.001, help="ETH dust threshold")
    p.add_argument("--max-branch", type=int, default=25)
    p.add_argument("--max-addresses", type=int, default=200)
    p.add_argument("--max-txs", type=int, default=1000, help="per-address page size")
    p.add_argument("--start-block", type=int, default=0)
    p.add_argument("--end-block", type=int, default=99_999_999)
    p.add_argument("--verified-tokens-only", action="store_true")
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--out", type=Path, default=None, help="output dir (default reports/trace_<seed>_<ts>)")
    p.add_argument("-v", "--verbose", action="store_true")
    a = p.parse_args(argv)

    logging.basicConfig(level=logging.INFO if a.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(message)s")
    cfg = IngestConfig(
        max_hops=a.hops, direction=a.direction, min_eth=a.min_eth,
        include_unverified_tokens=not a.verified_tokens_only,
        max_branch=a.max_branch, max_addresses=a.max_addresses,
        max_txs_per_address=a.max_txs, start_block=a.start_block, end_block=a.end_block,
    )
    result = Tracer(client_from_env(cache=not a.no_cache), config=cfg).run(a.seed)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = result.save(a.out or ROOT / "reports" / f"trace_{result.seed[:10]}_{ts}")

    s = result.stats
    print(f"Expanded {s['addresses_expanded']} addresses, saw {s['addresses_seen']}, "
          f"{s['edges']} transfers kept ({s['api_calls']} API calls).")
    print(f"Dropped: {s['dropped']}")
    flagged = result.flagged()
    if flagged.empty:
        print("No threat-intel hits.")
    else:
        print(f"\n{len(flagged)} THREAT-INTEL HIT(S):")
        for _, r in flagged.iterrows():
            print(f"  [{r['category'].upper()}] hop {r['hop']}  {r['label']}\n      {r['path_from_seed']}")
    print(f"\nWrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
