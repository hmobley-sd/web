"""Behavioral attribution heuristics over a trace produced by ``src.ingest``.

Three checks:

* **Peel chains**: an address receives a large amount, sends a small "peel"
  to a side address (often a CEX deposit), and forwards the bulk to a fresh
  address that does the same. Detected per asset.
* **Common gas funders**: several suspect wallets whose first incoming ETH
  (what paid for their gas) came from the same address. Strong evidence of
  common control when that funder is not a shared service.
* **Risky funding**: a wallet whose gas came straight from a mixer, bridge or
  sanctioned address.

These are leads, not proof. Each finding states the evidence (tx hashes,
amounts, ratios) so an investigator can verify it on-chain.

Usage::

    python -m src.heuristics reports/trace_0x1234abcd_20261204T000000Z
"""
from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from src.threat_intel import UNATTRIBUTED, ThreatIntel

RISKY_FUNDER_CATEGORIES = {"ofac_sanctioned", "mixer", "bridge"}


def _clean(v: Any) -> Any:
    """NaN (from CSV round-trips) -> None."""
    return None if isinstance(v, float) and math.isnan(v) else v


def _iso(ts: Any) -> str | None:
    ts = _clean(ts)
    return None if ts is None else datetime.fromtimestamp(int(ts), timezone.utc).isoformat()


# --------------------------------------------------------------------------
# Peel chains
# --------------------------------------------------------------------------


@dataclass
class PeelConfig:
    min_steps: int = 2            # a 3-hop crawl can show at most 3 consecutive steps
    max_outputs: int = 4          # change + up to 3 peels per step
    max_peel_ratio: float = 0.30  # peels together are at most 30% of what came in
    min_change_ratio: float = 0.50
    conservation_tol: float = 0.10  # outputs within -10% / +5% of inputs (gas, prior balance)
    conservation_over: float = 0.05


@dataclass
class PeelStep:
    address: str
    received: float
    change_to: str
    change_value: float
    change_tx: str
    peels: list[dict]  # {to, value, tx_hash, category, label}

    @property
    def peeled(self) -> float:
        return sum(p["value"] for p in self.peels)


@dataclass
class PeelChain:
    id: str
    asset: str
    token_address: str | None
    steps: list[PeelStep]
    end_address: str          # where the change went after the last observed step

    @property
    def addresses(self) -> list[str]:
        return [s.address for s in self.steps] + [self.end_address]

    @property
    def peel_recipients(self) -> list[dict]:
        return [p for s in self.steps for p in s.peels]

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "asset": self.asset,
            "token_address": self.token_address,
            "length": len(self.steps),
            "start_value": self.steps[0].received,
            "end_value": self.steps[-1].change_value,
            "total_peeled": sum(s.peeled for s in self.steps),
            "addresses": self.addresses,
            "peels_to_known_entities": [p for p in self.peel_recipients if p["category"] != UNATTRIBUTED],
            "steps": [{**asdict(s), "peeled": s.peeled} for s in self.steps],
        }


def detect_peel_chains(edges: pd.DataFrame, intel: ThreatIntel,
                       cfg: PeelConfig | None = None) -> list[PeelChain]:
    cfg = cfg or PeelConfig()
    if edges.empty:
        return []
    # "from" is a Python keyword, so itertuples() would mangle it.
    df = edges.rename(columns={"from": "src", "to": "dst"})
    df["asset_key"] = df["token_address"].map(_clean).fillna("ETH")

    chains: list[PeelChain] = []
    for asset_key, g in df.groupby("asset_key", sort=True):
        incoming: dict[str, list] = defaultdict(list)
        outgoing: dict[str, list] = defaultdict(list)
        for r in g.itertuples(index=False):
            incoming[r.dst].append(r)
            outgoing[r.src].append(r)

        steps: dict[str, PeelStep] = {}
        for addr, outs in outgoing.items():
            ins = incoming.get(addr)
            if not ins or addr in intel or not (2 <= len(outs) <= cfg.max_outputs):
                continue
            received = sum(r.value for r in ins)
            if received <= 0:
                continue
            outs = sorted(outs, key=lambda r: -r.value)
            change, peels = outs[0], outs[1:]
            out_total = sum(r.value for r in outs)
            if not (1 - cfg.conservation_tol <= out_total / received <= 1 + cfg.conservation_over):
                continue
            if change.value / received < cfg.min_change_ratio:
                continue
            if sum(p.value for p in peels) / received > cfg.max_peel_ratio:
                continue
            if change.timestamp < min(r.timestamp for r in ins):
                continue  # change left before the funds arrived: not a pass-through
            steps[addr] = PeelStep(
                address=addr,
                received=received,
                change_to=change.dst,
                change_value=change.value,
                change_tx=change.tx_hash,
                peels=[{"to": p.dst, "value": p.value, "tx_hash": p.tx_hash,
                        "category": intel.category_of(p.dst),
                        "label": (e.label if (e := intel.lookup(p.dst)) else "")} for p in peels],
            )

        # Link step -> step through the change output and walk maximal chains.
        targets = {s.change_to for s in steps.values()}
        starts = [a for a in steps if a not in targets]
        # Pure cycles have no start; seed them from their earliest member.
        visited_global: set[str] = set()
        for start in sorted(starts) + sorted(steps):
            if start in visited_global:
                continue
            chain, cur, seen = [], start, set()
            while cur in steps and cur not in seen:
                seen.add(cur)
                chain.append(steps[cur])
                cur = steps[cur].change_to
            visited_global |= seen
            if len(chain) >= cfg.min_steps:
                first = g.iloc[0]
                chains.append(PeelChain(
                    id="",
                    asset=str(first["asset"]),
                    token_address=None if asset_key == "ETH" else asset_key,
                    steps=chain,
                    end_address=chain[-1].change_to,
                ))

    chains.sort(key=lambda c: (-len(c.steps), -c.steps[0].received))
    for i, c in enumerate(chains, 1):
        c.id = f"PC{i}"
    return chains


# --------------------------------------------------------------------------
# Gas funding
# --------------------------------------------------------------------------


@dataclass
class FunderCluster:
    id: str
    funder: str
    funder_category: str
    funder_label: str
    funder_in_trace: bool
    strength: str               # strong | weak_shared_service
    funded: list[dict] = field(default_factory=list)  # {address, at, eth, tx}

    def to_dict(self) -> dict:
        times = [f["timestamp"] for f in self.funded if f["timestamp"] is not None]
        span = (max(times) - min(times)) / 3600 if times else None
        return {**asdict(self), "size": len(self.funded),
                "funding_window_hours": None if span is None else round(span, 2)}


def detect_common_funders(nodes: pd.DataFrame, intel: ThreatIntel,
                          min_cluster: int = 2) -> list[FunderCluster]:
    """Group expanded, unattributed wallets by the address that first funded them."""
    if nodes.empty or "first_funder" not in nodes:
        return []
    suspects = nodes[(nodes["expanded"]) & (nodes["category"] == UNATTRIBUTED)]
    in_trace = set(nodes["address"])
    clusters = []
    for funder, g in suspects.groupby(suspects["first_funder"].map(_clean).dropna()):
        if len(g) < min_cluster:
            continue
        ent = intel.lookup(funder)
        clusters.append(FunderCluster(
            id="",
            funder=funder,
            funder_category=ent.category if ent else UNATTRIBUTED,
            funder_label=ent.label if ent else "",
            funder_in_trace=funder in in_trace,
            # A CEX hot wallet or mixer funds thousands of unrelated users, so a
            # shared funder there says little about common control.
            strength="weak_shared_service" if ent else "strong",
            funded=[{
                "address": r.address,
                "timestamp": _clean(r.first_funded_at),
                "funded_at": _iso(r.first_funded_at),
                "eth": _clean(r.first_funding_eth),
                "tx_hash": _clean(r.first_funding_tx),
            } for r in g.sort_values("first_funded_at").itertuples(index=False)],
        ))
    clusters.sort(key=lambda c: (c.strength != "strong", -len(c.funded), c.funder))
    for i, c in enumerate(clusters, 1):
        c.id = f"GF{i}"
    return clusters


def detect_risky_funding(nodes: pd.DataFrame, intel: ThreatIntel) -> list[dict]:
    """Wallets whose gas came directly from a mixer, bridge or sanctioned address."""
    out = []
    if nodes.empty or "first_funder" not in nodes:
        return out
    for r in nodes[nodes["expanded"]].itertuples(index=False):
        funder = _clean(r.first_funder)
        ent = intel.lookup(funder) if funder else None
        if ent and ent.category in RISKY_FUNDER_CATEGORIES:
            out.append({
                "address": r.address,
                "funder": funder,
                "funder_category": ent.category,
                "funder_label": ent.label,
                "funded_at": _iso(r.first_funded_at),
                "eth": _clean(r.first_funding_eth),
                "tx_hash": _clean(r.first_funding_tx),
            })
    return out


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------


@dataclass
class Findings:
    peel_chains: list[PeelChain]
    funder_clusters: list[FunderCluster]
    risky_funding: list[dict]

    def to_dict(self) -> dict:
        return {
            "summary": {
                "peel_chains": len(self.peel_chains),
                "funder_clusters": len(self.funder_clusters),
                "strong_funder_clusters": sum(c.strength == "strong" for c in self.funder_clusters),
                "risky_funding": len(self.risky_funding),
            },
            "peel_chains": [c.to_dict() for c in self.peel_chains],
            "funder_clusters": [c.to_dict() for c in self.funder_clusters],
            "risky_funding": self.risky_funding,
        }

    def flags_by_address(self) -> dict[str, list[str]]:
        flags: dict[str, list[str]] = defaultdict(list)
        for c in self.peel_chains:
            for s in c.steps:
                flags[s.address].append(f"peel_chain:{c.id}")
            flags[c.end_address].append(f"peel_chain_end:{c.id}")
            for p in c.peel_recipients:
                flags[p["to"]].append(f"peel_recipient:{c.id}")
        for c in self.funder_clusters:
            flags[c.funder].append(f"gas_funder:{c.id}")
            for f in c.funded:
                flags[f["address"]].append(f"common_funder:{c.id}")
        for r in self.risky_funding:
            flags[r["address"]].append(f"funded_by_{r['funder_category']}")
        return {a: list(dict.fromkeys(v)) for a, v in flags.items()}


def analyze(edges: pd.DataFrame, nodes: pd.DataFrame, intel: ThreatIntel | None = None,
            peel_cfg: PeelConfig | None = None, min_cluster: int = 2) -> Findings:
    intel = intel or ThreatIntel()
    return Findings(
        peel_chains=detect_peel_chains(edges, intel, peel_cfg),
        funder_clusters=detect_common_funders(nodes, intel, min_cluster),
        risky_funding=detect_risky_funding(nodes, intel),
    )


def annotate_nodes(nodes: pd.DataFrame, findings: Findings) -> pd.DataFrame:
    """Add a ``heuristic_flags`` column (``;``-separated). Funders and peel
    recipients outside the trace are appended as extra rows (``hop`` = NaN)."""
    flags = findings.flags_by_address()
    out = nodes.copy()
    extra = [a for a in flags if a not in set(out["address"])]
    if extra:
        intel = ThreatIntel()
        out = pd.concat([out, pd.DataFrame({
            "address": extra,
            "category": [intel.category_of(a) for a in extra],
            "label": [(e.label if (e := intel.lookup(a)) else "") for a in extra],
            "expanded": False,
            "stop_reason": "outside_trace",
        })], ignore_index=True)
    out["heuristic_flags"] = out["address"].map(lambda a: ";".join(flags.get(a, [])))
    return out


def load_trace(trace_dir: str | Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    d = Path(trace_dir)
    # value_raw is a wei/base-unit integer that overflows int64; keep it as text.
    edges = pd.read_csv(d / "edges.csv", dtype={"value_raw": str, "token_address": str, "tx_hash": str})
    return edges, pd.read_csv(d / "nodes.csv")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Run attribution heuristics on a saved trace")
    p.add_argument("trace_dir", type=Path)
    p.add_argument("--min-peel-steps", type=int, default=PeelConfig.min_steps)
    p.add_argument("--max-peel-ratio", type=float, default=PeelConfig.max_peel_ratio)
    p.add_argument("--min-cluster", type=int, default=2)
    a = p.parse_args(argv)

    edges, nodes = load_trace(a.trace_dir)
    findings = analyze(edges, nodes,
                       peel_cfg=PeelConfig(min_steps=a.min_peel_steps, max_peel_ratio=a.max_peel_ratio),
                       min_cluster=a.min_cluster)
    (a.trace_dir / "heuristics.json").write_text(json.dumps(findings.to_dict(), indent=2, default=str))
    annotate_nodes(nodes, findings).to_csv(a.trace_dir / "nodes_annotated.csv", index=False)

    for c in findings.peel_chains:
        d = c.to_dict()
        print(f"[{c.id}] Peel chain, {d['length']} steps, {c.asset}: "
              f"{d['start_value']:.4f} -> {d['end_value']:.4f}, peeled {d['total_peeled']:.4f}")
        for p_ in d["peels_to_known_entities"]:
            print(f"      peel {p_['value']:.4f} -> {p_['label']} ({p_['category']})")
    for c in findings.funder_clusters:
        print(f"[{c.id}] {c.strength}: {c.funder} {c.funder_label or ''} funded gas for {len(c.funded)} wallets")
    for r in findings.risky_funding:
        print(f"[RISK] {r['address']} gas funded by {r['funder_label']} ({r['funder_category']})")
    if not (findings.peel_chains or findings.funder_clusters or findings.risky_funding):
        print("No heuristic findings.")
    print(f"\nWrote {a.trace_dir / 'heuristics.json'} and nodes_annotated.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
