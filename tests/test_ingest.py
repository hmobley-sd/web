import pytest
from eth_utils import is_checksum_address

from src import ingest
from src.ingest import (
    VERIFIED_TOKENS, EtherscanClient, EtherscanError, IngestConfig, Tracer,
    classify_token, normalize,
)

ETH = 10**18
USDT = "0xdAC17F958D2ee523a2206206994597C13D831ec7".lower()
TORNADO_ROUTER = "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b"
BINANCE_14 = "0x28c6c06298d514db089934071355e5743bf21d60"


def addr(n: int) -> str:
    return "0x" + f"{n:040x}"


SEED, A, B, C, D, FUNDER = addr(1), addr(2), addr(3), addr(4), addr(5), addr(99)
_counter = iter(range(1, 10**6))


def eth(frm, to, wei, block=None, **kw):
    n = next(_counter)
    return {"hash": f"0x{n:064x}", "blockNumber": str(block or n), "timeStamp": str(1_700_000_000 + n),
            "from": frm, "to": to, "value": str(wei), "isError": "0", **kw}


def tok(frm, to, raw, contract=USDT, symbol="USDT", decimals=6, name="Tether USD", **kw):
    row = eth(frm, to, raw, **kw)
    row.update(contractAddress=contract, tokenSymbol=symbol, tokenName=name, tokenDecimal=str(decimals))
    return row


class FakeClient:
    def __init__(self, data):
        self.data = data
        self.api_calls = 0
        self.fetched = []

    def _get(self, kind, address, **kw):
        self.api_calls += 1
        if kind == "txlist":
            self.fetched.append(address)
        return self.data.get(address, {}).get(kind, [])

    def txlist(self, a, **kw): return self._get("txlist", a, **kw)
    def txlistinternal(self, a, **kw): return self._get("internal", a, **kw)
    def tokentx(self, a, **kw): return self._get("tokentx", a, **kw)


# --- token / filter heuristics ----------------------------------------------

def test_verified_token_addresses_are_checksummed():
    for a in VERIFIED_TOKENS:
        assert is_checksum_address(a), a


@pytest.mark.parametrize("contract,symbol,name,expected", [
    (USDT, "USDT", "Tether USD", (True, None)),
    (addr(500), "USDT", "Tether USD", (False, "impersonated_symbol")),
    (addr(501), "FREE", "Visit uni-claim.com to claim", (False, "bait_text")),
    (addr(502), "$ 500 Reward", "x", (False, "bait_text")),
    (addr(503), "PEPE", "Pepe", (False, None)),
    (addr(504), "<script>x</script>", "x", (False, "bait_text")),
])
def test_classify_token(contract, symbol, name, expected):
    assert classify_token(contract, symbol, name) == expected


@pytest.mark.parametrize("row,kind,reason", [
    (eth(SEED, A, 0), "normal", "zero_value"),
    (eth(SEED, A, ETH, isError="1"), "normal", "failed"),
    (eth(SEED, A, ETH // 10_000), "normal", "dust"),
    (eth(SEED, SEED, ETH), "normal", "self_transfer"),
    (eth(SEED, "", ETH), "normal", "contract_creation"),
    (tok(SEED, A, 500_000), "erc20", "dust"),                                   # 0.5 USDT
    (tok(SEED, A, 10**9, contract=addr(600)), "erc20", "spam_impersonated_symbol"),
    (tok(SEED, A, 10**9, contract=addr(601), symbol="Visit x.com"), "erc20", "spam_bait_text"),
])
def test_normalize_drops(row, kind, reason):
    t, why = normalize(row, kind, IngestConfig())
    assert t is None and why == reason


def test_normalize_scales_token_decimals():
    t, _ = normalize(tok(SEED, A.upper().replace("0X", "0x"), 1_234_560_000), "erc20", IngestConfig())
    assert t.value == pytest.approx(1234.56) and t.asset == "USDT" and t.verified_token
    assert t.to_addr == A  # lowercased


def test_unverified_tokens_optional():
    row = tok(SEED, A, 10**18, contract=addr(700), symbol="PEPE", decimals=18, name="Pepe")
    assert normalize(row, "erc20", IngestConfig())[0].verified_token is False
    assert normalize(row, "erc20", IngestConfig(include_unverified_tokens=False))[1] == "unverified_token"


# --- multi-hop crawl ----------------------------------------------------------

def chain_data():
    """SEED -> A -> B -> C -> D (4 hops), A also -> Tornado, B -> Binance."""
    return {
        SEED: {"txlist": [eth(FUNDER, SEED, ETH // 100, block=1), eth(SEED, A, 10 * ETH)],
               "tokentx": [tok(SEED, A, 0)]},  # zero-value poisoning
        A: {"txlist": [eth(SEED, A, 10 * ETH), eth(A, B, 5 * ETH), eth(A, TORNADO_ROUTER, 1 * ETH)]},
        B: {"txlist": [eth(A, B, 5 * ETH), eth(B, C, 4 * ETH)],
            "tokentx": [tok(B, BINANCE_14, 50_000 * 10**6)]},
        C: {"txlist": [eth(B, C, 4 * ETH), eth(C, D, 3 * ETH)]},
        TORNADO_ROUTER: {"txlist": [eth(TORNADO_ROUTER, addr(1000), ETH)]},
    }


def test_three_hop_crawl_respects_hop_limit_and_terminals():
    client = FakeClient(chain_data())
    res = Tracer(client, config=IngestConfig(max_hops=3)).run(SEED.upper().replace("0X", "0x"))

    # Expanded hop 0..2 only; C (hop 3) is recorded but never fetched, D never seen.
    assert client.fetched == [SEED, A, B]
    nodes = res.nodes.set_index("address")
    assert nodes.loc[C, "hop"] == 3 and nodes.loc[C, "stop_reason"] == "max_hops"
    assert D not in nodes.index

    # Known entities are terminal and flagged with their path.
    assert TORNADO_ROUTER not in client.fetched
    flagged = res.flagged().set_index("address")
    assert flagged.loc[TORNADO_ROUTER, "category"] == "mixer"
    assert flagged.loc[TORNADO_ROUTER, "path_from_seed"] == f"{SEED} -> {A} -> {TORNADO_ROUTER}"
    assert flagged.loc[BINANCE_14, "category"] == "cex"
    assert flagged.loc[BINANCE_14, "hop"] == 3

    # Only forward transfers: SEED->A, A->B, A->Tornado, B->C, B->Binance.
    assert len(res.edges) == 5
    assert res.stats["dropped"]["zero_value"] == 1

    # Gas funder captured from raw data, below the dust threshold.
    assert nodes.loc[SEED, "first_funder"] == FUNDER
    assert nodes.loc[SEED, "first_funding_eth"] == pytest.approx(0.01)


def test_same_transfer_seen_from_both_ends_is_recorded_once():
    shared = eth(SEED, A, ETH)
    data = {SEED: {"txlist": [shared]}, A: {"txlist": [shared, eth(A, B, ETH)]}}
    res = Tracer(FakeClient(data), config=IngestConfig(max_hops=2, direction="both")).run(SEED)
    assert len(res.edges) == 2
    assert res.edges.iloc[0]["hop"] == 1


def test_direction_in_traces_sources():
    data = {SEED: {"txlist": [eth(A, SEED, ETH), eth(SEED, B, ETH)]}}
    res = Tracer(FakeClient(data), config=IngestConfig(max_hops=1, direction="in")).run(SEED)
    assert set(res.nodes["address"]) == {SEED, A}


def test_branch_cap_expands_largest_counterparties():
    kids = [addr(100 + i) for i in range(5)]
    data = {SEED: {"txlist": [eth(SEED, k, (i + 1) * ETH) for i, k in enumerate(kids)]}}
    client = FakeClient(data)
    res = Tracer(client, config=IngestConfig(max_hops=2, max_branch=2)).run(SEED)
    assert client.fetched == [SEED, kids[4], kids[3]]
    capped = res.nodes[res.nodes["stop_reason"] == "branch_cap"]["address"]
    assert set(capped) == set(kids[:3])


def test_high_activity_address_is_not_followed():
    busy = [eth(A, addr(200 + i), ETH) for i in range(5)]
    data = {SEED: {"txlist": [eth(SEED, A, ETH)]}, A: {"txlist": busy}}
    client = FakeClient(data)
    res = Tracer(client, config=IngestConfig(max_hops=3, max_txs_per_address=5)).run(SEED)
    assert client.fetched == [SEED, A]
    assert res.nodes.set_index("address").loc[A, "stop_reason"] == "high_activity"
    assert len(res.edges) == 6  # A's edges still recorded


def test_address_cap():
    data = {SEED: {"txlist": [eth(SEED, A, ETH), eth(SEED, B, ETH)]}}
    client = FakeClient(data)
    res = Tracer(client, config=IngestConfig(max_hops=3, max_addresses=2)).run(SEED)
    assert len(client.fetched) == 2
    assert "address_cap" in set(res.nodes["stop_reason"])


def test_save_writes_outputs(tmp_path):
    res = Tracer(FakeClient(chain_data())).run(SEED)
    out = res.save(tmp_path / "t")
    assert {p.name for p in out.iterdir()} == {"edges.csv", "nodes.csv", "meta.json"}


def test_rejects_bad_seed():
    with pytest.raises(ValueError):
        Tracer(FakeClient({})).run("0x123")


# --- Etherscan client -----------------------------------------------------------

class FakeResp:
    def __init__(self, body): self.body = body
    def raise_for_status(self): pass
    def json(self): return self.body


class FakeSession:
    def __init__(self, bodies): self.bodies, self.calls = list(bodies), []
    def get(self, url, params, timeout):
        self.calls.append(params)
        return FakeResp(self.bodies.pop(0))


@pytest.fixture
def no_sleep(monkeypatch):
    slept = []
    monkeypatch.setattr(ingest.time, "sleep", slept.append)
    return slept


def test_client_handles_empty_and_retries_rate_limit(no_sleep):
    s = FakeSession([
        {"status": "0", "message": "No transactions found", "result": []},
        {"status": "0", "message": "NOTOK", "result": "Max rate limit reached"},
        {"status": "1", "message": "OK", "result": [{"hash": "0x1"}]},
    ])
    c = EtherscanClient("k", session=s, sleep_seconds=0.25)
    assert c.txlist(A) == []
    assert c.tokentx(A) == [{"hash": "0x1"}]
    assert c.api_calls == 3
    assert s.calls[0]["chainid"] == 1 and s.calls[0]["action"] == "txlist"
    assert s.calls[0]["apikey"] == "k"
    assert any(x >= 2 for x in no_sleep)  # backoff after the rate limit
    assert any(0 < x <= 0.25 for x in no_sleep)  # throttle between requests


def test_client_raises_on_invalid_key(no_sleep):
    s = FakeSession([{"status": "0", "message": "NOTOK", "result": "Invalid API Key"}])
    with pytest.raises(EtherscanError, match="Invalid API Key"):
        EtherscanClient("bad", session=s).txlist(A)


def test_client_requires_key():
    with pytest.raises(EtherscanError):
        EtherscanClient("")


def test_client_cache(tmp_path, no_sleep):
    s = FakeSession([{"status": "1", "message": "OK", "result": [{"hash": "0x1"}]}])
    c = EtherscanClient("k", session=s, cache_dir=tmp_path)
    assert c.txlist(A) == c.txlist(A) == [{"hash": "0x1"}]
    assert c.api_calls == 1
