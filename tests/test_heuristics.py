import json

import pandas as pd
import pytest

from src import heuristics as h
from src.ingest import IngestConfig, Tracer
from src.threat_intel import ThreatIntel
from tests.test_ingest import ETH, FakeClient, eth, tok

INTEL = ThreatIntel()
BINANCE_14 = "0x28c6c06298d514db089934071355e5743bf21d60"
TORNADO_ROUTER = "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b"
USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"


def addr(n):
    return "0x" + f"{n:040x}"


S, A, B, C, D, P1, P2, P3, F = (addr(i) for i in (1, 2, 3, 4, 5, 11, 12, 13, 99))
_ts = iter(range(1, 10**6))


def edge(frm, to, value, asset="ETH", token=None):
    n = next(_ts)
    return {"hop": 1, "kind": "normal", "tx_hash": f"0x{n:064x}", "block": n, "timestamp": n,
            "from": frm, "to": to, "asset": asset, "token_address": token, "value": value}


def peel_edges():
    """S -100-> A ; A -90-> B, A -9.9-> P1 ; B -80-> C, B -9.8-> Binance ; C -> (end)"""
    return pd.DataFrame([
        edge(S, A, 100.0),
        edge(A, B, 90.0), edge(A, P1, 9.9),
        edge(B, C, 80.0), edge(B, BINANCE_14, 9.8),
    ])


# --- peel chains ----------------------------------------------------------------

def test_detects_peel_chain_and_cex_peel():
    chains = h.detect_peel_chains(peel_edges(), INTEL)
    assert len(chains) == 1
    d = chains[0].to_dict()
    assert d["id"] == "PC1" and d["length"] == 2 and d["asset"] == "ETH"
    assert d["addresses"] == [A, B, C]
    assert d["start_value"] == 100.0 and d["end_value"] == 80.0
    assert d["total_peeled"] == pytest.approx(19.7)
    assert [p["to"] for p in d["peels_to_known_entities"]] == [BINANCE_14]


@pytest.mark.parametrize("rows", [
    # even split: peel ratio 0.5 > 0.3
    [edge(S, A, 100.0), edge(A, B, 50.0), edge(A, P1, 50.0), edge(B, C, 45.0), edge(B, P2, 5.0)],
    # A sends far less than it received (keeps a balance): not a pass-through
    [edge(S, A, 100.0), edge(A, B, 50.0), edge(A, P1, 5.0), edge(B, C, 45.0), edge(B, P2, 4.0)],
    # too many outputs: a fan-out, not a peel
    [edge(S, A, 100.0), edge(A, B, 80.0)] + [edge(A, addr(200 + i), 4.0) for i in range(5)]
    + [edge(B, C, 70.0), edge(B, P2, 9.0)],
])
def test_rejects_non_peel_patterns(rows):
    assert h.detect_peel_chains(pd.DataFrame(rows), INTEL) == []


def test_single_step_needs_lower_min_steps():
    rows = pd.DataFrame([edge(S, A, 100.0), edge(A, B, 90.0), edge(A, P1, 9.0)])
    assert h.detect_peel_chains(rows, INTEL) == []
    assert len(h.detect_peel_chains(rows, INTEL, h.PeelConfig(min_steps=1))) == 1


def test_assets_are_not_mixed():
    rows = pd.DataFrame([
        edge(S, A, 100.0),
        edge(A, B, 90.0, "USDT", USDT), edge(A, P1, 9.0),  # change in USDT, peel in ETH
        edge(B, C, 80.0), edge(B, P2, 9.0),
    ])
    assert h.detect_peel_chains(rows, INTEL) == []


def test_token_chain_reports_token():
    rows = pd.DataFrame([
        edge(S, A, 1000.0, "USDT", USDT),
        edge(A, B, 900.0, "USDT", USDT), edge(A, P1, 99.0, "USDT", USDT),
        edge(B, C, 800.0, "USDT", USDT), edge(B, P2, 99.0, "USDT", USDT),
    ])
    (c,) = h.detect_peel_chains(rows, INTEL)
    assert c.asset == "USDT" and c.token_address == USDT


def test_known_entity_is_never_a_step():
    rows = pd.DataFrame([
        edge(S, BINANCE_14, 100.0), edge(BINANCE_14, B, 90.0), edge(BINANCE_14, P1, 9.0),
        edge(B, C, 80.0), edge(B, P2, 9.0),
    ])
    assert h.detect_peel_chains(rows, INTEL) == []


def test_cycle_terminates():
    # Same-block cycle so both addresses pass the time-ordering check.
    rows = pd.DataFrame([
        edge(A, B, 100.0), edge(A, P1, 5.0),
        edge(B, A, 100.0), edge(B, P2, 5.0),
    ]).assign(timestamp=1)
    (c,) = h.detect_peel_chains(rows, INTEL)
    assert len(c.steps) == 2


def test_change_sent_before_funds_arrive_is_not_a_step():
    rows = pd.DataFrame([
        edge(A, B, 90.0), edge(A, P1, 9.0),   # A spends first...
        edge(S, A, 100.0),                    # ...then receives
        edge(B, C, 80.0), edge(B, P2, 9.0),
    ])
    assert h.detect_peel_chains(rows, INTEL, h.PeelConfig(min_steps=1))[0].steps[0].address == B


# --- gas funders ----------------------------------------------------------------

def node(address, funder=None, at=None, expanded=True, category="unattributed"):
    return {"address": address, "hop": 1, "category": category, "expanded": expanded,
            "first_funder": funder, "first_funded_at": at,
            "first_funding_eth": 0.01 if funder else None,
            "first_funding_tx": "0xabc" if funder else None}


def funder_nodes():
    return pd.DataFrame([
        node(S, F, 1000), node(A, F, 1000 + 3600), node(B, F, 1000 + 7200),
        node(C, BINANCE_14, 50), node(D, BINANCE_14, 60),
        node(P1, addr(77), 1),                          # one-off funder
        node(P2, F, 5, expanded=False),                 # not expanded: no funding data
        node(P3, TORNADO_ROUTER, 9),
    ])


def test_common_funder_clusters():
    clusters = h.detect_common_funders(funder_nodes(), INTEL)
    assert [(c.id, c.funder, c.strength, len(c.funded)) for c in clusters] == [
        ("GF1", F, "strong", 3),
        ("GF2", BINANCE_14, "weak_shared_service", 2),
    ]
    d = clusters[0].to_dict()
    assert d["funding_window_hours"] == 2.0
    assert [f["address"] for f in d["funded"]] == [S, A, B]
    assert clusters[1].funder_label.startswith("Binance")


def test_risky_funding():
    (r,) = h.detect_risky_funding(funder_nodes(), INTEL)
    assert r["address"] == P3 and r["funder_category"] == "mixer"


def test_annotate_nodes_adds_flags_and_outside_rows():
    nodes = funder_nodes()
    f = h.analyze(peel_edges(), nodes, INTEL)
    ann = h.annotate_nodes(nodes, f).set_index("address")
    assert ann.loc[A, "heuristic_flags"] == "peel_chain:PC1;common_funder:GF1"
    assert ann.loc[P3, "heuristic_flags"] == "funded_by_mixer"
    assert ann.loc[F, "heuristic_flags"] == "gas_funder:GF1"
    assert ann.loc[F, "stop_reason"] == "outside_trace"
    assert ann.loc[BINANCE_14, "category"] == "cex"
    assert ann.loc[D, "heuristic_flags"] == "common_funder:GF2"


def test_empty_inputs():
    f = h.analyze(pd.DataFrame(columns=["token_address"]), pd.DataFrame(), INTEL)
    assert f.to_dict()["summary"] == {"peel_chains": 0, "funder_clusters": 0,
                                      "strong_funder_clusters": 0, "risky_funding": 0}


# --- end to end: ingest -> CSV -> heuristics -------------------------------------

def test_end_to_end_from_saved_trace(tmp_path, capsys):
    fund_s, fund_a, fund_b = (eth(F, x, ETH // 100, block=1) for x in (S, A, B))
    s_a = eth(S, A, 100 * ETH)
    a_b, a_p = eth(A, B, 90 * ETH), eth(A, P1, 9 * ETH)
    b_c = eth(B, C, 80 * ETH)
    b_bin = tok(B, BINANCE_14, 0)  # spam-ish zero transfer, filtered
    b_p = eth(B, BINANCE_14, 9 * ETH)
    data = {
        S: {"txlist": [fund_s, s_a]},
        A: {"txlist": [fund_a, s_a, a_b, a_p]},
        B: {"txlist": [fund_b, a_b, b_c, b_p], "tokentx": [b_bin]},
    }
    res = Tracer(FakeClient(data), config=IngestConfig(max_hops=3)).run(S)
    out = res.save(tmp_path / "trace")

    assert h.main([str(out)]) == 0
    report = json.loads((out / "heuristics.json").read_text())
    assert report["summary"]["peel_chains"] == 1
    assert report["peel_chains"][0]["addresses"] == [A, B, C]
    assert report["funder_clusters"][0]["funder"] == F
    assert report["funder_clusters"][0]["size"] == 3
    assert (out / "nodes_annotated.csv").exists()
    stdout = capsys.readouterr().out
    assert "Peel chain, 2 steps" in stdout and "Binance 14" in stdout
