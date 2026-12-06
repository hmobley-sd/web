import re

import pandas as pd
import pytest

from src import app
from src.heuristics import analyze, annotate_nodes
from src.ingest import IngestConfig, Tracer
from src.threat_intel import ThreatIntel
from tests.test_ingest import ETH, FakeClient, eth, tok

INTEL = ThreatIntel()
BINANCE_14 = "0x28c6c06298d514db089934071355e5743bf21d60"
TORNADO_ROUTER = "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b"
LAZARUS = "0x098b716b8aaf21512996dc57eb0615e2383e2f96"


def addr(n):
    return "0x" + f"{n:040x}"


S, A, B, C, P1, F = (addr(i) for i in (1, 2, 3, 4, 11, 99))


def case_data():
    """Peel chain S->A->B->C peeling to P1 and Binance; A also pays Tornado;
    S, A, B share gas funder F; B also sends to Lazarus; a markup spam token."""
    fund = {x: eth(F, x, ETH // 100, block=1) for x in (S, A, B)}
    s_a = eth(S, A, 100 * ETH)
    a_b, a_p, a_t = eth(A, B, 85 * ETH), eth(A, P1, 9 * ETH), eth(A, TORNADO_ROUTER, 5 * ETH)
    b_c, b_bin, b_laz = eth(B, C, 75 * ETH), eth(B, BINANCE_14, 8 * ETH), eth(B, LAZARUS, 1 * ETH)
    spam = tok(B, C, 10**18, contract=addr(5000), symbol="<script>x</script>", name="evil", decimals=18)
    return {
        S: {"txlist": [fund[S], s_a]},
        A: {"txlist": [fund[A], s_a, a_b, a_p, a_t]},
        B: {"txlist": [fund[B], a_b, b_c, b_bin, b_laz], "tokentx": [spam]},
    }


@pytest.fixture
def trace_dir(tmp_path):
    res = Tracer(FakeClient(case_data()), config=IngestConfig(max_hops=3)).run(S)
    return res.save(tmp_path / "reports" / "trace_test")


@pytest.fixture
def case(trace_dir):
    return app.load_case(trace_dir, INTEL)


# --- helpers ------------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("<script>alert(1)</script>", "scriptalert(1)/script"),
    ('a"b\'c`d\\e&f', "abcdef"),
    (None, ""),
    (float("nan"), ""),
    ("x" * 100, "x" * 79 + "…"),
])
def test_sanitize(raw, expected):
    assert app.sanitize(raw) == expected


def test_aggregate_edges_collapses_parallel_transfers():
    rows = pd.DataFrame([
        {"from": S, "to": A, "asset": "ETH", "value": 1.0, "tx_hash": "0x1", "timestamp": 10, "hop": 1},
        {"from": S, "to": A, "asset": "ETH", "value": 2.0, "tx_hash": "0x2", "timestamp": 20, "hop": 1},
        {"from": S, "to": A, "asset": "USDT", "value": 5.0, "tx_hash": "0x3", "timestamp": 30, "hop": 1},
    ])
    agg = app.aggregate_edges(rows).set_index("asset")
    assert agg.loc["ETH", "value"] == 3.0 and agg.loc["ETH", "count"] == 2
    assert agg.loc["ETH", "tx_hashes"] == ["0x1", "0x2"]
    assert (agg.loc["ETH", "first_ts"], agg.loc["ETH", "last_ts"]) == (10, 20)


# --- lead sheet -----------------------------------------------------------------

def test_lead_sheet_priorities_and_actions(case):
    leads = case["leads"].set_index("address")
    assert list(case["leads"].columns) == app.LEAD_COLUMNS
    assert case["leads"]["priority"].is_monotonic_increasing

    laz = leads.loc[LAZARUS]
    assert laz["priority_label"] == "P1 Critical" and laz["category"] == "ofac_sanctioned"
    assert laz["sanctions_status"].startswith("active (DPRK3")
    assert laz["hop"] == 3 and laz["received"] == "1.00 ETH"

    tc = leads.loc[TORNADO_ROUTER]
    assert tc["priority"] == 1 and "delisted 2025-03-21" in tc["sanctions_status"]

    binance = leads.loc[BINANCE_14]
    assert binance["priority_label"] == "P2 High"
    assert binance["upstream_sender"] == B
    assert f"Upstream sender(s) {B}" in binance["recommended_action"]
    assert binance["le_portal"].startswith("https://www.binance.com")

    assert leads.loc[F, "priority"] == 2  # strong gas funder, outside the trace
    assert "peel_chain:PC1" in leads.loc[A, "heuristic_flags"]
    assert leads.loc[P1, "heuristic_flags"] == "peel_recipient:PC1"
    assert leads.loc[A, "etherscan_url"] == f"https://etherscan.io/address/{A}"


def test_load_case_writes_outputs(case, trace_dir):
    for name in ("lead_sheet.csv", "heuristics.json", "nodes_annotated.csv"):
        assert (trace_dir / name).exists()
    assert case["seed"] == S
    assert pd.read_csv(trace_dir / "lead_sheet.csv").shape[0] == len(case["leads"])


# --- graph ----------------------------------------------------------------------

def _subgraph(case, **kw):
    agg = app.aggregate_edges(case["edges"])
    gas = app.gas_edges(case["findings"])
    return app.select_subgraph(case["nodes"], agg, gas, case["seed"], **kw)


def test_subgraph_filters(case):
    n, e, g = _subgraph(case)
    assert {S, A, B, C, F, LAZARUS, TORNADO_ROUTER, BINANCE_14} <= set(n["address"])
    assert len(g) == 3  # F -> S, A, B gas links

    n1, e1, _ = _subgraph(case, max_hop=1)
    assert set(n1["address"]) == {S, A, F}  # F stays via its gas link to S/A

    _, _, g0 = _subgraph(case, show_gas=False)
    assert g0.empty

    _, e2, _ = _subgraph(case, min_value=50)
    assert set(e2["value"]) == {100.0, 85.0, 75.0}

    n3, _, _ = _subgraph(case, assets=[])
    assert set(n3["address"]) <= {S, F, A, B}  # only gas links remain


def test_focus_keeps_only_paths_to_flagged(case):
    extra = case["nodes"].copy()
    dead = addr(777)
    extra = pd.concat([extra, pd.DataFrame([{
        "address": dead, "hop": 2, "category": "unattributed", "expanded": False,
        "path_from_seed": f"{S} -> {A} -> {dead}", "heuristic_flags": ""}])])
    agg = pd.concat([app.aggregate_edges(case["edges"]), pd.DataFrame([{
        "from": A, "to": dead, "asset": "ETH", "value": 1.0, "count": 1,
        "first_ts": 1, "last_ts": 1, "tx_hashes": ["0x9"], "hop": 2}])])
    gas = app.gas_edges(case["findings"])
    n, _, _ = app.select_subgraph(extra, agg, gas, S)
    assert dead in set(n["address"])
    for kw in ({"focus_flagged": True}, {"hide_leaves": True}):
        n, _, _ = app.select_subgraph(extra, agg, gas, S, **kw)
        assert dead not in set(n["address"]) and LAZARUS in set(n["address"])


def test_spam_markup_token_dropped_at_ingest(case):
    assert "erc20" not in set(case["edges"]["kind"])


def test_graph_html_colors_and_escaping(case):
    n, e, g = _subgraph(case)
    # Plant a hostile token symbol directly: it must not survive into the HTML.
    e = pd.concat([e, pd.DataFrame([{
        "from": B, "to": C, "asset": "<script>x</script>", "value": 1.0, "count": 1,
        "first_ts": 1, "last_ts": 1, "tx_hashes": ["0x9"], "hop": 3}])], ignore_index=True)
    html = app.build_graph_html(n, e, g, INTEL, case["seed"])
    nodes_js = re.search(r"nodes = new vis\.DataSet\((\[.*?\])\);", html, re.S).group(1)
    assert '"color": {"background": "#d62728"' in nodes_js        # red: Lazarus / Tornado
    assert '"background": "#1f77b4"' in nodes_js                  # blue: Binance
    assert '"background": "#7f7f7f"' in nodes_js                  # gray
    assert '"shape": "star"' in nodes_js and '"shape": "diamond"' in nodes_js
    assert '"dashes": true' in html                               # gas links
    assert "<script>x</script>" not in html                       # spam symbol neutralized
    assert "scriptx/script" in html
    assert 'network.on("doubleClick"' in html
    assert "cdn.jsdelivr.net/npm/vis-network" not in html         # vis-network inlined


def test_list_traces(trace_dir, tmp_path):
    (tmp_path / "reports" / "junk").mkdir()
    assert app.list_traces(tmp_path / "reports") == [trace_dir]
    assert app.list_traces(tmp_path / "missing") == []


# --- Streamlit app, headless ------------------------------------------------------

def test_streamlit_app_renders(trace_dir, monkeypatch):
    from streamlit.testing.v1 import AppTest

    monkeypatch.setenv("TRACER_REPORTS_DIR", str(trace_dir.parent))
    at = AppTest.from_file(str(app.ROOT / "src" / "app.py"), default_timeout=60).run()
    assert not at.exception, at.exception
    assert at.title[0].value.startswith("Blockchain Threat Intelligence")
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["🔴 Sanctioned / mixer"] == "2"
    assert metrics["🔵 CEX"] == "1"
    assert metrics["Peel chains"] == "1"
    assert any("Possible sanctions exposure" in e.value for e in at.error)
    assert len(at.tabs) == 4

    at.sidebar.radio[0].set_value("Run new trace").run()
    assert not at.exception
    at.sidebar.text_input[0].set_value("not-an-address")
    at.sidebar.button[0].click().run()
    assert any("valid 0x" in e.value for e in at.sidebar.error)
