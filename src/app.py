"""Streamlit + PyVis link-analysis dashboard.

    streamlit run src/app.py

Load a saved trace from ``reports/`` or run a new one, explore the
interactive graph, review heuristic findings, and export the investigator
lead sheet as CSV.

Node colors follow ``data/threat_intel.json``:
red = OFAC sanctioned / mixer, orange = bridge, blue = CEX, gray = unattributed.
"""
from __future__ import annotations

import json
import math
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # `streamlit run src/app.py` only adds src/ to the path
    sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402
from pyvis.network import Network  # noqa: E402

from src.heuristics import Findings, analyze, annotate_nodes, load_trace  # noqa: E402
from src.threat_intel import UNATTRIBUTED, ThreatIntel  # noqa: E402

REPORTS_DIR = Path(os.getenv("TRACER_REPORTS_DIR", ROOT / "reports"))
ETHERSCAN_ADDR = "https://etherscan.io/address/"
ETHERSCAN_TX = "https://etherscan.io/tx/"
HEURISTIC_BORDER = "#9467bd"   # purple ring = heuristic flag
SEED_BORDER = "#000000"
GAS_EDGE = "#9467bd"

PRIORITY_LABELS = {1: "P1 Critical", 2: "P2 High", 3: "P3 Medium", 4: "P4 Low"}
CATEGORY_PRIORITY = {"ofac_sanctioned": 1, "mixer": 1, "bridge": 2, "cex": 2}
FLAG_PRIORITY = {
    "funded_by_ofac_sanctioned": 1,
    "funded_by_mixer": 2,
    "funded_by_bridge": 2,
    "gas_funder": 2,
    "peel_recipient": 3,
    "peel_chain": 3,
    "peel_chain_end": 3,
    "common_funder": 3,
}
FLAG_ACTIONS = {
    "peel_chain": "Peel-chain step: follow the change output and check each peel recipient for exchange deposit addresses.",
    "peel_chain_end": "Last observed peel-chain output: re-run the trace with this address as the seed.",
    "peel_recipient": "Peel recipient: probable cash-out or deposit address. Check whether it sweeps to an exchange.",
    "gas_funder": "Shared gas funder: probable controller of the cluster. Trace its own funding source.",
    "common_funder": "Shares a gas funder with other suspects: probable common control.",
    "funded_by_ofac_sanctioned": "Gas funded directly by a sanctioned address: possible sanctions exposure.",
    "funded_by_mixer": "Gas funded directly by a mixer withdrawal: high-risk wallet.",
    "funded_by_bridge": "Gas funded directly from a bridge: pivot to the source chain.",
}

_UNSAFE = re.compile(r"[<>&\"'`\\]")


def sanitize(text, maxlen: int = 80) -> str:
    """Token names and symbols are attacker-controlled. Strip characters that
    could break out of the HTML/JS the graph is embedded in."""
    if text is None or (isinstance(text, float) and math.isnan(text)):
        return ""
    s = _UNSAFE.sub("", str(text)).strip()
    return s if len(s) <= maxlen else s[: maxlen - 1] + "…"


def short(addr: str) -> str:
    return f"{addr[:6]}…{addr[-4:]}"


def _flag_names(flags) -> list[str]:
    if not isinstance(flags, str) or not flags:
        return []
    return [f.split(":")[0] for f in flags.split(";")]


def _fmt_amount(v: float) -> str:
    return f"{v:,.2f}" if abs(v) >= 1 else f"{v:.6g}"


# --------------------------------------------------------------------------
# Data preparation
# --------------------------------------------------------------------------


def aggregate_edges(edges: pd.DataFrame) -> pd.DataFrame:
    """Collapse transfers to one edge per (from, to, asset)."""
    cols = ["from", "to", "asset", "value", "count", "first_ts", "last_ts", "tx_hashes", "hop"]
    if edges.empty:
        return pd.DataFrame(columns=cols)
    g = edges.groupby(["from", "to", "asset"], as_index=False, sort=False).agg(
        value=("value", "sum"),
        count=("tx_hash", "size"),
        first_ts=("timestamp", "min"),
        last_ts=("timestamp", "max"),
        tx_hashes=("tx_hash", lambda s: list(dict.fromkeys(s))),
        hop=("hop", "min"),
    )
    return g[cols]


def gas_edges(findings: Findings) -> pd.DataFrame:
    rows = []
    for c in findings.funder_clusters:
        for f in c.funded:
            rows.append({"from": c.funder, "to": f["address"], "eth": f["eth"],
                         "tx_hash": f["tx_hash"], "cluster": c.id, "strength": c.strength})
    for r in findings.risky_funding:
        rows.append({"from": r["funder"], "to": r["address"], "eth": r["eth"],
                     "tx_hash": r["tx_hash"], "cluster": "", "strength": f"funded_by_{r['funder_category']}"})
    df = pd.DataFrame(rows, columns=["from", "to", "eth", "tx_hash", "cluster", "strength"])
    return df.drop_duplicates(["from", "to"])


def select_subgraph(nodes: pd.DataFrame, agg: pd.DataFrame, gas: pd.DataFrame, seed: str, *,
                    max_hop: int = 99, assets: list[str] | None = None, min_value: float = 0.0,
                    focus_flagged: bool = False, hide_leaves: bool = False,
                    show_gas: bool = True) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Filter the graph. Returns (nodes, transfer_edges, gas_edges)."""
    n = nodes.copy()
    n["flags"] = n["heuristic_flags"].fillna("") if "heuristic_flags" in n else ""
    n["is_flagged"] = (n["category"] != UNATTRIBUTED) | (n["flags"] != "")
    hop = n["hop"]
    keep = n[(hop.isna()) | (hop <= max_hop)]
    if hide_leaves:
        keep = keep[keep["expanded"].astype(bool) | keep["is_flagged"] | (keep["address"] == seed)]
    if focus_flagged:
        on_path: set[str] = {seed}
        for p in keep.loc[keep["is_flagged"], "path_from_seed"].dropna():
            on_path.update(p.split(" -> "))
        flagged_outside = keep.loc[keep["is_flagged"] & keep["hop"].isna(), "address"]
        on_path.update(flagged_outside)
        keep = keep[keep["address"].isin(on_path)]
    kept = set(keep["address"])

    e = agg[agg["from"].isin(kept) & agg["to"].isin(kept)]
    if assets is not None:
        e = e[e["asset"].isin(assets)]
    e = e[e["value"] >= min_value]
    g = gas[gas["from"].isin(kept) & gas["to"].isin(kept)] if show_gas else gas.iloc[0:0]

    connected = set(e["from"]) | set(e["to"]) | set(g["from"]) | set(g["to"]) | {seed}
    return keep[keep["address"].isin(connected)].reset_index(drop=True), e, g


# --------------------------------------------------------------------------
# Graph
# --------------------------------------------------------------------------

_GRAPH_OPTIONS = {
    "physics": {
        "solver": "forceAtlas2Based",
        "forceAtlas2Based": {"gravitationalConstant": -60, "springLength": 120, "avoidOverlap": 0.4},
        "stabilization": {"iterations": 250},
    },
    "interaction": {"hover": True, "navigationButtons": True, "tooltipDelay": 120, "multiselect": True},
    "edges": {"smooth": {"type": "dynamic"}, "arrows": {"to": {"enabled": True, "scaleFactor": 0.6}},
              "font": {"size": 10, "align": "middle", "strokeWidth": 3}},
    "nodes": {"font": {"size": 12, "strokeWidth": 3}},
}

_POST_HTML = """
<style>.vis-tooltip{white-space:pre-line;font-family:monospace;font-size:12px;max-width:520px}</style>
<script>
(function hook(){
  if (typeof network === "undefined" || !network) { return setTimeout(hook, 200); }
  network.on("doubleClick", function (p) {
    if (p.nodes.length && /^0x[0-9a-f]{40}$/.test(p.nodes[0])) {
      window.open("%s" + p.nodes[0], "_blank", "noopener");
    }
  });
})();
</script>
""" % ETHERSCAN_ADDR


def build_graph_html(nodes: pd.DataFrame, edges: pd.DataFrame, gas: pd.DataFrame,
                     intel: ThreatIntel, seed: str, *, height: int = 720,
                     edge_labels: bool | None = None) -> str:
    net = Network(height=f"{height}px", width="100%", directed=True,
                  bgcolor="#ffffff", font_color="#222222", cdn_resources="in_line")
    net.set_options(json.dumps(_GRAPH_OPTIONS))

    for r in nodes.itertuples(index=False):
        addr = r.address
        cat = r.category if isinstance(r.category, str) else UNATTRIBUTED
        color = intel.categories.get(cat, intel.categories[UNATTRIBUTED])["hex"]
        flags = r.flags if isinstance(r.flags, str) else ""
        label = sanitize(r.label, 28) if isinstance(r.label, str) and r.label else short(addr)
        is_seed = addr == seed
        if is_seed:
            label = f"SEED {short(addr)}"
        hop = "outside trace" if pd.isna(r.hop) else int(r.hop)
        title_lines = [
            addr,
            f"{sanitize(r.label) or 'Unattributed'}  [{cat}]",
            f"Hop: {hop}",
        ]
        if flags:
            title_lines.append(f"Flags: {sanitize(flags, 200)}")
        if isinstance(getattr(r, "stop_reason", None), str):
            title_lines.append(f"Not expanded: {r.stop_reason}")
        title_lines.append("Double-click to open on Etherscan")
        net.add_node(
            addr,
            label=label,
            title="\n".join(title_lines),
            shape="star" if is_seed else ("diamond" if flags else "dot"),
            size=30 if is_seed else (22 if cat != UNATTRIBUTED or flags else (14 if r.expanded else 9)),
            color={"background": color,
                   "border": SEED_BORDER if is_seed else (HEURISTIC_BORDER if flags else color),
                   "highlight": {"background": color, "border": "#000000"}},
            borderWidth=4 if (flags or is_seed) else 1,
        )

    if edge_labels is None:
        edge_labels = len(edges) <= 150
    max_by_asset = edges.groupby("asset")["value"].max().to_dict() if not edges.empty else {}
    node_cat = dict(zip(nodes["address"], nodes["category"]))
    # "from" is a Python keyword, so itertuples() would mangle it.
    for r in edges.rename(columns={"from": "src"}).itertuples(index=False):
        asset = sanitize(r.asset, 16)
        share = r.value / max_by_asset[r.asset] if max_by_asset.get(r.asset) else 0
        dst_cat = node_cat.get(r.to, UNATTRIBUTED)
        color = intel.categories[dst_cat]["hex"] if dst_cat != UNATTRIBUTED else "#b0b0b0"
        first = datetime.fromtimestamp(int(r.first_ts), timezone.utc).strftime("%Y-%m-%d %H:%M")
        last = datetime.fromtimestamp(int(r.last_ts), timezone.utc).strftime("%Y-%m-%d %H:%M")
        txs = "\n".join(r.tx_hashes[:5]) + (f"\n… +{len(r.tx_hashes) - 5} more" if len(r.tx_hashes) > 5 else "")
        net.add_edge(
            r.src, r.to,
            title=(f"{_fmt_amount(r.value)} {asset} in {r.count} transfer(s)\n"
                   f"{first} → {last} UTC  (hop {int(r.hop)})\n{txs}"),
            label=f"{_fmt_amount(r.value)} {asset}" if edge_labels else None,
            width=1 + 6 * math.sqrt(share),
            color=color,
        )

    for r in gas.rename(columns={"from": "src"}).itertuples(index=False):
        eth = f"{r.eth:.4g} ETH" if isinstance(r.eth, (int, float)) and not pd.isna(r.eth) else ""
        net.add_edge(
            r.src, r.to,
            title=f"First gas funding {eth}\n{sanitize(r.cluster)} {sanitize(r.strength)}\n{r.tx_hash or ''}",
            label="gas" if edge_labels else None,
            dashes=True, width=1.5, color=GAS_EDGE,
        )

    html = net.generate_html()
    return html.replace("</body>", _POST_HTML + "</body>")


# --------------------------------------------------------------------------
# Lead sheet
# --------------------------------------------------------------------------

LEAD_COLUMNS = [
    "priority", "priority_label", "address", "label", "entity", "category", "threat_level",
    "sanctions_status", "hop", "heuristic_flags", "received", "sent", "transfer_count",
    "first_seen_utc", "last_seen_utc", "sample_tx_hashes", "upstream_sender",
    "path_from_seed", "recommended_action", "le_portal", "etherscan_url",
]


def _sum_by_asset(df: pd.DataFrame) -> str:
    if df.empty:
        return ""
    s = df.groupby("asset")["value"].sum().sort_values(ascending=False)
    return "; ".join(f"{_fmt_amount(v)} {sanitize(a, 16)}" for a, v in s.items())


def build_lead_sheet(nodes: pd.DataFrame, edges: pd.DataFrame, intel: ThreatIntel) -> pd.DataFrame:
    """One row per attributed or heuristic-flagged address, highest priority first."""
    flags_col = nodes["heuristic_flags"].fillna("") if "heuristic_flags" in nodes else pd.Series("", index=nodes.index)
    leads = nodes[(nodes["category"] != UNATTRIBUTED) | (flags_col != "")]
    rows = []
    for r in leads.itertuples(index=False):
        addr = r.address
        ent = intel.lookup(addr)
        cat = r.category
        flags = r.heuristic_flags if isinstance(r.heuristic_flags, str) else ""
        names = _flag_names(flags)
        prio = min([CATEGORY_PRIORITY.get(cat, 4)] + [FLAG_PRIORITY.get(f, 4) for f in names])

        inc = edges[edges["to"] == addr]
        out = edges[edges["from"] == addr]
        touching = pd.concat([inc, out])
        upstream = sorted(set(inc["from"]))

        actions = []
        if cat != UNATTRIBUTED:
            actions.append(intel.categories[cat]["investigator_action"])
        if cat == "cex" and upstream:
            actions.append(f"Upstream sender(s) {', '.join(upstream[:3])} are the probable customer "
                           "deposit address(es): request KYC and account records for them.")
        for f in dict.fromkeys(names):
            if f in FLAG_ACTIONS:
                actions.append(FLAG_ACTIONS[f])

        sanctions = ""
        if ent and ent.sanctions:
            s = ent.sanctions
            sanctions = f"{s.get('status', '')} ({s.get('program', '')}, designated {s.get('designated', '')}"
            sanctions += f", delisted {s['delisted']})" if s.get("delisted") else ")"

        ts = touching["timestamp"] if not touching.empty else pd.Series(dtype=float)
        rows.append({
            "priority": prio,
            "priority_label": PRIORITY_LABELS[prio],
            "address": addr,
            "label": ent.label if ent else "",
            "entity": ent.entity if ent else "",
            "category": cat,
            "threat_level": intel.categories.get(cat, {}).get("threat_level", "unknown"),
            "sanctions_status": sanctions,
            "hop": None if pd.isna(r.hop) else int(r.hop),
            "heuristic_flags": flags,
            "received": _sum_by_asset(inc),
            "sent": _sum_by_asset(out),
            "transfer_count": len(touching),
            "first_seen_utc": (datetime.fromtimestamp(int(ts.min()), timezone.utc).isoformat()
                               if len(ts) else ""),
            "last_seen_utc": (datetime.fromtimestamp(int(ts.max()), timezone.utc).isoformat()
                              if len(ts) else ""),
            "sample_tx_hashes": " ".join(touching.sort_values("timestamp")["tx_hash"].head(5)),
            "upstream_sender": "; ".join(upstream[:5]),
            "path_from_seed": r.path_from_seed if isinstance(r.path_from_seed, str) else "",
            "recommended_action": " | ".join(actions),
            "le_portal": ent.le_portal if ent else "",
            "etherscan_url": ETHERSCAN_ADDR + addr,
        })
    df = pd.DataFrame(rows, columns=LEAD_COLUMNS)
    return df.sort_values(["priority", "hop", "address"], na_position="last").reset_index(drop=True)


# --------------------------------------------------------------------------
# Trace loading
# --------------------------------------------------------------------------


def list_traces(reports_dir: Path = REPORTS_DIR) -> list[Path]:
    if not reports_dir.exists():
        return []
    dirs = [d for d in reports_dir.iterdir() if (d / "edges.csv").exists() and (d / "nodes.csv").exists()]
    return sorted(dirs, key=lambda d: d.stat().st_mtime, reverse=True)


def load_case(trace_dir: Path, intel: ThreatIntel) -> dict:
    """Load a trace, run heuristics, build the lead sheet, and write the
    derived files next to the trace."""
    edges, nodes = load_trace(trace_dir)
    meta_path = trace_dir / "meta.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    seed = meta.get("seed") or nodes.loc[nodes["hop"] == 0, "address"].iloc[0]
    findings = analyze(edges, nodes, intel)
    annotated = annotate_nodes(nodes, findings)
    leads = build_lead_sheet(annotated, edges, intel)

    (trace_dir / "heuristics.json").write_text(json.dumps(findings.to_dict(), indent=2, default=str))
    annotated.to_csv(trace_dir / "nodes_annotated.csv", index=False)
    leads.to_csv(trace_dir / "lead_sheet.csv", index=False)
    return {"dir": trace_dir, "seed": seed, "meta": meta, "edges": edges, "nodes": annotated,
            "findings": findings, "leads": leads}


# --------------------------------------------------------------------------
# UI
# --------------------------------------------------------------------------


def _legend(intel: ThreatIntel) -> str:
    items = [
        (intel.categories["ofac_sanctioned"]["hex"], "OFAC sanctioned / mixer"),
        (intel.categories["bridge"]["hex"], "Cross-chain bridge"),
        (intel.categories["cex"]["hex"], "CEX off-ramp / subpoena target"),
        (intel.categories[UNATTRIBUTED]["hex"], "Unattributed"),
    ]
    dots = " ".join(
        f"<span style='display:inline-block;width:12px;height:12px;border-radius:50%;"
        f"background:{c};margin:0 4px 0 12px;vertical-align:middle'></span>{t}" for c, t in items
    )
    return (dots + f" <span style='margin-left:12px'>◆ purple ring = heuristic flag</span>"
            f" <span style='margin-left:12px'>★ seed</span>"
            f" <span style='margin-left:12px;color:{GAS_EDGE}'>- - gas funding</span>")


def _sidebar_run(st, intel: ThreatIntel):
    from src.ingest import ETHERSCAN_V2_URL, EtherscanClient, EtherscanError, IngestConfig, Tracer

    seed = st.text_input("Seed address", placeholder="0x…").strip()
    hops = st.slider("Hops", 1, 3, 3)
    direction = st.selectbox("Direction", ["out", "in", "both"],
                             help="out = follow funds forward, in = trace sources")
    max_addresses = st.number_input("Max addresses to expand", 10, 2000, 200, step=10)
    max_branch = st.number_input("Max counterparties followed per address", 1, 200, 25)
    min_eth = st.number_input("ETH dust threshold", 0.0, 10.0, 0.001, format="%.4f")
    verified_only = st.checkbox("Verified tokens only", value=False)

    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env")
    except ImportError:
        pass
    env_key = os.getenv("ETHERSCAN_API_KEY", "")
    if env_key:
        st.caption("Using ETHERSCAN_API_KEY from the environment.")
        api_key = env_key
    else:
        api_key = st.text_input("Etherscan API key", type="password",
                                help="Not saved. Put it in .env to skip this.")

    est = int(max_addresses) * 3 * float(os.getenv("REQUEST_SLEEP_SECONDS", "0.25"))
    st.caption(f"Worst case ≈ {int(max_addresses) * 3} API calls, ~{est / 60:.0f} min.")
    if not st.button("Run trace", type="primary", width="stretch"):
        return None
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", seed):
        st.error("Enter a valid 0x… address (40 hex characters).")
        return None
    if not api_key:
        st.error("An Etherscan API key is required.")
        return None

    cfg = IngestConfig(max_hops=hops, direction=direction, min_eth=min_eth,
                       include_unverified_tokens=not verified_only,
                       max_branch=int(max_branch), max_addresses=int(max_addresses))
    try:
        client = EtherscanClient(
            api_key, base_url=os.getenv("ETHERSCAN_BASE_URL", ETHERSCAN_V2_URL),
            chain_id=int(os.getenv("ETHERSCAN_CHAIN_ID", "1")),
            sleep_seconds=float(os.getenv("REQUEST_SLEEP_SECONDS", "0.25")),
            cache_dir=ROOT / "data" / "cache",
        )
        bar = st.progress(0.0, text="Starting…")

        def progress(hop, n, cap, addr):
            bar.progress(min(n / cap, 1.0), text=f"Hop {hop} · address {n + 1}/{cap} · {short(addr)}")

        result = Tracer(client, intel, cfg).run(seed, progress)
        bar.progress(1.0, text="Done")
    except (EtherscanError, ValueError) as exc:
        st.error(f"Trace failed: {exc}")
        return None
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return result.save(REPORTS_DIR / f"trace_{result.seed[:10]}_{ts}")


def main() -> None:
    import streamlit as st

    st.set_page_config(page_title="Sanctions Tracer", page_icon="🔎", layout="wide")
    intel = ThreatIntel()

    with st.sidebar:
        st.header("Case")
        mode = st.radio("Source", ["Load saved trace", "Run new trace"], horizontal=True)
        if mode == "Run new trace":
            new_dir = _sidebar_run(st, intel)
            if new_dir:
                st.session_state["trace_dir"] = str(new_dir)
        else:
            traces = list_traces()
            if not traces:
                st.info(f"No saved traces in {REPORTS_DIR}. Run one first.")
            else:
                choice = st.selectbox("Trace", traces, format_func=lambda p: p.name)
                if st.button("Load", type="primary", width="stretch") or "trace_dir" not in st.session_state:
                    st.session_state["trace_dir"] = str(choice)

    st.title("Blockchain Threat Intelligence & Sanctions Tracer")
    if "trace_dir" not in st.session_state:
        st.write("Load a saved trace or run a new one from the sidebar.")
        return

    trace_dir = Path(st.session_state["trace_dir"])
    cache_key = (str(trace_dir), (trace_dir / "edges.csv").stat().st_mtime)
    if st.session_state.get("case_key") != cache_key:
        st.session_state["case"] = load_case(trace_dir, intel)
        st.session_state["case_key"] = cache_key
    case = st.session_state["case"]
    seed, nodes, edges, findings, leads = (case[k] for k in ("seed", "nodes", "edges", "findings", "leads"))

    st.caption(f"Seed `{seed}` · trace `{trace_dir.name}` · "
               f"[Etherscan]({ETHERSCAN_ADDR}{seed})")
    in_trace = nodes[nodes["hop"].notna()]
    counts = in_trace["category"].value_counts()
    c = st.columns(7)
    c[0].metric("Addresses", len(in_trace))
    c[1].metric("Transfers", len(edges))
    c[2].metric("🔴 Sanctioned / mixer", int(counts.get("ofac_sanctioned", 0) + counts.get("mixer", 0)))
    c[3].metric("🟠 Bridges", int(counts.get("bridge", 0)))
    c[4].metric("🔵 CEX", int(counts.get("cex", 0)))
    c[5].metric("Peel chains", len(findings.peel_chains))
    c[6].metric("Gas-funder clusters", len(findings.funder_clusters))

    if counts.get("ofac_sanctioned", 0):
        hits = in_trace[in_trace["category"] == "ofac_sanctioned"]
        st.error("**Possible sanctions exposure:** the trace reaches "
                 + ", ".join(f"{sanitize(r.label)} (hop {int(r.hop)})" for r in hits.itertuples())
                 + ". Verify against the live OFAC SDN list before acting.")

    tab_graph, tab_leads, tab_heur, tab_raw = st.tabs(["Link graph", "Lead sheet", "Heuristics", "Raw data"])

    with tab_graph:
        agg = aggregate_edges(edges)
        gas = gas_edges(findings)
        assets = sorted(agg["asset"].dropna().unique())
        f1, f2, f3, f4 = st.columns([1, 2, 1, 2])
        top_hop = int(in_trace["hop"].max())
        max_hop = f1.slider("Max hop", 0, top_hop, top_hop) if top_hop > 0 else 0
        chosen = f2.multiselect("Assets", assets, default=assets)
        min_value = f3.number_input("Min edge value", 0.0, value=0.0)
        with f4:
            focus = st.toggle("Only paths to flagged addresses", value=len(nodes) > 150)
            hide = st.toggle("Hide unattributed dead ends", value=len(nodes) > 300)
            show_gas = st.toggle("Show gas-funding links", value=True)
        gn, ge, gg = select_subgraph(nodes, agg, gas, seed, max_hop=max_hop, assets=chosen,
                                     min_value=min_value, focus_flagged=focus,
                                     hide_leaves=hide, show_gas=show_gas)
        st.markdown(_legend(intel), unsafe_allow_html=True)
        st.caption(f"Showing {len(gn)} of {len(nodes)} addresses and {len(ge)} of {len(agg)} edges. "
                   "Hover for details, double-click a node to open it on Etherscan.")
        if len(gn) > 1500:
            st.warning("Large graph: rendering may be slow. Use the filters above to narrow it.")
        import streamlit.components.v1 as components
        components.html(build_graph_html(gn, ge, gg, intel, seed), height=740, scrolling=False)

    with tab_leads:
        st.subheader("Investigator lead sheet")
        st.caption("Every attributed or heuristic-flagged address, highest priority first. "
                   "These are leads to verify, not findings of fact.")
        prios = st.multiselect("Priority", list(PRIORITY_LABELS.values()),
                               default=list(PRIORITY_LABELS.values()))
        view = leads[leads["priority_label"].isin(prios)]
        st.dataframe(
            view, width="stretch", hide_index=True,
            column_config={
                "etherscan_url": st.column_config.LinkColumn("Etherscan", display_text="open"),
                "le_portal": st.column_config.LinkColumn("LE portal", display_text="portal"),
                "recommended_action": st.column_config.TextColumn(width="large"),
            },
        )
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
        st.download_button("⬇ Download lead sheet (CSV)", view.to_csv(index=False).encode(),
                           file_name=f"lead_sheet_{seed[:10]}_{stamp}.csv", mime="text/csv",
                           type="primary")
        st.caption(f"The full sheet is also saved to `{trace_dir / 'lead_sheet.csv'}`.")

    with tab_heur:
        if findings.peel_chains:
            st.subheader("Peel chains")
            for pc in findings.peel_chains:
                d = pc.to_dict()
                with st.expander(f"{pc.id}: {d['length']} steps · {sanitize(pc.asset, 16)} · "
                                 f"{_fmt_amount(d['start_value'])} → {_fmt_amount(d['end_value'])} "
                                 f"(peeled {_fmt_amount(d['total_peeled'])})"):
                    st.dataframe(pd.DataFrame([{
                        "step": i + 1, "address": s["address"], "received": s["received"],
                        "forwarded_to": s["change_to"], "forwarded": s["change_value"],
                        "peeled": s["peeled"],
                        "peel_recipients": "; ".join(
                            f"{p['to']} ({_fmt_amount(p['value'])}{', ' + p['label'] if p['label'] else ''})"
                            for p in s["peels"]),
                    } for i, s in enumerate(d["steps"])]), hide_index=True, width="stretch")
        if findings.funder_clusters:
            st.subheader("Common gas funders")
            for fc in findings.funder_clusters:
                d = fc.to_dict()
                tag = "🟣 strong" if fc.strength == "strong" else "⚪ shared service (weak)"
                with st.expander(f"{fc.id}: {fc.funder} {sanitize(fc.funder_label)} funded "
                                 f"{d['size']} wallets · {tag} · window {d['funding_window_hours']} h"):
                    st.dataframe(pd.DataFrame(d["funded"]).drop(columns=["timestamp"]),
                                 hide_index=True, width="stretch")
        if findings.risky_funding:
            st.subheader("Risky gas funding")
            st.dataframe(pd.DataFrame(findings.risky_funding), hide_index=True, width="stretch")
        if not (findings.peel_chains or findings.funder_clusters or findings.risky_funding):
            st.info("No heuristic findings for this trace.")
        st.download_button("⬇ heuristics.json", json.dumps(findings.to_dict(), indent=2, default=str),
                           file_name=f"heuristics_{seed[:10]}.json", mime="application/json")

    with tab_raw:
        st.subheader("Transfers")
        st.dataframe(edges, hide_index=True, width="stretch")
        st.download_button("⬇ edges.csv", edges.to_csv(index=False).encode(), file_name="edges.csv")
        st.subheader("Addresses")
        st.dataframe(nodes, hide_index=True, width="stretch")
        st.download_button("⬇ nodes.csv", nodes.to_csv(index=False).encode(), file_name="nodes.csv")
        if case["meta"]:
            st.subheader("Trace metadata")
            st.json(case["meta"])


if __name__ == "__main__":
    main()
