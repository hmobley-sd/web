# Blockchain Threat Intelligence & Sanctions Tracer

Investigates illicit fund flows and sanctions evasion on Ethereum. It traces
funds up to 3 hops from a seed address, tags OFAC-sanctioned entities, mixers,
bridges and exchanges, applies behavioral heuristics, and renders an
interactive link-analysis graph with an exportable lead sheet.

## Layout

```
src/
  threat_intel.py   # loader + case-insensitive lookup for data/threat_intel.json
  ingest.py         # multi-hop Etherscan V2 ingestion (ETH, internal, ERC-20)
  heuristics.py     # peel chains, common gas funders, risky funding
  app.py            # Streamlit + PyVis dashboard and lead sheet
data/
  threat_intel.json # sanctions / mixer / bridge / CEX attribution DB
reports/            # generated lead sheets and graphs (git-ignored)
tests/
```

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # then add your ETHERSCAN_API_KEY
pytest -q
```

## Ingestion

```bash
python -m src.ingest 0xSEED --hops 3 --direction out -v
```

This crawls up to 3 hops from the seed, fetching normal, internal and ERC-20
transfers for each address. It writes `edges.csv`, `nodes.csv` and `meta.json`
to `reports/trace_<seed>_<timestamp>/` and prints every threat-intel hit with
its path from the seed.

- **Rate limiting:** at least 0.25s between requests, with backoff retries when
  Etherscan reports a rate limit. Responses are cached in `data/cache/`
  (`--no-cache` to skip).
- **Filtering:** drops zero-value, failed, self and contract-creation transfers;
  ETH below `--min-eth` (0.001); dust on allowlisted tokens (e.g. < 1 USDT);
  and spam tokens (fake USDT/USDC/WETH contracts, names with URLs or "claim"
  bait). Use `--verified-tokens-only` to drop all non-allowlisted tokens.
- **Stopping rules (`stop_reason` in nodes.csv):** `known_entity` (CEX, bridge,
  mixer: recorded, not expanded), `max_hops`, `high_activity` (a full page of
  results, so probably a service), `branch_cap` (only the `--max-branch`
  largest counterparties per address are followed) and `address_cap`
  (`--max-addresses` limits total API calls).
- **Gas funding:** `first_funder` in nodes.csv is the earliest incoming ETH
  transfer to each expanded address, for the common-funder heuristic.

## Heuristics

```bash
python -m src.heuristics reports/trace_<seed>_<timestamp>
```

This writes `heuristics.json` and `nodes_annotated.csv`, which adds a
`heuristic_flags` column to each node, into the trace folder.

- **Peel chains:** an address receives funds, sends one to three small
  "peels" (together at most 30% of what it received), and forwards the rest
  (at least 50%) to the next address. Its outputs must total 90-105% of its
  inputs, and the forwarding transfer can't happen before the funds arrive.
  Assets are checked separately, and chains need at least 2 linked steps.
  Peels into known exchanges are listed separately as likely cash-outs.
- **Common gas funders:** expanded, unattributed wallets grouped by the address
  that first sent them ETH. If the funder is unattributed, the cluster is
  `strong`. If it's a known service (an exchange hot wallet, a mixer), it's
  `weak_shared_service`, because those fund thousands of unrelated users.
- **Risky funding:** a wallet whose first ETH came straight from a mixer,
  bridge or sanctioned address.

Limits: the seed has no recorded incoming transfers in an `--direction out`
trace, and hop-3 addresses aren't expanded. So an outbound 3-hop trace shows
at most 2 peel steps, which is why the default minimum is 2. Use
`--direction both` to include the seed. These findings are leads. Every one
includes transaction hashes so it can be checked on-chain.

## Dashboard

```bash
streamlit run src/app.py
```

- **Sidebar:** load a saved trace from `reports/`, or run a new one (it uses
  `ETHERSCAN_API_KEY` from `.env`, or asks for a key that isn't saved).
- **Link graph:** an interactive PyVis graph. Red = OFAC sanctioned or mixer,
  orange = bridge, blue = exchange, gray = unattributed. ★ is the seed, a
  purple ring (◆) marks a heuristic flag, and dashed purple edges are gas
  funding. Hover over a node or edge for amounts, dates and transaction
  hashes; double-click a node to open it on Etherscan. You can filter by hop,
  asset and minimum value, show only paths to flagged addresses, or hide
  unattributed dead ends.
- **Lead sheet:** every attributed or flagged address, ranked P1-P4, with
  amounts received and sent, first and last seen, sample transactions, path
  from the seed, a recommended action and the exchange's law-enforcement
  portal. For an exchange wallet, the address that sent to it is named as the
  probable customer deposit address to request KYC on. It can be downloaded
  as CSV and is also saved to `<trace>/lead_sheet.csv`.
- **Heuristics:** peel-chain steps and gas-funder clusters.
- **Raw data:** the transfers, addresses and trace settings, each downloadable.

Token names and symbols come from whoever deployed the token, so they're
treated as hostile. Tokens with markup in their names are dropped as spam
during ingestion, and every label is stripped of HTML characters before it's
added to the graph.

## Threat intel database

`data/threat_intel.json` holds `meta`, `categories` (threat level and node
color) and `entities`. Every address is stored EIP-55 checksummed, and
`tests/test_threat_intel.py` checks each checksum to catch typos.

| Category          | Color  | Meaning                                    |
|-------------------|--------|--------------------------------------------|
| `ofac_sanctioned` | Red    | On the OFAC SDN list                       |
| `mixer`           | Red    | Mixer / tumbler (e.g. Tornado Cash)        |
| `bridge`          | Orange | Cross-chain exit (THORChain, RenBridge, …) |
| `cex`             | Blue   | Exchange off-ramp / subpoena target        |
| `unattributed`    | Gray   | Not in the database                        |

**Note:** OFAC delisted Tornado Cash on 2025-03-21. Its entries carry
`sanctions.status = "delisted"` but stay in the `mixer` category. Always check
designations against the live SDN list before acting on them.
