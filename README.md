# Blockchain Threat Intelligence & Sanctions Tracer

Investigates illicit fund flows and sanctions evasion on Ethereum. It traces
funds up to 3 hops from a seed address, tags OFAC-sanctioned entities, mixers,
bridges and exchanges, applies behavioral heuristics, and renders an
interactive link-analysis graph with an exportable lead sheet.

## Layout

```
src/
  threat_intel.py   # loader + case-insensitive lookup for data/threat_intel.json
  ingest.py         # (next) multi-hop Etherscan ingestion
  heuristics.py     # (next) peel-chain + common gas-funder detection
  app.py            # (next) Streamlit + PyVis dashboard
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
