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
