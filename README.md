# ROV-Delta

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24890316.svg)](https://doi.org/10.5281/zenodo.24890316)

**Exact, Verifiable, and Composable Semantic Differential Auditing for RPKI Route Origin Validation Policy Management**

## Overview

ROV-Delta computes exact differences between the validation semantics of two RPKI validated ROA payload (VRP) snapshots. A complete witness records coverage changes and per-origin authorization changes over all aligned prefixes, without enumerating the address space. It reconstructs Valid, Invalid, and NotFound transitions under [RFC 6811](https://www.rfc-editor.org/rfc/rfc6811.html), including AS0 coverage semantics.

Canonical envelopes bind witnesses to snapshot identities, address families, and policy scopes. Adjacent envelopes compose to the direct endpoint witness. Selective and cached-full implementations produce the same canonical bytes as full recomputation. [RFC 8416](https://www.rfc-editor.org/rfc/rfc8416.html) audits cover prefix filters and assertions; BGPsec is outside this implementation.

Observation panels measure which semantic changes appear in particular archived routes. All-prefix counts represent potential policy states, not measured traffic or outages. Operational hold thresholds and SLURM policies are constructed retrospective scenarios.

## Repository Layout

```text
rov_delta/    Core differences, witnesses, caches, composition, projections,
              independent evaluation, dataset helpers, and SLURM semantics
scripts/      Offline verification, acquisition, benchmarks, and audit CLIs
tests/        Deterministic model checks and envelope/parser contract tests
external/     C adapter for the official RTRlib validation API
manifests/    Input locks, 16 official log digests, and 35 chain input digests
results/      Archived aggregate measurements with portable metadata
LICENSE       MIT license for this software
CITATION.cff  Software citation metadata
```

No upstream datasets, RTRlib checkout, executables, or manuscript files are distributed. Data-provider terms and the upstream RTRlib license apply separately to acquired material.

## Requirements

- Python **3.11 or newer**. The core, verification suite, and benchmarks use only the standard library.
- macOS or Linux for the benchmark scripts using `resource` and fresh `fork` children.
- Optional C compiler and Git for RTRlib cross-validation; the adapter builds with `-O3 -std=gnu11 -pthread`.
- Optional `matplotlib` and `numpy` for downstream figure generation.

Run commands from the repository root. No installation is needed. Every CLI accepts `--data-dir`, defaulting to `./data`; generated outputs default to `./output` and leave the archived `results/` unchanged.

## Quick Start

```sh
python3 -B scripts/run_smoke.py
```

The suite runs 700 exhaustive small-domain comparisons, 1,100 persistent-trie checks, 400 three-state model checks, 500 address-event sweep cross-checks, 220 panel projection checks, envelope/parser contracts, 250 composition cases, and 150 randomized pairs for both cached witness modes, including cache reuse, empty snapshots, and ownership checks. Success ends with `ALL CHECKS PASS (100%)`.

## Upstream Data Acquisition

Exact downloadable input URLs, sizes, and SHA-256 digests are recorded in `manifests/inputs.lock.json`. The chain and log manifests add their respective URLs and digests. Checksums establish file integrity; they do not establish publisher intent or authenticate operational events.

| Source | Authoritative location | Local layout |
| --- | --- | --- |
| RIPE NCC RPKI Archive | [Archive](https://ftp.ripe.net/rpki/) and [format description](https://github.com/RIPE-NCC/internet-dataset-descriptions/blob/main/rpki-repo-archive.md) | `data/holdout/YYYY-MM-DD-TAL.csv.xz`, `data/chain/YYYY-MM-DD-TAL.csv.xz` |
| CAIDA RouteViews pfx2as | [Dataset documentation](https://www.caida.org/catalog/datasets/routeviews-prefix2as/), [IPv4 archive](https://publicdata.caida.org/datasets/routing/routeviews-prefix2as/), [IPv6 archive](https://publicdata.caida.org/datasets/routing/routeviews6-prefix2as/); underlying RouteViews data DOI [10.7264/1y7v-2d90](https://doi.org/10.7264/1y7v-2d90) | `data/future/WIDTH-YYYYMMDD.gz` |
| RIPE RIS | [MRT documentation](https://ris.ripe.net/docs/mrt/) and [raw archive](https://data.ris.ripe.net/) | `data/ris/rrcXX-YYYYMMDD.gz`; normalized panels in `data/panel/` |
| RPKI Console | [Console](https://console.rpki-client.org/) and [CSV export](https://console.rpki-client.org/rpki.csv) | `data/console.csv`, `data/console-ams.csv`, `data/console-fra.csv` |
| RTRlib | [Upstream repository](https://github.com/rtrlib/rtrlib), commit `de65985c782ee747bf21a250f9565f019b70d766` | `data/rtrlib/` |

RIPE archive URLs follow `https://ftp.ripe.net/rpki/{TAL}.tal/YYYY/MM/DD/roas.csv.xz`, with TAL in `afrinic`, `apnic`, `arin`, `lacnic`, and `ripencc`. APNIC validator logs use the same daily directory and `routinator.log`. The lock covers eight holdout pairs; the chain spans 2026-09-01 through 2026-09-07.

```sh
python3 -B scripts/fetch_ripe_archives.py --group all
python3 -B scripts/fetch_ripe_archives.py --group logs
python3 -B scripts/fetch_ripe_archives.py --group all --verify-only
```

The helper verifies existing files and each download against the pinned digest before accepting it. It never downloads CAIDA or Console data. Acquire those inputs according to provider terms and use the exact lockfile paths and digests. Historical Console captures have no immutable download URL in the lock; today's live export cannot reproduce their checksums. The Console cross-validation panel additionally expects `data/console_bgp/routeviews-rv2-20261202-1200.pfx2as.gz` and `data/rib6-20261202.pfx2as.gz`.

RIS inputs use `https://data.ris.ripe.net/rrcXX/YYYY.MM/bview.YYYYMMDD.0800.gz`, for RRC03 and RRC12 on 2025-09-03 and 2026-09-02. To recompute panel projections, decode MRT records using a suitable MRT parser and save gzip-compressed `address prefix_length origin` rows as `data/panel/rrc03-YYYYMMDD.tsv.gz` and `data/panel/rrc12-YYYYMMDD.tsv.gz`. The projection parser deduplicates prefix-origin keys, expands underscore-separated MOAS components, and excludes comma-separated AS_SET components from the strict single-origin domain. The included aggregate RIS projections can be audited without decoding MRT again.

## Reproducing Benchmarks & Audits

```sh
python3 -B scripts/bench_complete_cached_full.py --data-dir data --repeats 5
python3 -B scripts/bench_7day_chain.py --data-dir data
python3 -B scripts/audit_ris_and_compactness.py --data-dir data
python3 -B scripts/audit_ris_and_compactness.py --data-dir data --recompute-panels
python3 -B scripts/run_slurm_repair.py --data-dir data
python3 -B scripts/run_operational_audit.py --data-dir data
```

The complete-witness benchmark runs one warmup and five measurements per mode in fresh fork children, randomizes mode order deterministically, records setup separately, and asserts complete canonical-byte equality on every run. `--dates YYYY-MM-DD` selects right-hand snapshot dates. The chain verifies all 35 locked inputs and both six-hop endpoint envelopes. Compactness recomputes witness bytes and compares them with raw and compressed snapshot sizes. The operational runner supports `--section logs`, `hold`, `console`, or `slurm` for individual audits.

For independent C validation:

```sh
git clone https://github.com/rtrlib/rtrlib.git data/rtrlib
git -C data/rtrlib checkout de65985c782ee747bf21a250f9565f019b70d766
python3 -B scripts/run_rtrlib_crossval.py --data-dir data --rtrlib-dir data/rtrlib
```

The harness rejects a different commit or modified checkout, compiles the driver against the unmodified upstream sources, and compares every old/new validation state and changed-query index on each selected panel. Use `--unit-only` for literal IPv4/IPv6 expectations without datasets. Source acquisition requires network access; subsequent computation is offline.

Archived measurements are in `results/`: macOS/Linux complete-witness benchmarks, Linux RTRlib verification, seven-day composition, RIS compactness, C workflow comparison, strict/alternative CAIDA parsing, holdout query and construction costs, and operational summaries. Numeric measurements and content hashes are preserved; local environment identifiers and artifact locations are portable. Referenced per-query artifacts and raw log text are not distributed. Timing values depend on hardware, runtime, and load; setup-inclusive and steady-state costs are distinct. C/Python workflow timings are not language-independent algorithm comparisons.

## Citation

Use `CITATION.cff` for machine-readable metadata:

> Kejiu Tan, Guizheng Yang, Chengdong Luo, Caixia Wang, and Jingsong Zhou. 2026. ROV-Delta: Exact, Verifiable, and Composable Semantic Differential Auditing for RPKI Route Origin Validation Policy Management. Software, version 1.0.0. Zenodo. https://doi.org/10.5281/zenodo.24890316
