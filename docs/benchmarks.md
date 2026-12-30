# Report scaling benchmarks

`linpersist-report` (fleet mode) loads the whole fleet's NDJSON into one
in-RAM `[]core.Record` and runs the twelve queries over it. Memory grows
with the total record count, and that sets the ceiling.

## Method

Synthetic fleets built from one real capture (Ubuntu 24.04): 1,117 of its
records, copied N times with a rewritten `host_id` and `hostname_hash`.
Text format, `/usr/bin/time`, one run each, WSL2 with 7 GB RAM and 12
threads, Go 1.27.5, December 2026. Identical hosts are the easy case for
stacking: a mixed fleet has more distinct hashes. A host can also carry more
records than this; the capture itself had 2,559.

## Results

| Path | Hosts | Records | Wall clock | Max RSS |
|---|------:|--------:|-----------:|--------:|
| Go report | 100 | 111,700 | 2 s | 0.4 GB |
| Go report | 1,000 | 1,117,000 | 22 s | 3.9 GB |
| DuckDB (`tools/ingest.sh`) | 1,000 | 1,117,000 | 7 s | 2.0 GB |
| DuckDB (`tools/ingest.sh`) | 5,000 | 5,585,000 | 46 s | 6.0 GB |

Go memory and time both grow about tenfold for ten times the records, so
10,000 hosts would need about 39 GB (extrapolated, not run).

Earlier versions took close to 4 minutes for 1,000 hosts on a different
capture. Do not compare the two runs number by number.

## Practical ceiling and crossover

- **Go report: about 1,000 hosts** on a 16 GB machine. The binary prints a
  `WARNING` from 1,000 hosts on and points to the DuckDB path.
- **DuckDB (`tools/ingest.sh`, `tools/stack_demo.sql`)** for larger fleets.
  It is columnar and can spill to disk. Bundle the `duckdb` CLI in the
  engagement kit for them. 5,000 hosts (5.9 GB of NDJSON) ran on the 7 GB
  machine above; larger fleets were not measured.

## If you need the Go report past the ceiling

Within the supported range there is nothing to fix; past it the columnar
path is the right tool. If a future need arises, the
two levers are (a) stream/shard the load by `os_id` cohort and merge query
outputs, and (b) replace the per-query full scans with a single grouped
pass. Neither is on the roadmap while DuckDB covers the large-fleet case.
