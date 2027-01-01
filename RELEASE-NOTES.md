# CQLmatic v0.2.1

CQLmatic checks batches of queries faster and uses less memory when saving large maps. Quick and Full inventory now work out how many searches to allow based on the sources and fields you choose.

## What’s new

- **Start inventory without choosing a search count.** CQLmatic estimates the work for you. If you set a lower limit, it keeps that limit. You still choose which searches to authorize.
- **Get more useful repairs.** When you paste a command from another query language, the checker explains how to write it in CQL. It also catches more exclusions that let everything through and skips field warnings for unreachable match branches.
- **Check the field on the right events.** The agent guide explains how to distinguish similar names when only one has values on the events you want.
- **Catch conflicting results.** If the text and structured copies of a saved MCP result disagree, CQLmatic explains how to save it again.

## Optimizations in 0.2.1

When you check several queries against the same map with `check --jsonl --pack`, CQLmatic loads the map once and reuses the field index. Launching a new process for each query loads the map each time. Discovery also uses less memory to save its final answer and map.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://github.com/mychaelconnolly/cqlmatic/blob/v0.2.1/site/public/assets/cqlmatic-performance-dark.png?raw=1">
    <source media="(prefers-color-scheme: light)" srcset="https://github.com/mychaelconnolly/cqlmatic/blob/v0.2.1/site/public/assets/cqlmatic-performance-light.png?raw=1">
    <img src="https://github.com/mychaelconnolly/cqlmatic/blob/v0.2.1/site/public/assets/cqlmatic-performance-dark.png?raw=1" width="800" alt="v0.2.0 compared with v0.2.1. On a map with 120,000 synthetic field names, 48 checks in one batch took 181 ms, down from 4.02 s. Peak memory during the final save fell from 1.65 GiB to 0.88 GiB.">
  </picture>
</p>

[Large-map timings and test conditions](https://docs.cqlmatic.dev/benchmarks/#large-maps)

## Before you upgrade

- Finish open discovery runs with the version that started them. Copy your inventory folder before upgrading. You can inspect saved 0.2.0 runs in 0.2.1, but resuming them still requires 0.2.0.
- Reinstall the [agent skill](https://docs.cqlmatic.dev/setup/#install-with-an-agent) and update any [search guard](https://docs.cqlmatic.dev/setup/#check-each-search-before-it-runs) that points to an older executable.
- Check saved queries again. A filter that used to pass may now need a correction.

## Discovery limits

The ceiling for one run is now 10,000 searches, up from 1,000. This is an arbitrary allowance for headroom. The impact of using higher limits in a live environment is unknown. Standalone `env discover` still defaults to 200 searches. A time extension cannot add searches to a run that has used up its allowance.

See the [changelog](https://github.com/mychaelconnolly/cqlmatic/blob/v0.2.1/CHANGELOG.md) for the full list of changes and the [setup guide](https://docs.cqlmatic.dev/setup/) for supported platforms and installation instructions.
