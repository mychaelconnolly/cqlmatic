# Benchmarks

## Query quality

CQLmatic `0.1.16` was evaluated alongside CrowdStrike MCP against CrowdStrike MCP alone across six models at uniform `medium` reasoning effort, using identical plain-English prompts that name no tools.

### Overview

- **Dataset:** Synthetic multi-source SIEM logs generated with [Cisco Talos EvidenceForge](https://github.com/Cisco-Talos/EvidenceForge) covering Windows Security, Sysmon, Zeek, firewall, proxy, web, and Linux telemetry. Falcon endpoint sensor telemetry is not included.
- **Setup:** CQLmatic ran with its search guard enabled against a pre-built Quick environment map (one-time discovery cost: `111` searches).
- **Scope:** 576 paired runs across 48 synthetic SIEM query tasks (288 pairs across 6 models).

### Results

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../site/public/assets/cqlmatic-benchmark-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="../site/public/assets/cqlmatic-benchmark-light.png">
    <img src="../site/public/assets/cqlmatic-benchmark-dark.png" width="800" alt="CQLmatic v0.1.16 benchmark: 88% fewer rejected searches, 41% fewer wrong queries, and 49% fewer live searches per task across 576 runs on 48 synthetic SIEM tasks at medium effort. Clean pass and total correct queries improve from 63% to 98% (96% to 100% total) on Opus 5.5, 60% to 73% (88% to 94% total) on Sonnet 5.5, 56% to 79% (73% to 83% total) on Haiku 5.5, 54% to 92% (58% to 96% total) on GPT-6.2 Sol, 71% to 75% (73% to 77% total) on GPT-6.1 Terra, and 33% to 38% (35% to 46% total) on GPT-6 Luna.">
  </picture>
</p>

- **88%** fewer rejected searches
- **41%** fewer wrong queries (`70%` to `83%` overall)
- **49%** fewer live searches per task (`5.45` to `2.76` average)

| Model (`medium` effort) | Clean pass (MCP only → + CQLmatic) | Total correct (MCP only → + CQLmatic) |
| --- | ---: | ---: |
| **Opus 5.5** | `63%` → **`98%`** | `96%` → **`100%`** |
| **Sonnet 5.5** | `60%` → **`73%`** | `88%` → **`94%`** |
| **Haiku 5.5** | `56%` → **`79%`** | `73%` → **`83%`** |
| **GPT-6.2 Sol** | `54%` → **`92%`** | `58%` → **`96%`** |
| **GPT-6.1 Terra** | `71%` → **`75%`** | `73%` → **`77%`** |
| **GPT-6 Luna** | `33%` → **`38%`** | `35%` → **`46%`** |

- **Clean pass:** Correct final query with no rejected or locally blocked searches during the run.
- **Total correct:** Correct final query, including runs that recovered after a rejected or blocked attempt.

### Limits

Results reflect synthetic multi-source SIEM logs generated with EvidenceForge and exclude Falcon endpoint sensor telemetry. Production performance depends on tenant log coverage, environment map depth, and query complexity.

## Large maps

We compared the published v0.2.0 executable and the v0.2.1 release candidate. On a map with 120,000 synthetic field names, 48 checks in one batch took 181 ms, down from 4.02 s. Each batch used one `check --jsonl --pack` process. Starting a separate command for each query loads the map each time.

| Operation | v0.2.0 | v0.2.1 | Speedup |
| --- | ---: | ---: | ---: |
| 48 standard checks | 4.02 s | 181 ms | 22.2× |
| 48 checks with `--require-observed` | 3.97 s | 182 ms | 21.8× |
| 8 checks with misspelled fields | 1.01 s | 255 ms | 4.0× |
| Pre-search guard | 138 ms | 97 ms | 1.4× |
| One check with `--require-observed` | 250 ms | 178 ms | 1.4× |
| Accept the sixth list of 20,000 names | 1.55 s | 806 ms | 1.9× |
| Save answer 53 of 54 | 981 ms | 392 ms | 2.5× |
| Save the final answer and map | 1.97 s | 1.28 s | 1.5× |
| Discovery run | 62.4 s | 26.9 s | 2.3× |

Peak memory during the final save fell from 1.65 GiB to 0.88 GiB. This is the peak resident memory of the command that saves the final answer and map.

These are medians of five paired runs on one Apple M5 Mac with 32 GB of memory. We alternated which build ran first. One background discovery test overlapped the measurements. Discovery used simulated answers from six sources. The time covers 111 local commands including pause and resume, with no network wait. Results depend on the machine, the map and how many queries share a process.

### Separate capacity experiment

With 300,000 synthetic field names, peak memory during the final save fell from 4.12 GiB to 2.19 GiB in two development builds with higher limits. These figures are outside the version comparison. The standard limits remain 200,000 records across the map and 256 MiB per map file.
