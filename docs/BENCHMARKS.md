# Benchmarks

CQLmatic `0.1.16` was evaluated alongside CrowdStrike MCP against CrowdStrike MCP alone across six models at uniform `medium` reasoning effort, using identical plain-English prompts that name no tools.

## Overview

- **Dataset:** Synthetic multi-source SIEM logs generated with [Cisco Talos EvidenceForge](https://github.com/Cisco-Talos/EvidenceForge) covering Windows Security, Sysmon, Zeek, firewall, proxy, web, and Linux telemetry. Falcon endpoint sensor telemetry is not included.
- **Setup:** CQLmatic ran with its search guard enabled against a pre-built Quick environment map (one-time discovery cost: `111` searches).
- **Scope:** 576 paired runs across 48 synthetic SIEM query tasks (288 pairs across 6 models).

## Results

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

## Limits

Results reflect synthetic multi-source SIEM logs generated with EvidenceForge and exclude Falcon endpoint sensor telemetry. Production performance depends on tenant log coverage, environment map depth, and query complexity.
