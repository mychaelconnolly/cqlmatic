# Synthetic query authoring examples

Run from the repository root with a built `cqlmatic` on PATH. These contain invented repository/field names and no environment pack. They verify generation and offline checking; they execute no query and establish no deployment observations. See the [full reference](../../docs/QUERY-REFERENCE.md) for contracts and [coverage](../../docs/COVERAGE.md) for assurance boundaries.

`generate` and `check` read a saved inventory and can queue its pending work for these invented sources. To keep yours unchanged, run these commands in a terminal whose data folder is empty; the check script below does this for itself.

```sh
export LOCALAPPDATA="$(mktemp -d)"
```

```powershell
$env:LOCALAPPDATA = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid()))).FullName
```

Each request is a complete schema-v1 `GenerateRequest`. Its matching `.cql` file is the actual canonical renderer output. Default generation and checking return `outcome: ready`, `validation.status: accepted`, `validation.execution: not-run`, and exit **0** for every row below. With no pack and no saved inventory these rows carry no grounding warning; `grounding.basis` records the evidence for each field. In that setting the array-map and temporal-correlation rows each carry a warning, so those two exit **1** with `--fail-on-warning`; the other four carry informational diagnostics only and exit **0**.

| Request / rendered query | Purpose | Expected diagnostics |
| --- | --- | --- |
| [aggregation-rate.request.json](aggregation-rate.request.json) / [CQL](aggregation-rate.cql) | Per-host event/failure counts, arithmetic rate, threshold and numeric ranking | `CQL_GROUPBY_LIMIT`, `CQL_TARGET_REQUIREMENT` **info** |
| [array-map.request.json](array-map.request.json) / [CQL](array-map.cql) | Flat-element binding, explicit squared output, physical-index projection | `CQL_ARRAY_OUTPUT_REUSE` warning; `CQL_TARGET_REQUIREMENT` **info** |
| [mixed-join.request.json](mixed-join.request.json) / [CQL](mixed-join.cql) | Independent repository source, two ordered key pairs, left join, explicit exports/caps | `CQL_JOIN_COST` **info** |
| [mixed-table.request.json](mixed-table.request.json) / [CQL](mixed-table.cql) | Declaration preamble, independent repository, explicit table exports, retaining lookup | `CQL_LOOKUP_COMPLETENESS` and 2 `CQL_TARGET_REQUIREMENT` **info** |
| [temporal-bucket.request.json](temporal-bucket.request.json) / [CQL](temporal-bucket.cql) | UTC fixed buckets, explicit numeric order and preceding neighbor | `CQL_TIME_BUCKET_LIMIT`, `CQL_TARGET_REQUIREMENT` **info** |
| [temporal-correlation.request.json](temporal-correlation.request.json) / [CQL](temporal-correlation.cql) | Named mandatory queries, include fields/all, equality links and bounded count with signed anchors | `CQL_TIME_WINDOW_RUNTIME` warning; `CQL_CORRELATION_CAPABILITY`, `CQL_TARGET_REQUIREMENT` **info** |

```sh
cqlmatic generate --request examples/query-reference/aggregation-rate.request.json --json
cqlmatic check --file examples/query-reference/aggregation-rate.cql --json
cqlmatic generate --request examples/query-reference/array-map.request.json --fail-on-warning --json
```

The last command exits 1 because of its advisory warning. No query is withheld for it. For all cases, the following focused offline check verifies exact renderer output, ready/accepted status, diagnostic codes/severities, and both warning policies. It uses only the Python standard library and the existing binary:

```sh
python3 - <<'PY'
import json, os, pathlib, subprocess, tempfile
folder = pathlib.Path('examples/query-reference')
empty = tempfile.TemporaryDirectory()
isolated = dict(os.environ, LOCALAPPDATA=empty.name)
expected = {
    'aggregation-rate': [('CQL_GROUPBY_LIMIT', 'info'),
                         ('CQL_TARGET_REQUIREMENT', 'info')],
    'array-map': [('CQL_ARRAY_OUTPUT_REUSE', 'warning'),
                  ('CQL_TARGET_REQUIREMENT', 'info')],
    'mixed-join': [('CQL_JOIN_COST', 'info')],
    'mixed-table': [('CQL_LOOKUP_COMPLETENESS', 'info'),
                    ('CQL_TARGET_REQUIREMENT', 'info'),
                    ('CQL_TARGET_REQUIREMENT', 'info')],
    'temporal-bucket': [('CQL_TIME_BUCKET_LIMIT', 'info'),
                        ('CQL_TARGET_REQUIREMENT', 'info')],
    'temporal-correlation': [('CQL_TIME_WINDOW_RUNTIME', 'warning'),
                             ('CQL_CORRELATION_CAPABILITY', 'info'),
                             ('CQL_TARGET_REQUIREMENT', 'info')],
}
for name, diagnostics in expected.items():
    canonical = (folder / (name + '.cql')).read_text().rstrip('\n')
    modes = [('generate', '--request', folder / (name + '.request.json')),
             ('check', '--file', folder / (name + '.cql'))]
    for mode, option, path in modes:
        for strict in (False, True):
            command = ['cqlmatic', mode, option, str(path), '--json']
            if strict:
                command.append('--fail-on-warning')
            run = subprocess.run(command, capture_output=True, text=True, env=isolated)
            result = json.loads(run.stdout)
            assert result['outcome'] == 'ready', result
            assert result['validation']['status'] == 'accepted', result
            assert result['validation']['execution'] == 'not-run', result
            assert [(d['code'], d['severity']) for d in result['diagnostics']] == diagnostics
            assert run.returncode == int(strict and any(s == 'warning' for _, s in diagnostics))
            if mode == 'generate':
                assert result['query'] == canonical, name
print('All six requests and rendered queries passed offline checks.')
PY
```

For existing endpoint cases, run:

```sh
cqlmatic generate --request examples/endpoint-classify.request.json --json
cqlmatic generate --plan examples/process-count.plan.json --json
```

Both are ready with exit 0; classification is an ordered case with explicit fallback, and process grouping emits informational `CQL_GROUPBY_LIMIT`.

## All nine recipes

[recipes.jsonl](recipes.jsonl) contains one complete request for each recipe, in catalog order. All nine return ready with exit 0 under the default warning policy:

```sh
cqlmatic generate --jsonl < examples/query-reference/recipes.jsonl
```

Each ID is `recipe-` followed by the recipe name. Grouped recipes and exact distinct retain informational grouping ceilings; join-pivot and sequence add informational join and correlation notes. With no saved inventory, no recipe carries a warning, so `--fail-on-warning` also leaves the stream at exit 0; a saved inventory adds its own blocking warnings about these invented sources. The requests are synthetic, with no pack or deployment observations. See [recipe parameters and lowering](../../docs/QUERY-REFERENCE.md#all-nine-recipes).

## Negative boundaries

Negative boundary examples (each returns exit 1, without a generated ready query). Windows PowerShell 5.1 and PowerShell before 7.3 remove the double quotes inside these arguments. There, use `check --file FILE` or `generate --request FILE` instead.

```sh
cqlmatic generate --intent 'count events where a equals 1 and b equals 2 or c equals 3' --json
cqlmatic generate --intent 'show events where user is not "admin"' --json
cqlmatic check 'user=?who' --json
cqlmatic check 'regex("x",field=user) OR user="admin"' --json
cqlmatic check 'defineTable({true},name="t",include=*) | join({true},field=user)' --json
cqlmatic check 'correlate(A:{true},aggregation=[N:{collect([user],multival=false)}])' --json
```

Expected outcomes respectively: needs-context (`CQL_INTENT_UNRESOLVED`), needs-context (`CQL_INTENT_UNRESOLVED`), unsupported (`CQL_UNSUPPORTED_PARAMETER`), invalid (`CQL_FUNCTION_FILTER_COMPOSITION`, a function call inside `or`), invalid (`CQL_TABLE_JOIN_CONFLICT`), unsupported (`CQL_UNSUPPORTED_CORRELATION_ROWS`). Other advisory diagnostics can accompany these failures. An unsupported result is a coverage boundary, not a universal vendor-language rejection.

`cqlmatic check 'sort(user,limit=max)' --json` returns ready under the default warning policy. The `max` alias uses the target's `StateRowLimit`; it does not mean unlimited results. Saved-result assessment reports the effective ceiling as unverified when the target value is unknown.

Inspect the diagnostics, informational notes included, before adapting examples. In particular, all grouping limits remain finite in practice; arrays can have gaps/stale indices; joins/lookups can retain nullable outputs; declared tables cannot coexist with join/selfJoinFilter; temporal windows/order/capability depend on the selected execution target. The bucket example's neighbor follows the resulting sorted rows and is not an implicit per-host previous-bucket calculation.
