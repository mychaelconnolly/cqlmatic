# Assess a saved search result

`assess` inspects a saved MCP result, the exact query supplied by the caller, and an optional environment pack. It is offline: it does not execute CQL, retrieve another page, verify the execution target/window, or attest that the supplied result came from the query. The calling analyst or agent owns that binding. Follow the [MCP workflow](MCP-COMPANION.md) to retain the exact executed bytes, confirmed target, UTC window, and entire unedited response.

## Inputs and modes

Choose exactly one mode:

```sh
cqlmatic assess --request examples/assess.request.json --json
cqlmatic assess --query-file .local/query.cql --result .local/mcp-result.json --pack .local/pack.json --json
cqlmatic assess --jsonl < .local/assess.requests.jsonl
```

The first example is runnable offline and synthetic. Operational paths in the other commands are caller-supplied protected files. `--query-file` and `--result` are required together. `--request` takes `{schema_version:1,id?,query,result,context?}`, where `result` is the **entire** saved MCP JSON value. It is not just a row array. See [contracts](CONTRACTS.md#result-assessment) and `cqlmatic --schema assess` for request/result subschemas. File arguments accept `-` for bounded stdin, but one stdin stream cannot independently supply both query and result.

Assessment automatically reuses a matching confirmed Full or Quick inventory's active pack and can fill an otherwise unspecified target. `--inventory-state FILE` selects a different protected inventory; `--pack FILE` keeps an explicit validated snapshot primary. Neither option triggers refresh. A request's optional `context.environment` must agree with the selected pack. Inventory identity is checked for each request or JSONL row before opening its active snapshot; foreign inventory is skipped with a notice. A missing default inventory is benign, while an explicitly selected missing state or broken matching active snapshot fails closed, including when an explicit pack was supplied. A malformed default can be ignored with a notice when a valid explicit pack is supplied; unsafe protected paths still fail closed.

Assessment never captures Quick leads or turns saved-query ledger counts into population rates. It does not run generation/checking's complete grounding policy: `require_observed` or `confirmed_fields` in the shared context are not an assessment acceptance gate. Run `generate`/`check` separately with the intended policy. `--fail-on-warning` and mixed-kind acceptance flags are not assess options.

The query must fit the implemented parser, but assessment is not a substitute for generation/checking or its full grounding policy. A parsed stage with unsupported arguments, unresolved parameters, or an incomplete output model produces scoped uncertainty. Recognized dynamic writes can instead carry an informational limitation while the known checks continue. Resolve known static defects before execution.

## Accepted saved-response shapes

A completed bare result is an object with a `result` array of objects. A failed hosted answer instead has a `result` object with a non-empty `error` string; see [hosted search outcomes](MCP-COMPANION.md#how-to-tell-whether-a-hosted-search-finished):

```json
{"result":[{"_count":"24"}]}
```

Optional bare-result keys are `trace_id` (string), `metaData`/`metadata` objects, `error`/`errors`, and recognized completeness indicators. Unknown top-level fields are rejected. A raw row array, a `rows` wrapper, or a reconstructed summary is not the contract.

The standard MCP text envelope must contain exactly one `{type:"text",text:STRING}` content item. Optional `isError` must be boolean (omission means false); optional `structuredContent` must equal the parsed text JSON. Nested envelopes and extra envelope fields are rejected. For example:

```json
{"content":[{"type":"text","text":"{\"result\":[{\"_count\":\"24\"}]}"}],"isError":false,"structuredContent":{"result":[{"_count":"24"}]}}
```

Saved-result files may contain whitespace-separated identical JSON repeats produced by a host display. Differing copies or duplicate object keys fail closed. Assessment **requests**, including JSONL records, still require one JSON document with unique object keys, including inside `result`. If the host saved a large response to a file, pass that file directly; never retype or trim it.

Timeout/deadline text, tool errors, incomplete flags and malformed metadata/rows cannot become successful empty observations. Recognized completeness indicators are evaluated both at top level and inside metadata; flags are conservative, including floating-point values that decode to zero. Any non-null top-level or metadata `error`/`errors` value is treated as a tool error. A non-empty `result.error` string is classified from that string alone: the hosted cutoff is a timeout, and other errors are tool errors, regardless of `isError` or keys inside `details`. Normalization validates shape and flags, not the remote search's completeness.

The raw result-file limit is 8 MiB. Full request/JSONL input is limited to 1 MiB, so a larger permitted saved result should use the file-pair mode. At **10,000 or more rows**, assessment is inconclusive (`RESULT_ROW_LIMIT`); discovery rejects such a response rather than activating a pack, except a field listing of up to 20,000 rows. The common normalizer does not itself impose that row-count rule.

## Result fields and outcomes

| Field | Meaning |
| --- | --- |
| `schema_version`, `id` | Version `1` and successfully decoded optional request ID. |
| `outcome` | `no-findings`, `advisory`, `inconclusive`, or `error`. |
| `query_sha256` | SHA-256 of the supplied query's exact UTF-8 bytes; whitespace/newlines matter. A byte order mark at the start of the file is not part of the query. |
| `rows` | Number of normalized result rows, not necessarily total matches. |
| `caps` | Known numeric limits as `{stage,cap,defaulted}`; includes nested dependencies and is not an execution trace. Limits with unknown numeric values are omitted here and reported in findings. |
| `columns` | Map from inspected output-column name to `{present,null,empty}` counts; at most the first 1,000 columns by name. |
| `findings` | Diagnostics with severity/code/message and optional location/reference. |

`present` counts rows containing the key, including null and empty string. `null` counts explicit JSON null and `empty` counts exactly `""`. Missing is `rows - present`. The inspector uses known query outputs where available, otherwise the union of keys present in the returned rows. It lists at most 1,000 columns and at most 1,000 `RESULT_NULL_FIELDS` findings, in alphabetical order. `RESULT_COLUMN_REPORT_LIMIT` reports any truncation.

| Outcome | Exit | Meaning |
| --- | --- | --- |
| `no-findings` | 0 | No adverse finding from these checks. Informational findings can still be present. |
| `advisory` | 1 | Inspect an observed issue, such as zero count, missing/null output, or sampled key coverage. |
| `inconclusive` | 1 | The result cannot settle a check, including empty rows, timeout, incomplete payload, or an unverifiable ceiling. |
| `error` | 2 | Bad request/query/JSON, incompatible pack, or another assessment error. |

For example, one returned row can produce `no-findings` and exit 0 with `RESULT_COMPLETENESS_UNATTESTED`. This leaves completeness unverified. An empty list and a structured timeout both exit 1, with `RESULT_EMPTY` and `RESULT_TIMEOUT` respectively. Read the finding before deciding whether to run a positive control or narrow the window. Preserve the original error response if a tool failed.

When multiple findings apply, severity of the **outcome** is `error` > `inconclusive` > `advisory` > `no-findings`; it is not derived by counting diagnostic severities. A normal assessment includes informational `RESULT_COMPLETENESS_UNATTESTED`, even for `no-findings`. Adapter-level parse failures can return an error result without that informational finding. Global I/O/configuration errors can instead return only a diagnostic on stderr; see [stream framing](CONTRACTS.md#streams-and-errors).

`query_sha256` does not prove the caller executed that query. The saved-response normalizer hashes the bytes it receives. In the assess core, a request's JSON `result` is reserialized before normalization: that internal raw digest describes the reserialization, **not original MCP wire whitespace/order**. `AssessResult` exposes the query digest, not a wire-response digest. Preserve the original protected capture separately when exact response bytes matter.

## How to report zero results

A positive control shows that some events were visible. Even a high count can come from a single day. Within the authorized limits, keep the same identity, source and window. Remove the selective filter or field and check the count and time range together. Use `min(@timestamp)` across the control events. The oldest row in a limited result can be much newer.

```cql
#repo=orchid | stats([count(as=events), min(@timestamp, as=oldest), max(@timestamp, as=newest)])
```

If the count is zero, the result remains inconclusive. Otherwise, check the original field and value. Compare the oldest event with the requested start. Retention can remove older events, some events arrive late and your access scope can hide events throughout the window. Even the oldest and newest timestamps cannot rule out gaps between them.

Report the requested window and the range you observed. For example, “No matches in visible data. We searched June 1 through 7 UTC. The control returned events only from June 5 through 7. Coverage before June 5 is unknown.”

Both endpoints of a Falcon event search are inclusive. An event at a shared boundary appears in both searches. Start the next window one millisecond after the previous one ends. For overlapping windows, count distinct `@id` values across the combined events. With many distinct values, [`count()` can return an estimate](https://library.humio.com/crowdstrike-query-language/functions-count.html).

## Checks and their limits

| Finding | Interpretation and next action |
| --- | --- |
| `RESULT_EMPTY` | Zero returned rows are inconclusive; inspect source, window, field semantics, and failures. Run a positive control: drop the selective filter or field and confirm a non-zero count before concluding no matches. |
| `RESULT_ZERO_COUNT` | Every returned row has integer zero or string `"0"` in the same recognized count column. Run a positive control before concluding no matches. Counts are tracked through known aggregate outputs with one producer per name. |
| `RESULT_NULL_FIELDS` | An expected output column has missing, null, or empty-string values. Check the intended fields and nullable transforms. A field listed for the source may be blank on the selected event kind. Compare field counts for that kind and inspect actual values. A present field can contain an empty string. |
| `RESULT_SPARSE_COLUMNS` | A raw result includes fields with missing, null, or empty-string values. One informational finding gives the total and names up to three of the least filled fields. |
| `RESULT_UNEXPECTED_COLUMNS` | The result includes columns outside a fully known output set. Confirm the executed query and use its complete saved response. |
| `RESULT_KEY_COVERAGE` | A relevant source key has a recorded coverage fraction below one. For sources with mixed or incompletely enumerated record kinds, the fraction is informational and describes the whole source. |
| `RESULT_CAP_REACHED` | A visible result or collected list reached a recognized cap; severity depends on requested size versus completeness ceiling. |
| `RESULT_CAP_EXCEEDED` | The result has more rows or groups than the query can produce. This includes one-row aggregates such as `count()` and earlier limits still in effect. Confirm the executed query and use its complete saved response. |
| `RESULT_UPSTREAM_CAP_UNVERIFIED` | Returned rows cannot establish the effect of a limit. Informational for countable `limit=max` results below the function's documented default, and for a final `groupBy` below its cap whose sub-aggregation may leave a group without a row. |
| `RESULT_QUERY_COVERAGE` | A parsed stage or dependency has unresolved/unsupported arguments, parameters or stream/output effects, or more than one producer for an aggregate output name. The assessment is inconclusive for that scope; later source replacement does not erase the finding. |
| `RESULT_OUTPUT_COVERAGE` | A recognized operation writes dynamically named columns. Informational: known columns and other checks continue, but the result does not certify a complete output schema. |
| `RESULT_ROW_LIMIT` | At least 10,000 rows; the MCP path may not contain every row. |
| `RESULT_COLUMN_REPORT_LIMIT` | More than 1,000 columns were inspected. Informational: `columns` and `RESULT_NULL_FIELDS` list only the first 1,000 by name, and the outcome still reflects every column. |
| `RESULT_TIMEOUT` | Inconclusive. The hosted cutoff means accepted but cut off without rows; narrow the query or window and run again. The job cannot be checked later. |
| `RESULT_ERROR` | Inconclusive. For recognized hosted responses, assessment distinguishes rejection before the search ran from a polling failure after it started. [Read the reason](MCP-COMPANION.md#read-why-a-search-was-refused-or-failed) in Falcon's log. For a rejection, check the CQL and search target. For a polling failure, check required lookup files, resources, and permissions. |
| `RESULT_INCOMPLETE`, `RESULT_SHAPE` | Completeness or shape failed normalization; inconclusive. If `structuredContent` and the text disagree, save the complete original answer again unchanged, including any trace ID. Never edit one copy to match the other. |
| `RESULT_JSON`, `RESULT_QUERY_PARSE`, `REQUEST_VERSION`, pack errors | Invalid saved JSON, unsupported parser input, wrong version, or incompatible snapshot; fix the specific error. |

Coverage inspection requires exactly one pack source for each inspected context. Relevant keys include filter fields, match discriminators, grouping and ranking keys, and time-series split fields. Simple copies and renames keep the original field's rate. So do `lower`, `upper`, `replace` and `text:trim` when they read a single field and write back to it, and `lowercase` when it changes only values or a single field keeps its name. Those operations still need an input value. A replacement from a constant, `default`, `coalesce`, `if`, `format` or `concat` ends the previous field's coverage for later reads. After a `case`, a later key uses the original rate only if each branch keeps that key's origin. Earlier reads still count, including a field check in a `case` condition. Primary queries, independent subqueries and declared tables keep their own source context. Qualification uses the pack's recorded rates and can suggest up to five observed sibling fields under the same parent. For mixed kinds, one source-wide rate cannot measure presence in a particular kind. See the record-kind checks in [coverage](COVERAGE.md).

Output and count checks follow the final visible lineage. Projection and aggregation retire fields they do not retain; renaming a known count carries its count meaning, while overwriting it with a value or a possibly colliding dynamic write can remove that meaning. Composite aggregate pipelines use their final outputs, including later renames, drops and overwrites. `array:drop` and `array:rename` of a literal flat array such as `a[]` stop at the first index gap, so only the expected elements from `a[0]` up to the first index without one are retired, or expected under the new array name with their count meaning. Other expected elements are left as they were: one after a gap, a structured member such as `a[0].x`, any element when the array argument lacks `[]`, and a destination's existing elements beyond the moved ones. `range()` is a numeric max-minus-min reducer, so a zero range is not a zero event count.

List the field names explicitly in `select` and `table` to retain columns and counts. A repeating `regex` leaves the output set open because captures can appear under their plain names or as array elements. Dynamic parsing and enrichment remain conditional. For example, `parseJson()` can write unknown field names, and a disjoint explicit prefix narrows which existing fields it can overwrite. `kvParse` preserves or overwrites existing fields according to its parameters. `RESULT_OUTPUT_COVERAGE` records this limitation.

Caps belong to the stream or nested dependency that produced them. A cap in an independent query or a table subquery cannot be measured by counting unrelated outer rows. Source replacement starts a new result stream; reading a declared table brings that table's known outputs and dependencies into the new stream. A final row limit does not prove an earlier grouping, collection, series or join stage was complete.

### Cap defaults recognized by this version

These are the assessor's bundled assumptions, not measurements of a particular server's current configuration. `defaulted` distinguishes omitted from explicit limits. A `max` sentinel can still depend on target configuration and memory.

| Stage | Default cap | `limit=max` | Main limitation |
| --- | --- | --- | --- |
| `groupBy` | 20,000 groups | Target `GroupMaxLimit`; effective numeric value unknown | Group/memory ceiling; outer row count may hide earlier loss. |
| `top` | 10 | Not in this profile | Returned ranking/optional rest row, not all values. |
| `sort`, `head`, `tail`, `table` | 200 | Target `StateRowLimit`; effective numeric value unknown | Requested output size or configured row ceiling; earlier lossy stages remain unverified. |
| `timeChart` with `series`, `bucket` with nonempty `field` | 10 series | Not in this profile | Row count does not count series. |
| `collect` | 2,000 values per group | Not in this profile | Collected values, not outer-row count. |
| `join` | 100,000 subquery rows | Not in this profile | Subquery rows cannot be counted from the outer result. |

The function profile and query validator still determine which argument forms can be generated/checked. The assessor cannot infer a verified numeric maximum merely because the parser accepts a sentinel. See [function contracts](QUERY-REFERENCE.md#function-contracts).

- Reaching an **explicit requested** `sort`/`head`/`tail`/`table`/`top` integer size is informational. Reaching a default size or a numeric `groupBy` cap at the final visible stage is inconclusive. Exactly 200 rows in a plain event search, including one ending in `select`, are consistent with the [implicit display limit](https://library.humio.com/crowdstrike-query-language/functions-select.html). Append `count()` to count matches or use a larger explicit `tail`. `check` gives an informational `CQL_IMPLICIT_TAIL` note for standard event searches.
- A final stage that returns more rows than its limit allows (plus the optional `top` rest row) contradicts the supplied query and is inconclusive with `RESULT_CAP_EXCEEDED`, including `head(0)` with returned rows. The same check applies to an earlier top-level `head`, `tail`, `sort`, `table`, `top` or one-row-per-group `groupBy` limit, written directly or assigned (such as `a := table([a], limit=1)`), when every later stage is one of: a filter without function calls (including an `OR` of such alternatives), `select`, `drop`, `rename` (also assigned, as in `c := rename(a)`), `head`, `tail` or `sort` without nested calls, or an assignment of an expression without calls. That limit keeps its intermediate finding. After any other later stage, more rows than an explicit earlier limit allows is an inconclusive `RESULT_UPSTREAM_CAP_UNVERIFIED`: the stage is not proven to keep rows within the limit, and some stages (an appended aggregate row, a split) can legitimately exceed it. A stage that replaces the source ends the earlier limit.
- A `groupBy` limit counts groups. When its sub-aggregation outputs at most one event per group, each row is a group. When a group can return several rows (for example `function=tail(3)` or `function={tail(3)}`), the final cap counts distinct grouping-key tuples, but only when every key is a plain field name and every sub-aggregation is on a fixed list. An array, indexed or wildcard key, or a row that lacks the key but holds another spelling of the same data (such as `a.x` or `a[0]` for key `a`), leaves the group count unverified; a key absent from a row with no such spelling counts as its own value. The list is `head`, `tail` and `sort`, which pass events through, and `top`, `collect`, `table`, `selectLast`, `selectFromMax`, `selectFromMin`, `count`, `sum`, `avg`, `min` and `max`. None of their outputs (including `as` aliases and default names) may refer to the same data as a grouping key: array elements, structured members and wildcards of a key count, so `count(as="a[0]")`, `count(as="a.x")` and `count(as="a*")` all conflict with key `a`. An inline pipeline also qualifies when every step is a literal or wildcard comparison filter or such a call. No argument anywhere may contain a nested call or pipeline. Any other sub-aggregation, including nested pipelines, regular-expression or parameter filters, assignments, branches, source replacement and unlisted functions, leaves rows unable to identify groups, and the final cap is an inconclusive `RESULT_UPSTREAM_CAP_UNVERIFIED`.
- `sort`, `head`, `tail` and `table` with `limit=max` use the target's unknown `StateRowLimit`. When every later stage preserves the returned rows, a count below the [documented default](https://library.humio.com/crowdstrike-query-language/functions-sort.html) of 200 rows gives an informational finding with the count and the bound. At or above 200, after a stage with unproven row effects, or in a nested query, the finding remains inconclusive. The unknown maximum is omitted from the numeric `caps` list.
- `groupBy(limit=max)` uses the target's unknown `GroupMaxLimit`, which is omitted from `caps`. When the returned rows account for the groups and the count is below the [documented default grouping limit](https://library.humio.com/crowdstrike-query-language/functions-groupby.html) of 20,000, assessment gives an informational finding with the observed count and the bound. At or above 20,000, or when the groups cannot be counted, the finding remains inconclusive. Memory limits can truncate earlier, and `RESULT_COMPLETENESS_UNATTESTED` still applies.
- A `limit=max` on a stage without a `max` sentinel in this profile, or a limit that is not a literal non-negative integer (for example negative or parameterized), is an inconclusive `RESULT_UPSTREAM_CAP_UNVERIFIED` and is omitted from `caps`.
- Aggregates outside this table whose bundled parameter data documents a default row or group limit, such as `selfJoin`, `fieldstats` and `transpose`, are inconclusive with `RESULT_UPSTREAM_CAP_UNVERIFIED` whether that limit is written or omitted.
- A top-level `groupBy` can use the returned rows to show a count below its limit when its sub-aggregation emits a row for each group and later stages keep all rows. For a group that can emit several rows, assessment counts distinct groups while the keys are visible. If a later stage hides a key, the number of rows is an upper bound on the number of groups. The default `count()`, an inline pipeline ending in `count()` with optional field assignments, and lists such as `function=[]` and `function=[count(), max(x)]` qualify. A single `max(x)` can omit a group whose events lack a numeric `x`. That group still counts toward the limit, so a final `groupBy` below its numeric or default limit gets an informational finding. Write `function=[max(x)]` to keep a row for each group, as described in the [stats function reference](https://library.humio.com/crowdstrike-query-language/functions-stats.html).
- Later field computations can keep groups visible. A `case` can also keep groups visible when it has a catch-all and every branch preserves rows and grouping keys after its read-only condition. An unverified limit finding names the first later stage that can hide rows or grouping keys. A later `head`, `sort` or `table` qualifies only when the returned rows are below its numeric or default limit. With `limit=max`, use 200 rows for this check. A filter, a stage that merges rows such as `top`, or an unproven row effect leaves the cap inconclusive. A later `tail` needs timestamps, which grouped rows can lack. Nested grouping limits remain inconclusive.
- Series-limiting stages cannot be proved complete by counting result rows; numeric/default series caps remain inconclusive.
- A final plain `count()`, including an alias, immediately after a one-row-per-group `groupBy` can measure the groups. Use `groupBy([field], function=[], limit=max) | count()` to count distinct groups directly. For `groupBy(limit=max)`, a count below 20,000 is informational. A finite cap reached by the count is inconclusive. When an explicit final `sort` returns the full requested ranking size within the known group limit, or with `groupBy(limit=max)`, use the same filters and grouping with `limit=max`, then replace the sort with `| count()` to check the upstream groups. If a one-row-per-group ranking returns more rows than its numeric group limit permits, assessment reports `RESULT_CAP_EXCEEDED`.
- An enrichment such as `match(strict=false)` with its default single match, non-repeating `regex(strict=false)`, non-strict `ioc:lookup`, `reverseDns`, `asn` or `kvParse` can leave the group count visible. A directly nested `table` under `groupBy` has room in each group when the entire visible result is below the per-group limit. On stored events, `min(@timestamp)` and `max(@timestamp)` can keep a row per group through a later projection or sort when earlier stages preserve the stored timestamp.
- `collect` counts values in visible arrays or newline-delimited strings. A count below the requested size or the default of 2,000 satisfies the value limit check. For the default limit, later stages must preserve all rows. At half the documented [memory limit](https://library.humio.com/crowdstrike-query-language/functions-collect.html), collected text makes the result inconclusive. The thresholds sum all collected fields in a row and are 5 MiB at the top level and 512 KiB elsewhere. A hit on a requested value size is informational. A default hit or an uncountable list is inconclusive. A row without the collected field counts as zero when another row shows a countable list and the query still preserves the field. A missing collected `@timestamp` remains uncountable. Values are unobservable with `multival=false` or a non-newline separator, and after an assignment to the collected name. A later aggregate keeps them countable only through an output that copies the value: a key of `groupBy`, `bucket` or `top`, a `timeChart` series, a field of `table` or `selectLast`, or an `include` field of `selectFromMax`/`selectFromMin`. Under `stats`, `groupBy`, `bucket` or `timeChart`, a sub-aggregate qualifies only if it is one of those selectors naming the field, alone or in an inline pipeline of comparison filters, `head`, `tail` and `sort`. Every other aggregate output counts as a new value even when its name equals the collected field, including names an aggregate can compute (`_count`, `_bucket`, `_sum`, `_max`, `percent`), `as` aliases, reducers such as `count(_count)`, another `collect`, and nested `stats`. Names are compared by overlap, not spelling. An output, alias, assignment or rename that can refer to the same data as the collected field rewrites it unless it is that exact field copied unchanged. Overlapping names include array forms (`b[]`, `b[0]`, `b[1]`), structured members (`b` and `b.x`) and wildcards. For example, `array:union(..., as=b)` producing `b[]` rewrites a collected `b[0]`. These stages mark the list uncountable for good when they remove or rename away a collected field, so a name recreated later is not counted: a projection or `include` that does not keep the field exactly, `drop`, `array:drop`, `array:rename` to a new name, `lowercase` field renaming, a rename other than an exact rename of the field itself, and an unassigned aggregate that does not output it. An aggregate assigned to a new name (such as `c := table([b])`) is not covered: the collected name is not marked as gone there, so a later stage that recreates it is not detected. After `case`, `match` or `OR` branches, a list stays countable only if every surviving branch still holds it; a branch that replaced its source does not.
- Numeric/default join subquery limits remain inconclusive.

Adding a final row limit does not repair upstream loss. Conversely, an informational ceiling finding is not a new adverse outcome by itself. Keep static grouping diagnostics, assessment findings, and remote execution metadata separate.

## Offline outcome examples

These requests illustrate assessment behavior without any tenant contact:

```json
{"schema_version":1,"query":"count()","result":{"result":[{"_count":"24"}]}}
```

Expected `no-findings`, exit `0`, with informational completeness finding.

```json
{"schema_version":1,"query":"count()","result":{"result":[{"_count":"0"}]}}
```

Expected `advisory`, exit `1`, with `RESULT_ZERO_COUNT`.

```json
{"schema_version":1,"query":"count()","result":{"result":[]}}
```

Expected `inconclusive`, exit `1`, with `RESULT_EMPTY`.

```json
{"schema_version":2,"query":"count()","result":{"result":[]}}
```

Expected `error`, exit `2`, with `REQUEST_VERSION`. Runtime checks the supported version even when a shape validator accepts the integer.

Save each as a request file for `assess --request FILE --json`, or put one request per line through `--jsonl`. Assess JSONL preserves decoded IDs, continues after record errors, and returns the highest exit. For a live answer, report the intended query/target/window, actual returned evidence, findings and unresolved limits; `no-findings` never attests search completion or analytic correctness.
