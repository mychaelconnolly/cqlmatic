# Query authoring reference

This is the executable authoring surface of profile `cqlmatic-ngsiem-core-v3`, schema version 1. It describes construction and offline checks, not the entire CrowdStrike Query Language (CQL). Start with [the workflow](FLOW.md) and [assurance boundaries](COVERAGE.md). Use [contracts](CONTRACTS.md) for command framing and [result assessment](RESULT-ASSESSMENT.md) after execution. A `ready` result means the implemented checks passed; execution is still `not-run`. It does not establish field meaning, vendor compiler parity, target capability, execution completeness, or the accuracy of unrestricted English interpretation.

The owning definitions are [contracts.rs](../src/contracts.rs), [plan lowering](../src/language/plan.rs), [bounded English](../src/language/english.rs), [raw parser](../src/language/parser.rs), [static checks](../src/language/validate.rs), and [function resolution](../src/catalog.rs). [GenerateRequest JSON schema](../schemas/generate.json) is the machine-readable contract. Unknown fields are rejected in request/plan objects; JSON `null` is not a scalar literal.

## Choose an input

```sh
cqlmatic generate --request examples/generate.request.json --json
cqlmatic generate --plan examples/process-count.plan.json --json
cqlmatic generate --recipe threshold --params examples/threshold.params.json --json
cqlmatic generate --intent 'count events by ComputerName from "example_endpoint" event ProcessRollup2' --json
cqlmatic check --file examples/query-reference/aggregation-rate.cql --json
cqlmatic check '#repo=example_endpoint | count()' --json
```

`--file FILE` and `--request FILE` work the same in every shell. Windows PowerShell 5.1 and PowerShell before 7.3 remove the double quotes inside an inline query or intent, so CQLmatic judges other text than you typed.

A full request has `schema_version: 1`, `input`, optional `id` (default absent), and optional `context` (default `{}`). Input is exactly one of:

- `{"mode":"plan","plan": PLAN}`.
- `{"mode":"recipe","request":{"recipe": ID,"params": PARAMS}}`.
- `{"mode":"english","text": TEXT,"source": SCOPE}`.

Context supports optional `environment`, `execution_context_id`, `confirmed_fields: []`, `require_observed: false`, `accept_mixed_record_kinds: false`, and `accept_partial_coverage: false`. The CLI merges `--require-observed`, `--accept-mixed-record-kinds`, and `--accept-partial-coverage` with request context; `grounding.policy` reports the effective values on every analysis outcome. Confirmed fields record caller-supplied context, not observations. Use the environment/grounding workflow for strict evidence; do not add confirmations merely to clear a diagnostic. CLI target selection for API or MCP execution is separate from query source scope: `#repo` filters rows inside the selected API/MCP target; it does not choose that target, switch tenants, authorize access, or establish repository availability.

Strict grounding normally requires qualifying source and field provenance with `complete`, `observed-only`, or `reconciled` coverage. `--accept-partial-coverage` also accepts positive, current source/field observations whose deployment provenance is marked `partial`; `CQL_PARTIAL_COVERAGE` retains the affected field, retrieval date and observation window (or identifies an unrecorded window). It does not accept stale, absent, nonobserved, ambiguous-source or mixed-record-kind evidence. With or without strict grounding, `CQL_UNMAPPED_SOURCE` names a `#repo` or `#type` selection that matches no mapped source, names mapped selectors, and says when an unmatched value is the target view's name. A leading list of exact names gets this warning when none matches the map. If only some are missing, `CQL_PARTIAL_SOURCE_MATCH` names those alternatives without blocking. In ordinary mode, `CQL_UNMAPPED_FIELD` compares deployment fields against sources that match a named selector and overlap the query's scope, or all sources for an unscoped query. A comparison with a source selector field that the query already wrote filters the query output. It does not select a source. Filters on `#Vendor`, `#event.module`, `#event.dataset`, `#event_simpleName` and other stored tags can narrow the comparison. With only tags or exclusions, missing fields receive `CQL_INCOMPLETE_MAP`. Likely field misspellings still block when a confirmed source lists the similar name. A near miss of a tag value that leaves no matching source in a complete listing gets `CQL_UNMAPPED_SOURCE`, except that event name suggestions are advisory. A fielded source that matches both selectors takes precedence over broader fielded sources. Broader fielded sources can cover fieldless children. Quiet fieldless sources do not prevent a comparison when a candidate has fields. Fields measured and not observed are reported with their recorded window. When the inventory already counted events or a saved search returned rows for the missing selector, `CQL_INCOMPLETE_MAP` gives the next measurement step. The unmapped source and field diagnostics are [blocking warnings](#blocking-warnings) and produce `needs-fix` until resolved or accepted. They require a selected map.

Inspect `grounding.basis` for each read's evidence and any `CQL_UNMAPPED_FIELD skipped` reason, such as a parameterized `in()` source selector, metadata, a recorded kind field, missing source or field coverage, a documented parent or an array element record.

If the map lists only the tag or only the plain field, the warning names that form, its evidence and the selected sources that list it. Plain `repo`, `type`, `kind`, and `error` fields have independent platform tags. For an unlisted field, check names a nearby field of the selected sources or gives an `env inspect` command. When a selected source has no field records, or an incomplete listing without current evidence of either form, the advice is nonblocking `CQL_INCOMPLETE_MAP`. A form that only an older run observed is not current evidence. Any suggested measurement is scoped to such sources with partial listings. Otherwise the advice is blocking `CQL_UNMAPPED_FIELD`. In ordinary mode, a [bound parser's declaration](INVENTORY.md#parser-catalog-declarations-and-review) of the requested form outweighs another form without a current observation. The parser notice then names both forms. In strict mode, either warning accompanies the existing grounding requirement. When the newest complete listing provides sufficient evidence, `CQL_INCOMPLETE_MAP` also dates a field's earlier observation.

`CQL_VALUE_CASE` warns in ordinary mode when a case-sensitive `=`, `!=` or `in()` literal matches a selected field's sampled string only after folding ASCII letter case. The warning omits the samples and is advisory. Use the intended spelling or choose case-insensitive matching where appropriate. `--fail-on-warning` returns exit 1 for a warning even when the outcome is `ready`. Tag fields (`#...`) are excluded from `CQL_VALUE_CASE`. If the selected map lists a field but lacks sampled strings to check its case-sensitive text comparison, ordinary and strict checks put the field in `grounding.values_not_compared` without a warning.

Generation and checking reuse matching active inventory in Full or Quick mode; `--inventory-state FILE` selects another protected state, and an explicit `--pack FILE` stays primary with matching active/ledger safeguards. An inventory can fill otherwise unspecified target context but cannot replace explicit identities. Ordinary mixed or incompletely sampled kinds produce informational `CQL_RECORD_KIND_NOTICE`, including nested queries. Strict observed mode instead requires kind context or explicit mixed-kind acceptance, retaining `CQL_RECORD_KIND_AMBIGUOUS` as an error or accepted warning. An informational notice alone does not trigger `--fail-on-warning`.

## Common mistakes in first drafts

CQL is not SQL or SPL: write the form in the middle column, not the one on the left.

| Does not work, or answers something else | Write | Why |
| --- | --- | --- |
| `a=1 OR cidr(ip, subnet="10.0.0.0/8")` | `case { a=1; cidr(ip, subnet="10.0.0.0/8") }` | `AND`, `OR` and parentheses join filters, never functions. A function is a step of its own between pipes. |
| `#type=a x=1 or #type=b y=2` | `(#type=a x=1) or (#type=b y=2)` | `or` binds tighter than a space. Without parentheses this reads `#type=a (x=1 or #type=b) y=2`. |
| `sent > received`, `test(a > 1 and b > 2)` | `test(sent > received)`, `test(a > 1) \| test(b > 2)` | A filter compares a field with a constant. `test()` takes one comparison. |
| `if(code=200, then="ok", else="bad")` | `if(code == 200, then="ok", else="bad")` | `=` belongs in filters, `==` in expressions. |
| `round(a/b)`, `math:abs(b-a)` | `r := a/b \| r := round(r)`, `d := b-a \| d := math:abs(d)` | A function takes the name of a field. Assign a calculation first. |
| `parseTimestamp("yyyy-MM-dd", field="2026-01-31")` | `t := "2026-01-31" \| parseTimestamp("yyyy-MM-dd", field=t, timezone="UTC", as=edge)` | `field=` names a field, not a value. |
| `formatTime("yyyy-MM-dd", field=@timestamp)` | `formatTime("%Y-%m-%d", field=@timestamp, as=day)` | `formatTime()` takes `%` codes, `parseTimestamp()` takes letters. |
| `count(code=500, as=errors)` | `groupBy(host, function=[count(as=all), {code=500 \| count(as=errors)}])` | An aggregate takes no condition. A small pipeline in braces does. |
| `groupBy(k, function=[sort(@timestamp), neighbor(x, prefix=p)])`, `partition(by=k, ...)` | `groupBy(k, function={sort(@timestamp, order=asc, limit=max) \| neighbor(x, prefix=p)})` | Functions in a list run side by side. A pipeline in braces runs in order, for each key. |
| `sort(n) \| head(10)`, `top(k) \| head(3)`, `sort(n) \| table([k, n])` | `sort(n, order=desc, limit=10)`, `top(k, limit=3)`, `table([k, n], sortby=n, order=desc, limit=10)` | `head()`, `tail()` and `table()` go by time, not by the order of `sort()`. |
| `sort(n)`, `table([a, b])`, or a search that ends in `select([a, b])`, to get every row | `sort(n, limit=max)`, `table([a, b], limit=max)` | All three show 200 rows unless told otherwise. `groupBy()` keeps 20,000 groups. |
| `groupBy([], function=[sum(n), count()])` | `stats([sum(n), count()])` | Without a key `groupBy()` returns nothing. |
| `floor(x)`, `sqrt(x)`, `abs(x)`, `md5(x)`, `trim(x)`, `hour(t)` | `math:floor(x)`, `math:sqrt(x)`, `math:abs(x)`, `crypto:md5([x])`, `text:trim(x)`, `time:hour(t)` | Many functions have a prefix. |
| `values(x)`, `dc(x)`, `median(x)`, `variance(x)`, `bin(1h)` | `collect(x)`, `count(x, distinct=true)`, `percentile(x, percentiles=[50])`, `stdDev(x, as=s) \| v := s * s`, `bucket(span=1h, function=count())` | Names from other languages. |
| `indexOf(s, "x")`, `levenshtein(a, "x")`, `entropy(x)`, `array:join("l[]", ",")` | `text:positionOf(s, character="x", as=at)`, `text:editDistance(target=a, reference="x", maxDistance=3, as=d)`, `shannonEntropy(x, as=e)`, `concatArray("l", separator=",", as=joined)` | Names from other languages. |
| `eventstats sum(n)`, share of a total | `top(k, percent=true)` | It adds the column `percent`. |
| `concat([user, "@", host])`, `user + "@" + host` | `format("%s@%s", field=[user, host])` | Quoted items in a list are field names, `+` adds numbers, `concat()` has no separator. |
| `"failed password"/i`, `name =~ "adm.*"` | `/failed password/i`, `name=/adm.*/i` | A regular expression stands between slashes. |
| `"failed password"`, `user=admin`, `groupBy(user)`, for any letter case | `/failed password/i`, `user=/^admin$/i`, `in(user, values=["admin", "root"], ignoreCase=true)`, `user := lower(user) \| groupBy(user)` | Text and values are compared with their letter case, and `groupBy()` counts each spelling apart. |
| `event.module=zeek`, `groupBy(event.module)` | `#event.module=zeek`, `groupBy(#event.module)` | A tag keeps its `#` everywhere. |
| `path="C:\temp\new.exe"`, `/C:\temp/` | `path="C:\\temp\\new.exe"`, `/C:\\temp/` | `\t` is a tab and `\n` a line break. Write a backslash twice. |
| `correlate(a: {...}, b: {...}, field=ip)`, `b: {... \| ip <=> a.ip \| t := @timestamp}` | `correlate(a: {...}, b: {... \| t := @timestamp \| ip <=> a.ip}, within=5m)` | Links between the parts use `<=>` and stand last in their part. `globalConstraints=[ip]` links all parts by one field. |
| `neighbor(field=x, as=prev, direction=previous)` | `sort(@timestamp, order=asc, limit=max) \| neighbor(x, prefix=prev)`, then read `prev.x` | It needs an order first and names results by a prefix. |
| `bucket(span=10m, function=count(), limit=1000)`, to get every time step | `bucket(span=10m, function=count())` | `limit` counts the series of `field=`, 1 to 500. Every time step is there without it. |
| `array:length(parts)` | `array:length("parts[]")` | Array functions take the quoted name with `[]`. |
| `x=1 split(y)`, `x=1 \| reverseDns(ip)` | `x=1 \| split(y)`, `x=1 \| groupBy(ip) \| reverseDns(ip)` | One pipe between a filter and a function. `reverseDns()` needs an aggregate before it. |

`match()` and `join()` drop events without a partner (`strict=false`, `mode=left` keep them) and take one partner per key by default. Name results with `as=`; without it they are called `_count`, `_sum` and so on. In `test()` and `if()` every comparison with a missing field is false, but the filter `a!="x"` keeps events without `a`.

## Queries for rules, schedules and workflows

`check` judges the query as a search. Before reusing it, check the destination in the console.

- **Real-time correlation rule.** Use no aggregates. If you need `groupBy`, choose another rule mode. Narrow the filters to the few events that warrant action. A rule that triggers too often can be disabled.
- **Grouped rule.** Keep a field each for host, user and IP address so the detection can show those details. Use them as `groupBy` keys only if they belong in the grouping. Otherwise use `collect()` to keep them without splitting the count.
- **Scheduled search or rule.** Set the window in the schedule. For a scheduled rule, check the maximum window in the rule form. Reserve [`setTimeInterval()`](https://library.humio.com/crowdstrike-query-language/functions-settimeinterval.html) for interactive searches and dashboards. Use `start()` or `end()` for the scheduled window because `now()` follows the actual run time and [triggers a warning from 1.271.0](https://library.humio.com/release-notes/rn-1-271-0.html).
- **Filter alert.** Use only filters and transformations. Exclude aggregates such as [`table()`](https://library.humio.com/crowdstrike-query-language/functions-table.html). Do not rename or [drop](https://library.humio.com/release-notes/rn-1-248-0.html) `@id` or `@ingesttimestamp`. Never [assign values](https://library.humio.com/release-notes/rn-1-259-0.html) to either field. If you use `select()`, include both fields.
- **LogScale alerts and live queries.** Filter alerts and aggregate alerts exclude [`join()`](https://library.humio.com/crowdstrike-query-language/functions-join.html) and [`defineTable()`](https://library.humio.com/crowdstrike-query-language/functions-definetable.html). [`selfJoinFilter()`](https://library.humio.com/crowdstrike-query-language/functions-selfjoinfilter.html) needs two passes. Leave it out of both alert types. A live query needs `beta:repeating()` to use it.
- **Workflow action.** Give `@` and `#` fields plain names, convert lists to text and choose a row limit that fits the action. Check the output names in the workflow. Here `tail` still has the timestamp it needs before the final `select`.

```cql
#repo=orchid | whenSeen := @timestamp | origin := #repo | tail(25) | select([whenSeen, origin])
```

## Typed plans

A plan requires `source: SCOPE`; `filters` and `steps` default to empty arrays. Scope has optional `repo`, `type`, and `event` strings. They lower, in that order, to literal equality filters on `#repo`, `#type`, and `#event_simpleName`. No scope value is interpolated as CQL. An empty plan lowers to `true`; it is match-all, not restrictive scope. A nested plan uses the same shape; its context depends on the receiving function argument.

The renderer preserves ordered steps. Filters are applied after scope and before steps. Names must be nonempty and text must pass control-character/budget checks; expression fields have the narrower bare-identifier requirement. Predicate/plan nesting is bounded (see [budgets](COVERAGE.md#runtime-and-input-budgets)).

### Predicates

Every predicate uses `op`. The table lists all other required fields and defaults. `SCALAR` means string, JSON number, or boolean; `CMP` is `eq`, `ne`, `lt`, `le`, `gt`, or `ge`.

| `op` | Required fields | Optional fields / behavior |
| --- | --- | --- |
| `eq` | `field`, `value: SCALAR` | Literal equality; stars are preserved literally |
| `not-eq` | `field`, `value: SCALAR`, `missing: include\|exclude` | Explicit absent-field branch or existence guard plus negation |
| `glob` | `field`, `pattern` | `negate: false`, `missing: null`; negation requires a missing policy, positive matching forbids it |
| `regex` | `field`, `pattern` | `flags: ""`, `negate: false`, `missing: null`; same missing-policy rule; lowers to `regex` function |
| `like` | `field`, `pattern` | CQL `like` matching; distinct from literal equality, glob, and regex |
| `exists` | `field` | `present: true`; lowers to `field="*"` or `field!="*"` |
| `compare` | `field`, `operator: CMP`, `value: NUMBER` | Field/value comparison, including `eq`/`ne`; no implicit missing policy |
| `fields` | `left`, `operator: CMP`, `right` | Bare expression-compatible field names; lowers to `test(left OP right)` |
| `call` | `function` | `args: []`, `negate: false`; resolved argument form must have a filtering effect |
| `all` | nonempty `items: PREDICATE[]` | Conjunction becomes successive filter stages |
| `any` | nonempty `items: PREDICATE[]` | Disjunction with any function predicate is unsupported |

Typed conjunction decomposition allows standalone function filters. Function-containing OR is rejected, including OR introduced by a negated regex with `missing: include`; generation emits no partial query. Raw functions nested under Boolean AND/OR or parenthesized as Boolean filters are rejected. Use separate pipeline stages for conjunction, and review whether a structured alternative really preserves the intended OR semantics.

Literal text equality containing `*` lowers to an absolute anchored, capture-free regex (for example `A*B.exe` becomes `/\AA\*B\.exe\z/`). Merely quoting raw CQL `field="A*B.exe"` does not make its star literal. `glob` deliberately retains wildcard meaning. `contains` in bounded English escapes regex metacharacters for a substring search. Numeric/boolean predicate literals render as quoted filter values; generated `score > "10"` depends on the target's numeric string conversion. Compare this with a numeric expression inside `test` or an assignment. Offline acceptance does not prove conversions for every field/value.

Bounded English equality preserves numeric spelling, including exponents and decimal trailing zeros. Typed JSON numbers outside the signed or unsigned 64-bit integer ranges can lose precision during decoding. Generation refuses such values with `CQL_NUMBER_PRECISION`. Numeric comparisons require a number from -9223372036854775808 through 18446744073709551615. For equality and literal match values, quoted strings preserve exact digits. Generation writes tabs, line breaks, no-break spaces and other characters that a query cannot hold as escapes such as `\u0009` and `\u00A0`. This applies to text values, names and regexes, and `check` reads the same escapes back.

Positive regex extraction can produce named capture fields. Capture names retain their exact spelling, including dots as in `(?<source.ip>...)`. Start a capture name with an alphanumeric character, `_`, `@`, or `#`. For the rest of the name, use alphanumerics, `_`, `.`, `-`, `[`, or `]`. Optional captures and captures missing from some successful alternatives remain conditional. Negation establishes no captured outputs. With `strict=false`, reused names or nullable captures, check whether an existing value can survive. A positive field comparison such as `message=/(?<hit>...)/g` and [`regex(repeat=true)`](https://library.humio.com/crowdstrike-query-language/functions-regex.html) can produce multiple rows per input event. A row limit before the extraction bounds its input. A named capture such as `hit` is a scalar in each output row. Strict extraction requires a non-optional capture with a unique name in each output row, including repeated matches. Reading `hit[0]` or using `array:length("hit[]")` requires independent array evidence.

Each `select` or `table` keeps only the requested fields still available at that stage. A later projection cannot restore a dropped field. A later assignment can recreate it. List the fields explicitly. A name containing `*` is used as a field name in these functions, even if it is quoted.

For example, after `parts := splitString(user, by=",")`, a projection that keeps only `user` drops the generated parts. Adding `parts[0]` retains that index alone. Adding `"parts[?]"` retains single-digit indices, so `parts[0]` survives and `parts[10]` drops out.

Use quoted array names ending in `[]`, such as `"tags[]"`, with `array:contains`, `array:length` and `array:regex`. The `asArray` names for `array:sort`, `array:dedup`, `array:rename`, `matchAsArray` and `bitfield:extractFlagsAsArray` use the same form. Put backticks around a member with punctuation inside the quoted path, as in ``"outer.`item-tags`[]"``. The map uses paths such as `outer.item-tags[0]`. Typed generation adds the backticks for special members.

Successive patterns can keep a common index. For example, `select(["parts[1?]"]) | select(["parts[?2]"])` leaves `parts[12]` available to `array:length("parts[]")` if it exists. Dropping that last matching index removes the array from the projection.

If the combination of index patterns exceeds the analysis budget, the checker reports `CQL_UNSUPPORTED_BUDGET`. Simplify the patterns or name the indices you need.

### Expressions and arguments

An argument is `{"value": EXPRESSION}` for a positional argument or `{"name":"ARG","value":EXPRESSION}` for a named argument. `name` defaults to absent. The checker diagnoses duplicate resolved names, excess positional arguments, unknown arguments, and missing required arguments. In typed plans, pass multiple values in one array expression. Plans that supply multiple unnamed resources to `readFile` or multiple unnamed fields to `select` still generate a bracketed list in the original order. `math:mod` accepts only `field` unnamed. Give `divisor` by name, as in `math:mod(y, divisor=3)`.

Every expression uses `kind`:

| `kind` | Required fields | Optional fields / behavior |
| --- | --- | --- |
| `field` | `name` | Unquoted expression-compatible identifier; reads a field |
| `literal` | `value: SCALAR` | String remains a value, not an expression field |
| `parameter` | `name` | Optional text `default`. Renders `?{name="value"}` with a default and `?name` without one. |
| `compare` | `left`, `operator: CMP`, `right` | Expression equality renders `==` |
| `unary` | `operator`, `value` | `negative` and `not` render `-` and `!`. `positive` keeps a numeric literal as supplied and adds zero to a field or other numeric expression, as in `(score + 0)`. |
| `binary` | `left`, `operator`, `right` | `add`, `subtract`, `multiply`, `divide`, `remainder` |
| `call` | `function` | `args: []`; scalar use still requires a qualified scalar function and argument form |
| `array` | `items: EXPRESSION[]` | For typed arguments; not a general scalar value |
| `query` | `plan` | Unlabeled subquery, no named-query attributes |
| `named-query` | `name`, `plan` | `include`, `after`, `before` default absent; meaningful in qualified correlation contexts |

A named query label starts with an ASCII letter and contains only ASCII letters/digits/underscores. `include` is `{"mode":"all"}` or `{"mode":"fields","fields":[...]}`. A literal `"*"` entry is not the all-fields mode. An anchor is `{"query":"LABEL","offset":"+5s"}`; `offset` is optional and, when present, must be an explicitly signed fixed duration. See correlation below for allowed contexts.

For example, `{"kind":"parameter","name":"machine","default":"oak"}` renders as `?{machine="oak"}`. Generate checks with the default and keeps the reference in the query. Without a default it reports `CQL_UNSUPPORTED_PARAMETER` and withholds the query. A `literal` expression containing `"?machine"` still means the text `?machine`.

### Stages

Every stage uses `op`. Defaults below apply only where fields are omitted, not as permission to omit a required field.

| `op` | Required fields | Defaults and lowering |
| --- | --- | --- |
| `filter` | `predicate` | Same predicate lowering as top-level filters |
| `assign` | `field`, `expression` | `field := expression`; cannot create/overwrite `#` tags |
| `call` | `function` | `args: []`; generic typed call, still subject to context/effect checks |
| `count` | — | `field: null`, `distinct: false`, `accuracy: exact`, `as: _count` |
| `group` | nonempty `keys`, nonempty `aggregates` | `groupBy(keys,function=[...],limit=max)`; keys and aggregate aliases must be distinct |
| `select` | nonempty `fields` | `select(fields)`; no implicit retained columns |
| `sort` | nonempty `fields` | `order: desc`, `type: number`; positive integer `limit` or omit it to emit `limit=max` |
| `head`, `tail` | positive integer `limit` | Preserve first/last bounded rows; no sorting added |
| `case` | nonempty `branches: PLAN[]` | Ordered branches; no catch-all inserted |
| `match` | `field`, nonempty `arms` | Each arm has `pattern` and `plan`; ordered field-match branches |
| `join` | `query: PLAN`, `field`, `key`, `include`, `max_matches` | `left: false`, positive `limit: 200000`; lowers to inner/left join with explicit row limit and `max` |
| `link` | `field`, `to`, `key` | `field <=> to.key`; correlation named-query placement only |
| `correlate` | at least two `queries`, connecting `links`, `within` | `sequence: false`; must be sole top-level semantic stage, with empty outer scope/filters |

For `case`, use an explicit unfiltered empty-source branch when a catch-all is intended. Match patterns use `kind`: `literal` requires `value: SCALAR`; `glob` requires `pattern`; `regex` requires `pattern` and defaults `flags: ""`; `any` has no other fields. Regex flags in typed field-match patterns are `i`, `m`, `d` and `F`. The repeat flag `g` is invalid in a match arm. A `regex` pattern cannot contain a named capture group (`CQL_MATCH_ARM_CAPTURE`); a `case` branch with a regex predicate extracts instead. Literal-star arms get the same anchored escaping as literal equality.

A `group` aggregate uses `function`: `count`, `sum`, `avg`, `min`, or `max`. Count defaults to `field: null`, `distinct: false`, `accuracy: exact`, `as: _count`. Other aggregates require `field` and `as`. `accuracy: estimate` is valid only for distinct count; distinct count requires a field. Exact distinct **inside a typed group aggregate** is unsupported; it is never silently estimated. Use an explicit reviewed two-stage grouping for an exact per-key distinct calculation, accounting for both grouping ceilings and missing values.

A standalone exact distinct count first excludes missing values, then groups the field with `limit=max`, then counts groups. This avoids an estimator but is exact only if execution preserves all relevant groups; memory/group ceilings still apply. Estimated mode emits `count(field=...,distinct=true)` and `CQL_APPROXIMATE_DISTINCT`. `CQL_GROUPBY_LIMIT` is informational for every limit: with `limit=max` it says ceilings still apply, with a numeric limit it says groups may be discarded before sorting, and with an omitted limit it says `groupBy` defaults to [20,000 groups](https://library.humio.com/crowdstrike-query-language/functions-groupby.html). These are separate from actual execution cap evidence.

Values that differ only in letter case count separately. Use `lower()` before counting or grouping if those values mean the same thing.

An explicit limit in a dedicated typed `sort`, `head` or `tail` stage is a JSON integer. Generic calls and raw CQL also accept the literal `max` for `sort`, `head`, `tail` and `table`. `max` uses the target's configurable `StateRowLimit`. `CQL_SORT_LIMIT` notes this ceiling for `sort(limit=max)`. `top` and `collect` remain integer-only. A row cap does not prove complete input processing.

A typed `head(N)` can fold into a preceding typed `sort` or a typed `top` without a rest row. `generate` keeps the smallest limit, including across typed `select` stages and assignments that keep every row. Other plans receive the same checks as handwritten CQL. `CQL_SORT_HEAD` warns that `head` or `tail` can take rows from the other end of a `sort` or `table` order, even across filters and other stages that pass rows through. The warning also applies to `head` after `top`, `bucket` and `timeChart`. Use `top(..., limit=N)` for the highest ranked rows. Use `sort(_bucket, order=asc, limit=N)` for the first buckets or `order=desc` for the last ones. Use the actual bucket field if it has another name. `head` and `tail` agree with an ascending numeric sort on the original `@timestamp`. A row cap that holds every incoming row is also quiet. `tail` requires `@timestamp` even when every row would fit.

A handwritten `sort` or `table` without `limit` keeps at most 200 rows. `check` reports the blocking `CQL_DEFAULT_ROW_LIMIT` warning when a later `head` or `tail` asks for more rows and the earlier input is not proven to fit. The warning also applies to a default `top` followed by a `head` that asks for more than ten ranked rows, accounting for an extra rest row. It applies to both handwritten and generated queries. Another blocking case is a stage computing on a known capped result, as in `groupBy([user], limit=max) | sort(_count) | count()`, which counts at most 200 groups. Set an explicit limit on the ordering stage. `sort` and `table` also accept `limit=max`. A final `sort` or `table`, later stages that only project rows or compute, such as `formatTime` and `formatDuration`, and other cases with an unknown input bound receive an informational note.

`table` with its default sort can select different rows after `sort` or `top` when its limit cuts the result. It agrees with a descending numeric sort on the original `@timestamp`. Even when all the rows fit, it can reorder an ascending timeline or events sorted by another field. To keep the selected rows and their order, set the limit in `sort` or `top` and use `select([...])` to choose columns. To select and display the rows in one step, use `table([@timestamp, score], sortby=score, order=desc, limit=5)`.

`join` stage exposes one field/key pair; generic `call` supports equal-length nonempty field/key arrays for multi-key joins. The generic form also exposes target/window arguments. A typed correlation query is `{"name":"LABEL","plan":PLAN}`; each link is `{"from":"LABEL","field":"FIELD","to":"OTHER","key":"FIELD"}`. Unknown/self links are rejected. For named-query include/anchors and correlation aggregation, use the generic typed `correlate` call.

## All nine recipes

Recipe parameters are strict objects. In the first eight recipes, `source` is required and `filters` defaults to `[]`. Source/filters lower before the steps described here; no query fragments are accepted.

| Recipe | Other parameters | Exact lowering |
| --- | --- | --- |
| `events` | `fields: []`, positive `limit: 200` | Optional `select(fields)`, then `head(limit)`; no timestamp sort |
| `count-events` | none | `count(as="_count")` |
| `count-by` | required nonempty `keys` | `groupBy(keys,function=[count(as="_count")],limit=max)`; no sort |
| `distinct` | required `field`, `accuracy: exact\|estimate` | Standalone distinct count lowering described above; accuracy has no recipe default |
| `top-values` | required `field`, positive integer `limit` | Group field with count and `limit=max`, then numeric descending sort on `_count` with requested limit |
| `threshold` | required nonempty `keys`, `minimum: u64` | Group count with `limit=max`, then `_count >= "minimum"`; zero minimum is allowed; no sort |
| `pivot` | required `field`, `value: SCALAR`; `fields: []`, positive `limit: 200` | Append literal equality to filters, optional select, then head |
| `join-pivot` | required `query: PLAN`, `field`, `key`, `include`, positive `max_matches`; `left: false`, positive `limit: 200000` | One typed join stage with explicit inner/left, cap and match maximum |
| `sequence` | required nonempty `queries`, `links`, positive duration `within` | Empty outer scope/filters; one typed correlate stage with `sequence: true` |

`top-values` is groupBy plus sort, not native `top()`. Native `top` uses an approximate sketch and adds the informational note `CQL_APPROXIMATE_TOP`. Grouping plus sort has grouping/memory ceilings of its own; do not promote it to an unconditional complete ranking guarantee. Ties and missing-key behavior require review on the execution target. `events` and `pivot` never imply “latest”; use an explicit timestamp sort when that is the requirement.

## Bounded English

Keywords are ASCII case-insensitive. Field, source and event names can be unquoted words, double-quoted JSON strings or names enclosed in straight single quotes or paired curly quotes. A final period outside quotes ends the sentence. Periods within names are preserved. Text values must be double-quoted JSON strings. Numeric values are JSON numbers; boolean literals are lowercase `true`/`false`. Whitespace separates words; commas separate name lists; parentheses group conditions. Operators must be separate tokens (`score >= 10`, not `score>=10`). English is limited to 16 KiB and 32 Boolean nesting levels; the full input must be consumed.

Accepted starts, with aliases and lowering:

| Form | Behavior |
| --- | --- |
| `show [latest\|earliest] events` | Optional projection then `head(200)`. `latest` uses `tail(200)` before the optional projection. |
| `find [latest\|earliest] events` | Alias of show |
| `list [latest\|earliest] events` | Alias of show |
| `count events [by FIELD[, FIELD...]]` | Global count or grouped count |
| `count distinct FIELD exactly` | Explicit exact standalone distinct count |
| `count distinct FIELD approximately` | Estimated count and informational `CQL_APPROXIMATE_DISTINCT` |
| `top N FIELD[, FIELD...]` | Grouped count followed by descending numeric sort with limit N |

`latest`/`earliest` choose tail/head; they do not add sorting or prove timestamp ordering. `N` and `limit` must parse as positive `u32`. After the start, clauses are read in their written order, with the constraints below; they are not a natural-language reorderer:

- `from REPO`: at most once; must equal a supplied source-context repo if one exists.
- `event EVENT`: at most once; must equal a supplied source-context event if one exists. There is no English `type` clause; supply `source.type` or CLI `--type`.
- `where CONDITION`: at most once; explicit Boolean grouping is required when mixing AND and OR at the same nesting level.
- `by FIELD[, FIELD...]`: once for event counts whose keys have not already been set; unavailable for distinct and event output. `top` already sets its keys.
- `select FIELD[, FIELD...]`: once, event output only.
- `limit N`: once for event output or already-grouped event counts. Not allowed for global count, distinct, or top. For grouped count, `by` must precede `limit`; limit adds descending `_count` sorting. Without a grouped limit, no sort is added.

Conditions are `SIMPLE`, parenthesized conditions, homogeneous `CONDITION and CONDITION...`, or homogeneous `CONDITION or CONDITION...`. Accepted simple forms are:

```text
FIELD exists
FIELD is missing
FIELD is present
FIELD is VALUE
FIELD equals VALUE
FIELD = VALUE
FIELD is not VALUE including missing
FIELD is not VALUE excluding missing
FIELD differs from VALUE including missing
FIELD differs from VALUE excluding missing
FIELD >= NUMBER | FIELD <= NUMBER | FIELD > NUMBER | FIELD < NUMBER
FIELD matches glob "PATTERN"
FIELD matches regex "PATTERN" [case-insensitive]
FIELD contains "LITERAL SUBSTRING"
```

`case-insensitive` supplies regex flag `i`; no other English regex-flag syntax exists. There is no general `not`, negative glob/regex phrase, function call, arbitrary stage, field-to-field comparison, temporal phrase, join, or exception prose in this grammar. `count events where a equals 1 and b equals 2 or c equals 3` is unresolved; `count events where (a equals 1 and b equals 2) or c equals 3` is explicit. Unsupported/unconsumed clauses produce no query. Use structured input when this grammar cannot express the intent.

## Raw CQL checking

Raw checking parses an existing query; it does not accept the typed JSON variants as CQL. Conversely, a typed generic call takes typed expressions, not raw embedded expressions. The parser consumes the whole query, then checks recognized syntax/functions.

- Empty input, whitespace-only input and `*` are match-all inputs. Pipes separate stages. Keep both sides of each pipe filled to avoid empty stages.
- Use spaces, tabs, line endings or form feeds between tokens. Other white space, control characters, invisible format characters and private-use characters up to U+FFFF are refused anywhere in a query, including in strings, regexes and comments. If the query contains one, `CQL_SYNTAX` names the character and points to it. Replace it with a space or remove it. If a quoted value or a regex needs the character, write an escape such as `\u00A0`. `generate` escapes these characters when writing a quoted value.
- A function name and its opening parenthesis must be adjacent, as in `count(a)`. In a filter, `count (a)` searches for the text `count` and applies the group `(a)`. In an expression or argument, put the opening parenthesis directly after the function name. A whole named argument can stand in parentheses, as in `count((as=total))`.
- Put text filter values containing square brackets in double quotes. Use `in(port, values=[80, 443])` for lists and `port>=80 port<=90` for ranges. Array indices in field names, such as `items[0]="x"`, still work. Use a text pattern after `like` and use `field=/regex/` for a regex match.
- Whitespace, `//` line comments and closed `/* ... */` comments are consumed between tokens. Block comments are not nested. Quote slash-heavy text when it would be ambiguous with comments/regex.
- Bare field names admit alphanumeric characters, `_`, `@`, `#`, `.`, and physical numeric indices such as `items[0].name`. Namespaced function names use `:`, as in `text:contains()`. Double-quote field names that contain `:`, as in `groupBy("field:name")`. Double-quote assignment field names that start with a NOT, AND or OR segment in any ASCII letter case, such as `"not.user" := "alice"`. Use bare-compatible names for field references in scalar expressions. Backtick and single-quote syntax are outside this subset.
- Only straight double quotes delimit strings; single, curly and backtick delimiters are errors. Double-quoted strings can span lines with LF or CRLF line endings. A backslash immediately before a literal line break is invalid. They decode `\t`, `\n`, `\r`, `\b`, `\f`, `\\`, `\"`, `\xHH` and `\uXXXX`; other backslash sequences retain the backslash. `\u{...}` is invalid.
- `CQL_STRING_ESCAPE_CONTROL` warns when compared text has a control escape such as `\t` immediately before a letter or digit, as in `path="*\temp\*"`. In output text, a control escape warns when it looks like a Windows path separator. A hexadecimal escape such as `\x64` also warns when it looks like a path separator. Write `\\` for a literal backslash, or `\\\\` in a quoted regex argument. Line breaks and tabs in output text can be literal or use `\n` and `\t`. A literal line break immediately before a letter or digit in compared text also warns. In a quoted regex argument, `\b` is a backspace. Write `\\b` for a word boundary.
- `CQL_REGEX_PATH_ESCAPE` warns when a single-backslash regex escape appears where a Windows path would use a separator. In a regex with an escaped separator before a path segment, `\s` before an uppercase letter can match whitespace within that segment, as in `/\\Program\sFiles/`. A lowercase path segment such as `\system32` needs an escaped backslash.
- Filter patterns can be quoted/unquoted text, `/REGEX/flags`, or `?parameter`. In checked CQL, an unquoted `(` immediately after a comparison value (such as `a=x(y)`) ends the value and warns with `CQL_FILTER_PAREN_SPLIT` (`generate` always double-quotes filter values). Check uses a supplied `--param NAME=VALUE` or the query's default, such as `?{name="value"}`. Parameters with neither value remain unsupported. The platform may run the query with a different value. For example, a dashboard can start with `*` even when the query gives a narrower default. A recognized `beta:param()` call does not supply a value for `?name`.
- A standalone saved-query step such as `$decorate(field=machine)` takes named arguments. Its content requires external resolution, so check reports `CQL_UNSUPPORTED_SYNTAX` for the call and still checks independent syntax and argument rules in surrounding stages. Fields, row type and order after the call are unknown until a later stage establishes them. For example, `$decorate() | groupBy(machine) | owner=oak` reports that `groupBy` dropped `owner`. The query is `unsupported` unless another error makes it `invalid`. Parser macros and saved-query calls within an expression still require external resolution.
- Filters support `=`, `!=`, `<`, `<=`, `>`, `>=`, `like`, standalone text/regex, `true`, `false`, `NOT`/`!`, parentheses, explicit AND and implicit whitespace AND. CQL filter **OR binds before AND**: `a=1 AND b=2 OR c=3` means `a=1 AND (b=2 OR c=3)`. Parenthesize intentionally. This differs from bounded English, which rejects mixed operators without grouping. Plain `field != ""` and `not field = ""` pass events where `field` is missing and warn with `CQL_EMPTY_STRING_NEGATION` unless a prior stage or sibling `AND` filter guarantees `field` is present (`test(field != "")` is not reported). A pre-aggregate `or` mixing a field comparison with bare free text (such as `a = "1" or "2"`) warns with `CQL_OR_FREE_TEXT`.
- A regex literal after `=~` follows the same filter and capture rules as one after `=`. A function call after `=~` needs its own stage. Use a pipe to require both conditions or separate `case` branches to allow alternatives. Use `field!=/pattern/` to keep nonmatching events.
- Spell field filters in CQL. Use `field=/pattern/` or `field =~ /pattern/` for a regex filter, `process.name="cmd.exe"` for a literal comparison, and `port>=80 port<=90` for an inclusive range. Use `:=` to calculate a field or `test(bytesOut + bytesIn > 1000)` to compare an expression. A tight pipe such as `status=success|pending` starts a separate whole-event search. To match either field value, write `in(status, values=["success", "pending"])`.
- A bare `name:value` term searches event text. Write `name=value` to compare a field, or `name="some text"` for a value that needs quotes. Separate adjacent filters with spaces, as in `role="reader" state="active"`.
- Function calls use comma-separated positional/named arguments. Function lookup is case-insensitive; argument names/accepted value spellings must match their contracts. Assignments use `:=`. Expressions accept unary `!`, `-`, `+`; `* / %`, then `+ -`, then comparisons `== != <= >= < >`; binary operations associate left. An unquoted name can contain `%`, as in `cpu%used=5`, so put spaces around the operator: `bytes%1024` is one field name, and `bytes % 1024` is the remainder. Boolean `AND`/`OR` or `&&` are not scalar-expression operators.
- An unnamed list argument can take individual values before the named arguments. For example, `groupBy(account, region, limit=max)` groups by the same fields as `groupBy([account, region], limit=max)`. Use one form for the entire list. Use brackets for multiple keys in `selfJoin` or `selfJoinFilter` and for aggregates with an output name before `:=`, as in `stats([total:=count(), peak:=max(quantity)])`. Both `sort(account, desc)` and `sort(account, "desc")` read `desc` as a field name. Write `sort(account, order=desc)` to set the order or `sort([account, desc])` to name that second field explicitly.
- In expressions, filtering calls such as `text:contains()`, `test()` and strict `match()` evaluate to booleans. For example, write `if(not text:contains(user, substring="bot"), then="keep", else="skip")`. The word `not` goes directly before a function call. Use `!` for other operands and for a standalone negated assignment such as `x := !in(a, values=[1])`. Write `eval(x=text:contains(user, substring="bot"))` to store the result of a filter call.
- A directly negated lookup in an expression adds no columns. A lookup needs its key fields as input. Possible output columns remain unverified, including when another expression in the step reads them.
- Arrays use `[VALUE,...]`; an aggregate list as a pipeline stage is parsed as `stats([...])`. Unlabeled subqueries use `{ PIPELINE }`; named queries use `Name: { PIPELINE }`. Named attributes are `include: ...`, `after: ...`, `before: ...`, with the context checks below.
- A bare argument starting with `*` is parsed as text, as in `in(field=name, values=[*example*])`. Pattern arguments decide how to use it. A field-name argument reads it as a name, so use `count()` to count every event. A star between two scalar operands means multiplication.
- Match guards can use `in()`, `cidr()`, `hashMatch()` and `wildcard()`. Write the opening parenthesis next to the function name. Use `!`, `not` or `NOT` to negate a guard. An omitted `field` uses the field of the match statement, as in `user match { wildcard("admin*") => role := "admin"; * => * }`. Wildcard guards require support for the form introduced in v1.265.0. Bare `true` and `*` both match every event. Quoted `"true"` matches the text value. [Match syntax](https://library.humio.com/crowdstrike-query-language/syntax-conditional.html) · [Wildcard](https://library.humio.com/crowdstrike-query-language/functions-wildcard.html)
- Use [`split(field="")`](https://library.humio.com/crowdstrike-query-language/functions-split.html) to expand a root JSON array after `parseJson()`.
- Ordered branches use `case { PIPELINE; PIPELINE }` and `FIELD match { PATTERN => PIPELINE; * => PIPELINE }`. A final semicolon is accepted. A regex `PATTERN` in a `match` arm cannot contain a named capture group such as `(?<name>...)` and is rejected with `CQL_MATCH_ARM_CAPTURE`; to extract while branching, write `case { FIELD = /(?<name>...)/ | PIPELINE; * }`. Unnamed `(...)` and non-capturing `(?:...)` groups are accepted in arm patterns. Links use `FIELD <=> Label.FIELD` in qualified correlation branches.

### Regex syntax and flags

The checker recognizes lookahead `(?=...)` and `(?!...)`, fixed-width lookbehind `(?<=...)` and `(?<!...)`, atomic groups `(?>...)`, numbered backreferences such as `\1`, and possessive quantifiers such as `++`. A backreference follows its completed group. Use `\Q…\E` to quote regex metacharacters. Hexadecimal escapes include `\xHH`, `\uHHHH` and `\x{...}` with one to four digits. A brace that opens no repetition is literal. After an atom, a final `{` is an unfinished count.

Unicode property escapes `\p{…}` and `\P{…}` take `L`, `P`, `S`, or `Cc` and can appear inside character classes. Class intersection with `&&` and conditional groups report `CQL_REGEX_SYNTAX`. In a character class, a leading `]` is literal, and a class that starts with one cannot contain an unescaped `[`: `[][]` reports `CQL_REGEX_SYNTAX`, while `[]\[]` and `[\][]` are accepted. A run of hyphens between two class characters is one range operator. For example, `[+--0]` is the range `+` to `0` and `[a--0]` is a reversed range. A run directly before the closing `]` is literal, as in `[a--]`.

Class ranges with an endpoint above U+FFFF are outside the supported subset. List each intended supplementary character as a separate alternative, for example `/(?:😀|😎)/`.

Literal flags are `g`, `m`, `i`, `d`, `F` in any order, with repeats allowed. The `g` flag requires a positive field comparison, on its own or joined by AND. An unknown flag or a misplaced `g` reports `CQL_REGEX_FLAGS`. Function flags remain distinct `i`, `m`, `d`, `F`, with `m` used when validating a function pattern without flags. Bounded inline `i/m/s` modifiers are checked. `F` records the requested engine selection. For case-insensitive matching of cased non-ASCII literals, `CQL_UNSUPPORTED_REGEX_UNICODE_CASE` is an informational note to verify the target's case folding.

Both `(?<shade>...)` and `(?P<shade>...)` write named fields, including inside positive lookarounds. Captures inside negative lookarounds count toward numbering and produce no fields. Captures in optional groups and alternatives can leave fields unset. Names shared by multiple groups are also conditional. To write one required field from alternatives in a strict extraction, put the alternatives inside one named group, such as `(?<hit>a|b)`. The checker reports `CQL_UNSUPPORTED_REGEX` for counts above 100,000 and treats captures in otherwise well-formed patterns above that limit as conditional. Broken syntax and unrecognized constructs do not establish capture outputs.

`CQL_REGEX_CAPTURE_COMPATIBILITY` blocks when a named group opens after a lookbehind or after a class that starts with `]` and contains an unescaped `(`. Before LogScale 1.268.0 such a group can save the wrong text or leave its field unset. If a positive lookbehind immediately precedes the named group, as in `(?<=color=)(?<shade>[a-z]+)`, use `(?<shade>(?<=color=)[a-z]+)` to keep the prefix outside the overall match. Use `color=(?<shade>[a-z]+)` if the prefix can be part of the overall match. For the character class, escape the leading `]` as `\]`. [LogScale 1.268.0 release notes](https://library.humio.com/release-notes/rn-1-268-0.html)

`CQL_REGEX_REPETITION_BOUNDS` warns that a reversed count such as `x{4,2}` can never match. Write `x{2,4}` to match two to four repetitions. The same warning explains that `x{,2}` matches literal text. Write `x{0,2}` to match zero to two repetitions.

`CQL_REGEX_POSIX_CLASS` flags POSIX-style sets, including sets mixed with other class members. A pattern such as `[[:digit:]]` matches one literal class character followed by `]`. Write `\d` for digits or `\D` for non-digits. In a quoted argument, use `"\\d"` or `"\\D"`. `CQL_REGEX_CAPTURE_TEXT` points out that `(?:<shade>...)` starts with the literal text `<shade>`. Use a named group such as `(?<shade>...)` around the text to extract. The diagnostic blocks a later read of the expected field when the field would otherwise be unknown.

Quoted regex arguments have a string-escape layer before regex parsing. Both `"\s"` and `"\\s"` pass a whitespace escape to the regex. `CQL_REGEX_QUOTED_ESCAPE` suggests the doubled backslash, which also avoids an unknown-escape warning when running the query on LogScale 1.271.0 or later. The string escape `"\b"` passes a backspace, so write `"\\b"` for a word boundary. [LogScale 1.271.0 release notes](https://library.humio.com/release-notes/rn-1-271-0.html)

A slash inside a regex character class can be written directly, as in `/[^/]+/`. Escape a slash outside the class as `\/` if it belongs to the pattern.

### Blocking warnings

`CQL_REGEX_CAPTURE_COMPATIBILITY` reports named groups that can save missing or shifted values on older targets. See [regex syntax and flags](#regex-syntax-and-flags) for portable forms.

Filters that cannot both match produce `CQL_FILTER_CONTRADICTION`. To match either value of `a=x a=y`, write `(a=x or a=y)`. `a!=x or a!=y` matches every event and produces `CQL_FILTER_NO_EFFECT`. To exclude both values, write `(a!=x and a!=y)`. Both warnings also apply within an OR alternative. A contradictory alternative never matches. An always-matching OR inside an alternative filters nothing there. `CQL_UNREACHABLE_BRANCH` reports branches after a catch-all that keeps every event. Put that branch last. In `match`, an unquoted `true` keeps every event, like `*`: to match the text, write `"true"`.

`CQL_OR_NO_EFFECT` reports an `or` alternative that a required exact equality makes impossible or always true. In `hue=x mark=y or hue=z`, `or` binds tighter than the space between filters, so `hue=x` is required and `hue=z` can never match. Write `(hue=x mark=y) or (hue=z)` to search either group. In `hue=x (mark=y or hue=x)`, the repeated equality makes the whole `or` always match events that pass `hue=x`. A required equality can also come from a preceding filter stage in the same pipeline.

`CQL_PATTERN_AS_TEXT` reports exact comparisons such as `src_ip=10.0.0.0/8` and `FileName="/^cmd/i"`. To test membership or match a pattern, use the stage `cidr(src_ip, subnet="10.0.0.0/8")` or the filter `FileName=/^cmd/i`. The comparison with a network is right when the field stores networks, so names such as `cidrIp` and `subnet` are not reported. An observed value of the same form for the field in the selected map also allows the literal comparison.

A list of functions, as in `groupBy(host, function=[count(), collect(user)])`, returns [every combination of the rows of its functions](https://library.humio.com/crowdstrike-query-language/functions-stats.html). One function that returns several rows fits beside functions that return one: `[sum(bytes, as=total), sort(bytes, limit=max)]` adds the total to every event. `CQL_PAIRED_ROWS` reports a second one, as in `[top(user), top(host)]`. `CQL_ALIAS_COLLISION` reports functions that give one field two different values, because such a row comes back without values, except its grouping keys. In `[collect([user, total]), total := count()]`, `collect()` reads `total` from the events. When nothing shows that they hold it, `CQL_COPIED_OUTPUT` advises to remove the name and does not block.

Some warnings name a specific mistake in the query, or a source or field the selected map has no evidence for. They block: while one remains, a result that would be `ready` is `needs-fix`. `check` and `generate` then exit `1` without `--fail-on-warning`, `generate` returns no query, the diagnostics end with the error `CQL_ANSWER_REQUIRED`, and the [search guard](SETUP.md#check-each-search-before-it-runs) denies the search. The blocking codes are:

- Query mistakes: `CQL_DROPPED_FIELD`, `CQL_UNEXPORTED_FIELD`, `CQL_SORT_HEAD`, `CQL_DEFAULT_ROW_LIMIT`, `CQL_TAIL_WITHOUT_TIMESTAMP`, `CQL_JOIN_MAX`, `CQL_MATCH_NROWS`, `CQL_CORRELATION_SEQUENCE_BY`, `CQL_TIME_BUCKET_SERIES_LIMIT`, `CQL_TIME_BUCKET_SPAN_CHANGED`, `CQL_ARRAY_NO_OUTPUT`, `CQL_WHERE_CLAUSE_FIELD`, `CQL_ALIAS_COLLISION`, `CQL_PAIRED_ROWS`, `CQL_REGEX_PATH_ESCAPE`, `CQL_REGEX_POSIX_CLASS`, `CQL_REGEX_CAPTURE_TEXT`, `CQL_REGEX_REPETITION_BOUNDS`, `CQL_STRING_ESCAPE_CONTROL`, `CQL_UNARY_PLUS`, `CQL_NEGATION_NO_EFFECT`, `CQL_SOURCE_DISCARDS_INPUT`, `CQL_SYNTHETIC_FIELD_BEFORE_PARSE`, `CQL_SQL_STATEMENT`, `CQL_FIELD_EXISTS_TEXT`, `CQL_OPERATOR_TEXT`, `CQL_NULL_TEXT`, `CQL_FIELD_COMPARE_LITERAL`, `CQL_FILTER_GLUED_TEXT`, `CQL_BARE_FUNCTION_NAME`, `CQL_UNNAMED_LIST_OPTION`, `CQL_CONCAT_SEPARATOR`, `CQL_BARE_COMMAND_WORD`, `CQL_FOREIGN_STEP` and `CQL_EMPTY_STAGE` for a pipe by itself. `CQL_DEFAULT_ROW_LIMIT` blocks only when CQLmatic finds that the earlier stages can return more than 200 rows and a later stage computes on the capped rows; otherwise it is an informational note.
- Map mismatches: `CQL_UNMAPPED_FIELD` and `CQL_UNMAPPED_SOURCE`.
- Filter behavior: `CQL_FILTER_CONTRADICTION`, `CQL_FILTER_NO_EFFECT`, `CQL_OR_NO_EFFECT`, `CQL_UNREACHABLE_BRANCH` and `CQL_PATTERN_AS_TEXT`. `CQL_WEEKDAY_NAME` and `CQL_TEXT_NEVER_WRITTEN` mark a filter for a text that the function before it never writes, such as `hour = 9` after `formatTime("%H")`, which writes `09`.
- Expression and field-use mistakes include `CQL_TEXT_ARITHMETIC` for quoted nonnumeric operands, `CQL_MODULO_SPACING` for a remainder without spaces around `%`, `CQL_CONSTANT_TEST` for fixed comparisons that quote a field name, `CQL_SPLIT_SEPARATOR` for a single unescaped regex metacharacter used as the split pattern, `CQL_TIMESTAMP_SECONDS` for epoch seconds or a date compared with `@timestamp` or `@ingesttimestamp` before anything writes the field and for epoch seconds as a time interval endpoint, `CQL_SENSOR_TIME_UNITS` for sensor timestamp and duration unit mistakes, `CQL_FUTURE_TIME` for a time interval endpoint with a minus sign, and `CQL_UNUSED_LOWER` when the query discards `_lower` but still displays the input or uses it in a way that depends on letter case.
- More expression and field-use mistakes include `CQL_EXPRESSION_UNIT` for a bare number with a unit read as a field, `CQL_REVERSED_FILTER` for an apparent value on the field side of a comparison, `CQL_STAR_FIELD` for a wildcard used as a field name, and `CQL_FIELD_LITERAL` for date, timestamp or protocol literals read as field names. `CQL_TIME_FORMAT_LITERAL` identifies mismatched date patterns in `formatTime()` and `parseTimestamp()`. `CQL_SUBSTRING_POSITION` marks positions in `text:substring()` that never give a result, such as `begin=-3`. `CQL_UNIT_PREFIX`, `CQL_CHART_UNIT` and `CQL_PERCENTILE_FRACTION` mark units and percentiles that the function reads differently, such as `to=KB`, `unit="ms"` in a chart and `percentiles=[0.95]`. `CQL_PREFIX_DOT` marks a prefix such as `as="user."` in a function that adds a dot of its own. Use a standalone aggregate or `stats()` for `CQL_EMPTY_GROUP_KEYS`. A field named in a quoted `concat()` or `format()` argument can receive `CQL_UNMAPPED_FIELD` when it is absent from the selected source map. Without map evidence, `CQL_QUOTED_FIELD` explains the field-name interpretation.
- An invalid accept comment: `CQL_INVALID_ACCEPT`.

Other warnings, such as `CQL_QUERY_OBSERVATION`, `CQL_PARTIAL_COVERAGE`, `CQL_FUNCTION_LIFECYCLE`, `CQL_TIME_WINDOW_RUNTIME` or a redundant valid accept (`CQL_UNUSED_ACCEPT`), are caveats about evidence or documented behavior. They leave a query `ready`; `--fail-on-warning` still returns `1` for them.

A quoted separator in a `concat()` field list names a field. When the text starts or ends with punctuation or spacing that suggests a separator, `CQL_CONCAT_SEPARATOR` points to `format()`. For example, use `joined := format("%s-%s", field=[account, region])` to insert a hyphen. Fields established by the query or the selected map keep their field interpretation.

The checker also advises on single metacharacters in `replace()` (`CQL_REPLACE_PATTERN`) and common seconds-sized offsets from `now()` (`CQL_SHORT_TIME_OFFSET`). These warnings leave a query `ready`. Informational notes also explain when expression equality reads `*` literally, when `parseTimestamp()` treats percent signs as text, and when free text repeats a value assigned by an earlier step.

Fix the query first. Only when the query is right as written, accept the warning with a `//` line comment in the checked query:

```text
kind=a | sort(score) | head(3)
// cqlmatic accept CQL_SORT_HEAD: any three of the top rows will do
```

`CODE` is a blocking code other than `CQL_INVALID_ACCEPT`, and the explanation after the colon has at least 8 non-space characters. One accept covers every warning with that code in the query. An accepted warning becomes informational, with its message prefixed `Accepted in the query (REASON): `, so `--fail-on-warning` no longer counts it. Only a real line comment counts: the same text inside a string, a regex or a `/* */` comment is ignored. A malformed accept, a reason under 8 non-space characters, a code that is not blocking, or a second accept for the same code is reported as `CQL_INVALID_ACCEPT`, which blocks until the comment is removed or fixed. An otherwise valid accept comment when no matching blocking warning applies is reported as `CQL_UNUSED_ACCEPT`: it explains the redundancy and leaves the query `ready` (so the search guard allows the search with a note), while `--fail-on-warning` still returns `1`. An accept never changes `needs-context`, `invalid` or `unsupported`. Typed plans carry no comments, so a generated query cannot accept a warning: change the plan, or check the query you will run.

`CQL_NEGATED_CAPTURE` is an error and cannot be accepted. A regex literal inside `not` or `!`, or on the right of `!=`, cannot extract a named group. For example, write `field!=/(?:value)/` to keep nonmatching events. This rule applies to regex literals within nested filters and subqueries.

## Function contracts

The executable catalog has bounded contracts for the 199 Query candidate names in [the function scope ledger](../data/function-scope.json). The official page enumeration reviewed on 2026-12-25 contains 201 names: 198 current Query candidates, deprecated Query use of `lowercase`, parser-only `copyEvent`, and unreleased `math:spherical2cartesian`. Deprecation is separate from availability: `lowercase` retains its own contract and is not an alias for `lower`.

```sh
cqlmatic catalog --functions --limit 250
cqlmatic catalog 'array:reduceRow' --functions
cqlmatic catalog 'cql:function:array:reduceRow' --full --limit 1
cqlmatic catalog --profile
```

`--functions` reports the current argument names, positional roles, required values, base effect, scalar support and requirements from [the Rust catalog](../src/catalog.rs). [Parameter facts](../data/function-parameters.json) supply qualified documented choices, bounds and defaults; Rust contracts remain the argument-type authority. An empty choice list is not permission for arbitrary semantics, and a deployment-controlled maximum is not made universal by its documented default.

Documentation membership, lookup guidance and executable forms are separate. The scope ledger records additional documented forms and their conditions; it does not certify each form as implemented. Typed calls must lower through the structured plan and pass the same contextual checks as parsed CQL. Bounded English covers only its grammar above. Field grounding, optional target capability observations and result assessment add different evidence; none establishes full vendor-compiler parity or validates unrestricted English interpretation.

String-array (`s[]`) arguments accept quoted strings, bare words and numeric literals, including decimals and negative numbers. For example, [in()](https://library.humio.com/crowdstrike-query-language/functions-in.html) accepts `in(a, values=[3, 6])`. Parameter choice restrictions still apply.

Argument type codes:

| Code | Checked shape |
| --- | --- |
| `f`, `F`, `A` | One field name; one or array of field names; array of field names |
| `s`, `S` | String/bare word; string or array of strings/bare words |
| `s[]` | Array of strings, bare words or numeric literals |
| `b`, `n`, `i`, `j` | Boolean; number; unsigned integer literal; signed integer within the checked integer contract |
| `l` | Unsigned integer or literal `max` |
| `v` | Simple scalar/word, including a negative numeric literal; not an arbitrary expression |
| `e`, `p`, `e[]` | Scalar expression; predicate expression (same shape check); scalar expression or array of scalar expressions |
| `r` | Quoted regex-pattern string, checked separately |
| `d` | Positive whole-number fixed duration |
| `y`, `z` | Structured array name ending `[]`; documented prefix-style array arguments where that contract permits them; no arbitrary field-pattern expansion |
| `u` | Nonaggregate inline function or unlabeled pipeline |
| `q`, `q[]` | Unlabeled query with no attributes; one query, or an array of queries, that filter, assign and transform events |
| `Q`, `Q[]` | Named query; one named correlation aggregation query or an array of them |
| `g` | Aggregate call, qualified aggregate pipeline, or array of these; the nested context must actually aggregate |
| `P` | Scalar or singleton rename source with `as`, or array of explicit `[old,new]` pairs |
| `a`, `N`, `B` | General array where qualified; number or numeric array; explicit bit-index/name pairs |
| `R`, `t` | Connection-dependent remote query; qualified time literal |

Fixed durations use whole numbers with `ms/millis/millisecond(s)`, `s/sec/secs/second(s)`, `m/min/minute(s)`, `h/hr/hrs/hour(s)`, `d/day(s)`, `w/week(s)`, `mon/month(s)`, `q/qtr/qtrs/quarter(s)`, or `y/yr/yrs/year(s)`. Spaces before the unit are accepted in quoted values. Scope-specific duration bounds still apply. Signed anchor offsets require `+` or `-`. A signed zero offset is subject to interval and dimension checks.

### Function families

This family index covers every candidate name. Use the executable catalog output for the current per-argument contract; a family label does not permit every member in every scalar, aggregate or subquery position.

| Family | Canonical functions |
| --- | --- |
| Numerical aggregation | `avg`, `count`, `sum`, `min`, `max`, `range`, `stdDev`, `percentile`, `percentage`, `counterAsRate`, `callFunction`, `linReg`, `groupBy`, `stats`, `collect`, `selectLast`, `selectFromMax`, `selectFromMin`, `top` |
| Ordered sequences and sessions | `accumulate`, `appendAggregation`, `neighbor`, `partition`, `slidingTimeWindow`, `slidingWindow`, `series`, `session`, `statistics:holtWinters`, `window` |
| Time buckets and query time | `bucket`, `timeChart`, `duration`, `now`, `start`, `end`, `setTimeInterval`, `formatTime`, `findTimestamp` |
| Rows, fields and expressions | `head`, `tail`, `sort`, `table`, `select`, `drop`, `rename`, `eval`, `default`, `if`, `coalesce`, `getField`, `setField`, `split` |
| Event metadata and profiling | `eventFieldCount`, `eventInternals`, `eventSize`, `fieldset`, `fieldstats`, `explain:asTable` |
| Filters and regular expressions | `cidr`, `in`, `test`, `wildcard`, `regex`, `replace`, `sample`, `dropEvent` |
| Parsing | `parseCEF`, `parseCsv`, `parseFixedWidth`, `parseHexString`, `parseInt`, `parseJson`, `parseLEEF`, `parseTimestamp`, `parseUri`, `parseUrl`, `parseXml`, `kvParse` |
| Text and formatting | `lower`, `upper`, `lowercase`, `length`, `concat`, `concatArray`, `format`, `formatDuration`, `round`, `unit:convert`, `stripAnsiCodes`, `json:prettyPrint`, `xml:prettyPrint`, `writeJson`, `splitString` |
| Encoding and hashes | `base64Decode`, `base64Encode`, `urlDecode`, `urlEncode`, `hash`, `hashMatch`, `hashRewrite`, `tokenHash`, `shannonEntropy`, `crypto:md5`, `crypto:sha1`, `crypto:sha256` |
| Network and geography | `communityId`, `subnet`, `asn`, `ipLocation`, `geography:distance`, `geohash`, `reverseDns`, `bitfield:extractFlags`, `bitfield:extractFlagsAsArray`, `bitfield:extractFlagsAsString` |
| Independent sources, joins and tables | `createEvents`, `readFile`, `defineTable`, `remoteTable`, `persistedAggregationTable`, `readPersistedAggregation`, `join`, `selfJoin`, `selfJoinFilter`, `correlate`, `match`, `matchAsArray`, `ioc:lookup` |
| Visual output | `sankey`, `worldMap`, `transpose` |
| Query parameters and repeating mode | `beta:param`, `beta:repeating` |
| Flat arrays | `array:append`, `array:contains`, `array:dedup`, `array:drop`, `array:eval`, `array:exists`, `array:filter`, `array:intersection`, `array:length`, `array:reduceAll`, `array:reduceColumn`, `array:reduceRow`, `array:regex`, `array:rename`, `array:sort`, `array:union` |
| Nested arrays | `objectArray:eval`, `objectArray:exists` |
| Mathematics | `math:abs`, `math:arccos`, `math:arcsin`, `math:arctan`, `math:arctan2`, `math:ceil`, `math:cos`, `math:cosh`, `math:deg2rad`, `math:exp`, `math:expm1`, `math:floor`, `math:log`, `math:log10`, `math:log1p`, `math:log2`, `math:mod`, `math:pow`, `math:rad2deg`, `math:sin`, `math:sinh`, `math:sqrt`, `math:tan`, `math:tanh`, `math:iqrOutliers`, `math:rangeOutliers`, `math:stdDevOutliers` |
| Unicode text and expression predicates | `text:contains`, `text:editDistance`, `text:editDistanceAsArray`, `text:endsWith`, `text:length`, `text:positionOf`, `text:startsWith`, `text:substring`, `text:trim` |
| Timestamp components | `time:dayOfMonth`, `time:dayOfWeek`, `time:dayOfWeekName`, `time:dayOfYear`, `time:hour`, `time:millisecond`, `time:minute`, `time:month`, `time:monthName`, `time:second`, `time:weekOfYear`, `time:year` |

### Rules not encoded by a table cell

Argument aliases are `replace.replacement -> with`, `kvParse.prefix -> as`, and `join.repo -> view`. The `cidr`, `match`, `matchAsArray`, and `readFile` functions accept `table` as an alias for `file`. Supply either a declared table name or a supported lookup filename. Supplying both an alias and its canonical name produces a duplicate-argument error. Verify external files on the target.

Steps that drop unmatched events by default get advisory warnings that leave a query `ready`. [`regex`](https://library.humio.com/crowdstrike-query-language/functions-regex.html) and [`match`](https://library.humio.com/crowdstrike-query-language/functions-match.html) default to `strict=true`. A bound function call can be negated with `field =~ !function(...)` or `field =~ NOT function(...)`. A pipeline `regex()` with named capture groups and no `strict` argument warns `CQL_REGEX_STRICT_DEFAULT`, unless it is negated or written as `field =~ regex(...)`. A pipeline `match()` with no `strict` argument warns `CQL_MATCH_STRICT_DEFAULT`, unless it is negated or sets `include=[]`. Keep `strict=true` to filter, or set `strict=false` to keep unmatched events. Neither warns inside a `case` branch or `match` arm, where the call is the branch's condition. A [`case` or `match` statement](https://library.humio.com/crowdstrike-query-language/syntax-conditional.html) drops events that match no branch; it warns `CQL_CASE_NO_DEFAULT` when a branch sets fields and no branch keeps every event. The warning is omitted when the query's first `case` selects and labels sources using only tag filters and assignments. A branch keeps every event when all of its steps retain the input rows. A mapping call to `objectArray:eval` retains even events that lack the input array. To route events by array, test for an indexed member before the call. A quoted `"*"` is a literal string, not a catch-all.

Effects vary with arguments: `regex`/`match` with `strict=false` retain rows and resolve to transform; `ioc:lookup` filters only with `strict=true`, otherwise transforms; A positive join with `include` or `mode=left` resolves to a transform. A negated join filters and adds no fields, even when it has `include`. Predicate calls must resolve to filtering forms. Negating a catalog transform other than `eval` or `ioc:lookup` runs the transform with `CQL_NEGATION_NO_EFFECT`; its argument, placement and output checks still apply. Scalar calls additionally reject retaining filter forms, regex with named captures or `repeat=true`, and `splitString` without `index` (array output). `test` is a pipeline filter, not a scalar computation.

For word negation in a bound call, write `NOT` or `not`. For an array name with a backtick-quoted member, write the final `[]` after the closing backtick.

Argument roles matter as much as shape: `join.key/include`, `defineTable.include`, `match.column/include`, `readFile.include`, and `cidr.column` refer to foreign/exported fields. `parseJson.field` accepts one field or a list. `parseJson.include/exclude` are selector values, not input-field reads. Format arguments accept bare tokens such as `format(%.2f, field=value)`. `as`, `asArray`, `var`, and `timezoneAs` describe outputs/bindings. An output name can be empty, as in `rename(host, as="")`, which gives a table column without a header. CQLmatic warns with `CQL_OUTPUT_FIELD`, and later steps can read that column as `""`. `parseCsv()` needs a name for every column, and `match()` needs one for a single key. An empty `var` is accepted, as in `array:filter(array="hosts[]", function={false}, var="")`, where nothing reads the element. `drop.fields` removes fields; `rename.field` records renames. [`drop(..., mode=glob)`](https://library.humio.com/crowdstrike-query-language/functions-drop.html) reads its fields as patterns: `*` ends at the first character that equals the one after it, so `err_*_code` removes `err_internal_code` and keeps `err_external_reference_code`. A later read of a matching field is reported like a read after an ordinary `drop`. A pattern with another wildcard, or with a parameter, removes no field by name. Scalar `field` expressions read fields; a literal string passed to a field-name argument names a field rather than supplying that field's content.

Query arguments normally start independent source/lineage contexts. `series.startmatch/endmatch` and the `where` clauses of `selfJoin` and `selfJoinFilter` continue the incoming context. They may filter, assign and transform events, and contain no aggregate, source or definition (`CQL_FILTER_QUERY_REQUIRED`). `selfJoin` and `selfJoinFilter` use original event fields outside a `where` clause unless `prefilter=true` forwards the clause fields. `CQL_WHERE_CLAUSE_FIELD` blocks a read of a field set only in a clause when no other input field of that name is known. This applies to `selfJoin`'s `collect` and `select` fields as well. Set the field before the self join or use `prefilter=true` to work with matching clause events. Non-aggregate array `function/condition` arguments establish scoped element bindings and prohibit aggregate/source/definition/correlation effects, including inside branches. The array reduction family instead permits qualified element aggregation. Aggregate `function` arguments accept aggregate calls, qualified composite pipelines, and arrays of them. A composite may filter, aggregate, then transform/project its result, but it must aggregate; output names and count lineage follow the final nested pipeline rather than every intermediate field. A scalar function by itself is not an aggregate. Context checks are recursive; listing a function in this index does not authorize using it in every nested position.

Default reads, outputs, conditional writes, projection and source replacement are tracked:

- Omitted input reads include `@rawstring` for regex/replace/parseJson/kvParse/splitString/findTimestamp, `@timestamp` for formatTime, time components and temporal aggregates, `ip` for asn/ipLocation, and `_events[]` for split. Time functions can use optional timezone metadata as a fallback when present. Wildcard with omitted/empty fields reads the original event fields.
- Common default scalar output names: `_lower`, `_upper`, `_length` (length/array:length), `_concat`, `_format`, `_if`, `_base64Decode`, `_urldecode`, `_shannonentropy`, `_coalesce`, `_getField`, `_splitstring`. `replace` defaults to rewriting its field or `@rawstring`; `round` defaults to its input field. Explicit `as` overrides the relevant default. `formatTime` requires `as` unless a direct `name := formatTime(...)` assignment supplies the output field. The `eval(name=formatTime(...))` form requires `as`. `getField` with a dynamic field name cannot prove which deployment field was read.
- Projection/aggregates retire input columns unless the specific aggregate retains them. Count defaults to `_count`; `range(field)` is a numeric reducer writing `_range` (maximum minus minimum), not a row-selection operation; group/stats/bucket/timeChart/session combine declared keys/functions (default count); bucket/timeChart add `_bucket`; session adds `@timestamp` and `_duration`; series exports collected fields, `@timestamp`, `_duration`; fieldset exports `field`. `fieldstats` exports `field`, `_count`, `distinct` and the `groupBy` fields. It groups by `#type` by default. Use `groupBy=[]` to omit group columns. `sankey` exports `source`, `target` and `weight`. The output names of `transpose` and `worldMap` are treated as unknown. Collect/selectLast export their fields; selectors export `include`; head/tail/sort retain inputs. Top exports its key(s), ranking output (`_count`, `_sum`, or `_max`, unless `as`), plus `percent` when requested. `percentile` writes one field per distinct percentile value, named `_` (after the `as` prefix, if any) and the value rounded to four decimal places without trailing zeros: `percentiles=["50.0", 99.50, 1e1]` writes `_50`, `_99.5` and `_10`, and `_50.0` is not a field. A parameter among the percentiles leaves the output names unknown. Review target runtime values and ties.
- `createEvents` emits raw strings; parse them or extract the field before a stage reads it. `createEvents`/`readFile` replace the stream, so earlier filters do not constrain replacement rows. `readFile(table=...)` can preserve a known declared export schema, while unknown all-field exports remain unknown. Creating a local field with the same name does not prove ownership of unknown imported members.
- `parseJson(handleNull="discard")` removes a null key/value pair, `empty` emits an empty string, and `keep` retains the text `null`; `excludeEmpty` is a separate rule. Nullable parsing, retaining regex, left joins and enrichments may leave incoming values or no value. A query-produced name is not proof of value presence or meaning. Conditional branch writes merge conservatively. Names beginning with `#` can be written and read like other output names. Quote a name that has spaces, such as `count(as="# of Queries")`. `default` does not report its own `field` as dropped when an earlier projection left it out or a `drop` removed it.

The checker applies `CQL_DROPPED_FIELD` to literal `getField()` reads and required default inputs, including `_count` for `sort()`, after a step leaves them out. For a missing default input, the warning identifies the function, default and remedy. An omitted `sort()` key on plain events needs no map entry. Optional timezone metadata may be absent, including with `--require-observed`. `array:reduceAll()` can retain row fields when its function does. Dropping one array index leaves its siblings available and a later write can restore the index.

### Endpoint and aggregation caveats

For `sort` and `table`, give one `order` or `type` value for all sort keys, or one value per key. For `table`, the keys come from `sortby`. Use either `order` or the legacy `reverse` argument.

`base64Decode.charset` accepts UTF-8, UTF-16LE, UTF-16BE, ISO-8859-1. `kvParse.onDuplicate` accepts keepFirst/keepLast; `separatorPadding` yes/no/unknown; separator must be one character. Scalar and single-element list renames require `as`. Pair renames can repeat targets and omit `as`. Overlapping input/output pairs are unsupported. `round.how` is round/ceil/floor. `lower.type` is accepted with a warning because its distinction from locale is unresolved; verify target behavior.

`ioc:lookup` accepts `type` and `confidenceThreshold` values in any letter case. `sort`/`table` order accepts `ascending`, `descending` and any beginning of these words, such as `asc` or `des`, in any letter case; `array:sort` accepts only asc/desc/ascending/descending. Comparison types are lower-case hex/number/string; `table(type=any)` is invalid. Defaults apply when arguments are omitted: sort uses `_count`, descending numeric order and 200 rows; named limits and target ceilings are distinct. `top` accepts error percentages from 0 through 100 and warns about target support for fractional values. Use one of sum or max ranking. Collect has distinct-value/memory caps and undefined value order. SelectFromMax/Min ties choose an unspecified event; selectLast depends on event time/ties. Standalone formatTime with explicit seconds/milliseconds unit requires an exact signed-long integer timestamp literal, or warns for an unverified runtime expression; auto is also accepted. Formatting is presentation, not proof that its input was correctly interpreted.

Integer and limit parameters accept quoted integers and decimals with a zero fraction; bounds apply after conversion. String parameters also accept numbers; Boolean parameters accept bare or quoted true/false in any letter case. String arrays also accept singleton string, word or number values, Boolean elements and empty lists; nested arrays and executable values remain invalid. Numeric parameters require finite literals. Literal bounds are checked against both the exact decimal spelling and the double-precision reading; either reading outside the bounds is rejected. This includes the exclusive zero/one bounds of `percentile.accuracy`. `sample.percentage` accepts values from 0.01 to 100. Each value in `percentile.percentiles` must be between 0 and 100, inclusive. Both arguments accept bare and quoted numbers with the same bounds. `top.rest` accepts `true` or `false` in bare or quoted form. It also accepts a custom label for the remainder row. Other string parameters retain their own type and choice checks.

A direct assignment `name := function(...)` supplies `as=name`. The function must support `as`, and the call cannot supply a second alias. The function determines whether this writes a single field or several fields with the assigned prefix. Direct assignment of the experimental `array:reduceColumn` is outside the supported profile. Assigned expressions share dropped-field warnings with bare calls. Composite aggregate outputs and array element variables remain local; continuing filter queries retain the incoming event projection for these checks.

`setField` accepts literal and computed targets. The checker tracks a quoted literal target. Targets computed from a field or expression have unknown output names. Deprecated `lowercase` can transform a finite field-name set with `include=fields` or `both`; the reference examples leave old-name retention unqualified, so neither presence nor removal of an old name is guaranteed. Wildcard mutation is unsupported. `eventFieldCount`, `eventInternals` and `eventSize` require stored input before aggregation or source replacement. Internal event size is distinct from billed ingestion size. `reverseDns` requires a top-level aggregate result phase and cannot run in a subquery. Its checked explicit limit is 1 through 20,000.

Literal replacement references in [`replace()`](https://library.humio.com/crowdstrike-query-language/functions-replace.html) use numbered captures such as `$1`. A reference to a missing capture is invalid. `$0` refers to the entire match.

### Arrays

Use physical paths (`items[0].name`) for projection; a logical `items[]` marker is not whole-array projection or evidence that all indices/members exist. `array:eval` binds a scalar; objectArray functions bind members (`x.name`). Explicit `var` is a simple data identifier. Bindings and temporary inline fields do not escape into the outer event. Object member grounding remains tied to the source array, including under binding-name shadowing.

`array:eval` callbacks must write the output base on every surviving branch. `objectArray:eval` requires a different output array and can write a new array below the input path. An object-array callback that only filters or captures writes no new array elements. `CQL_ARRAY_NO_OUTPUT` is a blocking warning in this case. Assign the desired value to the output base inside the callback. A temporary capture inside the callback does not become a standalone event field. Eval/filter output reuse warns: old physical indices after a gap may survive, and no cleanup is inserted. A fresh prefix reduces collision risk but is not runtime shape proof. Nullable writes and unknown imported array members cannot establish complete ownership. `splitString` without index produces indexed output; scalar assignment requires index. `split` expands physical indices, adds `_index`, can rewrite `@id`, defaults to `_events[]`, and warns about shape/memory; verify strip mappings.

Element pipelines cannot aggregate, replace or define an event stream. These restrictions also apply to assigned calls and calls inside case/match branches.

`array:append`, `dedup`, `drop`, `rename` and `sort` operate on indexed scalar arrays; traversal gaps and destination reuse can change what survives. `array:reduceAll` reduces elements across events, `array:reduceRow` reduces each event's array, and `array:reduceColumn` groups corresponding indices across events. An `array:reduceAll` reducer that keeps whole rows, such as `groupBy(x, function=tail(1))`, also keeps the original event fields. Union/intersection have aggregate set semantics and no promised output ordering. Their feature prerequisites do not apply to every function in the array namespace.

### Falcon sensor data

Filter by `#event_simpleName` first. For one platform, look for the indexed tag `#os.type` and check its values in your source. If the source has only `event_platform`, use the spelling you find there.

To trace a network, DNS or file event to its process, check for `ContextProcessId`. Match it to `TargetProcessId` on a `ProcessRollup2` event with the same `aid`. To find the parent, match the child's `ParentProcessId` to the parent's `TargetProcessId` on that same device. Confirm the fields on both event types. A process may have started before your search window. Search for the pattern with `cqlmatic catalog ContextProcessId --full`.

Check the time unit before formatting. For Unix seconds with a fraction, multiply by 1000 to get milliseconds. For example, `startMs := launchSeconds * 1000` preserves the milliseconds for `formatTime()`. Skip the conversion for a field already in milliseconds.

### Mixed sources, joins and tables

Before counting a vendor's events across repositories, check which repositories contribute. For example, run `#Vendor=orchid | groupBy([#repo])` in the authorized view. Repositories whose names start with `xdr` may contain events associated with detections. Check for overlapping activity before adding counts. If you want to exclude all repositories with that prefix, use `#Vendor=orchid #repo!="xdr*" | count()`. Keep them when the question concerns the detections themselves.

Put the smaller set of rows in the subquery or table when either direction gives the same answer. This reduces the risk of hitting the row limit. Reversing a left join changes which unmatched rows survive. Check how many matches you need per key before swapping sides.

In a [`join()` subquery](https://library.humio.com/crowdstrike-query-language/functions-join.html), explicit lookbacks for both `start` and `end` count back from the end of the main search. If it ends at 12:00 UTC, `start=4h, end=2h` searches from 08:00 to 10:00 UTC.

**First seen in a window.** Build a table of keys from an older window that ends before the current one starts. Use a negated `match` to keep current keys absent from that table. For example, set the main search to June 2, 2026 UTC. The table below covers June 1 UTC, from midnight through 23:59:59.999. Both windows need authorization.

```cql
defineTable(query={#repo=orchid badge=* | groupBy([badge], limit=max)}, name=prior, include=[badge], start=1780272000000, end=1780358399999)
| #repo=orchid badge=*
| !match(file=prior, field=badge)
| groupBy([badge], limit=max)
```

A missing day or a truncated table can make an old badge look new. Check coverage and group limits before reporting a badge as first seen. Name the comparison window in the report. Search for the pattern with `cqlmatic catalog first-seen --full`.

Join/match keys must be nonempty and have equal arity; repeated slots still count. Join mode is inner/left. Join limit is 1..200,000; `max` must be positive. Joining with omitted include imports no extra fields in the profile. Check cardinality and subquery caps; post-join row order is not established. External windows/views remain independent from source selectors and require deployment review.

`setTimeInterval` requires named `start`, as in `setTimeInterval(start=1d) | count()`, and can appear once, first at the top level before filters or other declarations. It overrides external query time settings and produces `CQL_QUERY_TIME_OVERRIDE`; review the effective interval against the intended API/MCP bounds. `defineTable`, `remoteTable` and `persistedAggregationTable` declarations occupy the following top-level preamble; table count is bounded to ten. A remote query is required in both connection forms, and the CQL subquery form also requires `include`. The declaration rules exclude combination with join/selfJoin/selfJoinFilter. Put table declaration calls in the first steps of a typed plan, after any leading `setTimeInterval` call. Generation emits that preamble before the plan's source selectors and filters, as in [the machine-owner match plan](../examples/machine-owner-match.plan.json). For `defineTable` and `remoteTable`, `include=*`, `include=[*]` and `include=["*"]` export all columns. A wildcard cannot appear alongside another column. Names in `defineTable` cannot contain periods. `CQL_TABLE_UNUSED` reports a declaration that no lookup reads. Reads inside subqueries count. If the query calls an unknown function, table usage stays unresolved. Use the declared name in `match(file=...)` or another table-reading call. External lookup names use a `.csv` or `.json` suffix, except `readFile`, which takes `.csv` files. All-fields exports preserve unknown shape when the defining query lacks an exact projection; unknown does not prove a column present or absent.

The profile checks interval endpoints on `setTimeInterval`, `join`, `defineTable`, `remoteTable`, `persistedAggregationTable` and `readPersistedAggregation`: `now`, positive whole-number fixed lookbacks such as `2d`, and epoch milliseconds from 0. A date is not an endpoint: for `start="2026-01-01T10:00:00Z"`, the message gives the value to write, `start=1767261600000`. A plus sign, as in `end=+5m`, is reported as `CQL_UNSUPPORTED_DURATION`. Existing string-typed endpoints require quoted epoch values. Only `setTimeInterval` also accepts anchored endpoints such as `"now@d"` and calendar endpoints such as `"calendar: 2months"`. CQLmatic reports that their window is unknown until execution. Use a fixed duration for `bucket` and `timeChart` spans. Unqualified spellings, including zero durations and strings such as `garbage`, produce `unsupported`, matching the other bounded duration checks. Numeric epoch zero remains supported. `remoteTable` requires named arguments. Catalog name-omission facts retain the parameter-table annotations; finite example-only positional forms for `getField` and `math:cosh` are explicit exceptions. `parseTimestamp` binds its unnamed argument to `format` and requires a named `field`.

A time without a sign looks back: `setTimeInterval(start=1d)` starts one day ago. A minus sign looks ahead, so `setTimeInterval(start=2d, end=-1d)` covers the time from two days ago until tomorrow, and `setTimeInterval(start=-1d)` starts after its own end and does not run. In a subquery, both times count from the end of the main query's interval: `end=1h` stops one hour before that end and `end=-1h` one hour after it. `CQL_FUTURE_TIME` reports the minus sign and gives the value to write.

All six interval functions reject provably reversed endpoints within the same time domain: a duration without a sign looks back, one with a minus sign looks ahead, and epoch values are absolute. They also reject an interval without length, such as `start=1h, end=1h`. An omitted `end` counts as the end of the search, so `start=now` alone is reported too. Mixed relative/absolute endpoints are retained; their usefulness and effective runtime interval still require review.

Both persisted aggregation functions require a tag and a view. With `include`, list distinct, exact field names. Omit it to read all stored fields. Include `@timestamp` when a later step such as `bucket` needs time. A persisted aggregation table also retains the repository ID and name columns. Use the declared table in a lookup to avoid `CQL_TABLE_UNUSED`.

For an aggregation with rollup support, provide both `span` and `timezone`. For stored results without rollup support, omit both. Use a positive fixed duration and UTC or another zone with a fixed zero offset. Verify that the span is a multiple of the aggregation's schedule and that the target accepts the timezone.

`CQL_ABSOLUTE_TIME_FILTER` is an informational note on the query's leading filter, which is its filter stages before the first function call or other stage. The note is given when that filter compares `@timestamp` with a number using `<`, `<=`, `>` or `>=`, such as `@timestamp >= 1700000000000`, on its own or joined to the rest of the filter by AND. A fixed time ties the query to one window; give the window as the search request's `start` and `end` instead. It is reported once per query. A query that contains a subquery gets no note. Neither does a query that calls `setTimeInterval`, `bucket`, `timeChart`, `start()` or `end()`, which set, divide or read the search window. A comparison inside an OR or a negation, in `test()`, in a `case` or `match` branch, or after a function call or another stage gets no note. Generation still emits a plan's `@timestamp` comparisons as written. The note never changes `ready`, and `--fail-on-warning` ignores it. A comparison with an expression such as `now() - 3600000`, with another field, or by equality gets no note.

`matchAsArray` writes to `_row[]` by default. Match mode is string/glob/cidr; deprecated `glob` cannot be combined with mode. Glob and CIDR matching take one field and column, each written as a scalar or a one-element list. CIDR matching cannot use `ignoreCase=true`. `nrows` is 1..500 or its supported max sentinel. Omitted include imports all non-key columns (tracked only when table columns are known); explicit include gives a bounded contract. `strict=false` retains unmatched rows. `CQL_MATCH_NROWS` checks a non-negated `match` against an in-query `defineTable` (not statically proven to fit within the effective `nrows` bound via a whole-table row cap or, for exact case-sensitive string matching, a one-row-per-key `groupBy`) that imports a non-key column which a later filter or `test()` compares with `<`, `<=`, `>`, or `>=`, following the same `:=`/`eval` propagation rules as `CQL_JOIN_MAX`; it warns when `nrows` is omitted (default `1`), and emits an informational note for explicit numeric `nrows` (`1..=500`), `nrows=max` (capped at `500` rows per event), and parameterized `nrows`.

Enrichment depends on the available data. `asn` can add `.asn` and `.org`. `ipLocation` can add `.country`, `.state`, `.city`, `.lon` and `.lat`. A lookup may return only a country or no location at all. Filtering or grouping on `ip.state` or `ip.city` can silently drop many events. To keep an explicit group for missing cities, use `default(field=ip.city, value="Unknown")` before grouping.

`ioc:lookup` produces `.detected` plus nullable indexed members. IOC type is domain/ip_address/url; confidence is unverified/low/medium/high; include is limited to indicator, labels, last_updated, malicious_confidence, published_date, type. Do not interpret stale/incoming retained values as a fresh enrichment hit.

### Temporal and correlation

A duration can have spaces between its number and unit, as in `"1 hr"`. Keep the unit at the end of the quoted duration.

`appendAggregation()` adds summary rows after existing result rows. Use it after an aggregate such as `head()` or `groupBy()`, or on input from `createEvents()` or `readFile()`. Supply one aggregate call or one aggregate subquery.

Use a positive duration with a unit for `bucket` and `timeChart` spans. `window(buckets=...)` takes 1 through 1,500 buckets, `selfJoin(limit=...)` takes 1 through 1,000,000 rows, and `regex(limit=...)` takes 0 through 500 matches. Each `parseFixedWidth` column width is at least 1. The columns of `parseCsv` and `parseFixedWidth` need distinct names. `formatDuration(precision=...)` takes 0 through 7 units. When both `concatArray` indices are given, `from` must be at or below `to`. For `format()`, use at most 19 in the precision part of conversions such as `%.19f`. The `%s` conversion can use higher precision.

If the requested `span` would produce more than 1,500 time buckets, `timeChart` uses a longer span without a warning in the rows. For example, `span=1m` over three days would need 4,320 buckets. Check the interval between consecutive `_bucket` values before reporting counts per minute.

In `xml:prettyPrint()`, use `step` from 0 through 20 and `width` of at least 1. In `json:prettyPrint()`, use `step` of at least 2.

`formatTime()` takes a field name or numeric literal for `field`. Assign a computed timestamp first, then pass the new field to `formatTime()`.

`@timestamp`, `@ingesttimestamp`, `now()`, `start()` and `end()` use epoch milliseconds. Falcon sensor fields such as `ProcessStartTime` and `ContextTimeStamp` use epoch seconds and can have a fractional part. Multiply by 1,000 before comparing or subtracting timestamps in milliseconds. To format a fractional sensor time, assign the converted value to a field and pass that field to `formatTime()`. You can also convert the field with `parseTimestamp(format=seconds, field=ProcessStartTime, as=started_ms)` before formatting. For a difference in whole seconds, pass `from=s` to `formatDuration()`. For a fractional difference, convert it to whole milliseconds before formatting. The checker uses measured field shapes from the map when available and skips these default field units after a stage removes or rewrites the field.

The checker keeps the sensor unit when a stage copies a field or an aggregate selects an existing value, including the ranked value from `top(max=...)`. It keeps a known shared sensor unit through `coalesce()`. A `range()` of sensor timestamps in seconds is a duration in seconds. A parser with open outputs clears the original unit assumption for any field it could write.

Call `statistics:holtWinters` after an aggregate such as `sort`, `bucket` or `groupBy`. Sort the input series by time. Its default output is `_prediction`. Initial rows can lack that column. Forecast rows contain the prediction and include a timestamp when one can be calculated.

For [`format()`](https://library.humio.com/crowdstrike-query-language/functions-format.html), the highest field position referenced must match the number of listed fields. Indexed and repeated references are allowed. The maximum field width is 1,048,576. Use `%%` for a literal percent sign. The checker also checks literal patterns for [`formatTime()`](https://library.humio.com/crowdstrike-query-language/functions-formattime.html) and [`parseTimestamp()`](https://library.humio.com/crowdstrike-query-language/functions-parsetimestamp.html), and literal units for [`duration()`](https://library.humio.com/crowdstrike-query-language/functions-duration.html). Time zone checks cover name and offset syntax. Verify the name is available on the target. A `parseTimestamp()` pattern without a time zone takes the zone from the event's `@timezone`. After steps that remove this field, such as `groupBy()` and `select()`, set `timezone`.

`bucket` and `timeChart` accept positive durations for `span` and `minSpan`, including fixed-length month, quarter and year units such as `1mon`, `1q` and `1y`. A month is 30 days. Calendar-based spans such as `calendar:1mon` are unsupported. Use `auto` only for `span`. Buckets are 1..1500, series limit 1..500; unit arrays have one element or one per aggregate. Omitting `limit` on `bucket` with a non-empty `field` or `timeChart` with `series` defaults to `10` series (`limit=max` is unsupported). `CQL_TIME_BUCKET_SERIES_LIMIT` notes the default cap for a final chart and warns if a later step filters, counts or compares its rows. No cap warning is needed when the possible series are proven to fit. A fixed `span` takes precedence over `buckets`. When the width is chosen automatically, `buckets` sets the requested count. `minSpan` sets a minimum width and raises an explicitly smaller span to that minimum. The effective span holds for a window at least as long as that span and at most 1,500 times as long. A window outside that range can silently change the width. If the requested span changes because of `minSpan` or a known window, CQLmatic warns on a final chart and blocks later operations that depend on the bucket rows. The search guard uses the request window when both bounds are absolute or both are relative. Time zone alignment, trailing data and memory caps can affect the returned buckets. Timestamp detection is nullable and can use current date/year; verify fully dated inputs and epoch values across timezone/DST. Session/series depend on timestamp order, key scope, gaps and memory; series memlimit is 1 byte..1 KiB: a decimal number of bytes with an optional B, KB or KiB unit in any letter case, such as `512`, `1kb` or `0.5KiB`. Neighbor requires input; direction is preceding/succeeding and distance 1..10,000. Establish order directly before neighbor when required; aggregation can invalidate prior order.

`accumulate`, `neighbor`, `partition`, `slidingWindow` and `slidingTimeWindow` require a preceding aggregate, also when written inside an aggregate's `function` argument: `groupBy([aid], function=neighbor(x))` needs an aggregate such as `sort(..., limit=max)` or `head` before the `groupBy`; uncertain ordering carries a sequence-order warning. `window` is a different form: use it only as the aggregate argument of `bucket` or `timeChart`, with exactly one of `span` or `buckets`. It excludes the current bucket, while event/time sliding-window forms include the current event unless configured otherwise.

`slidingTimeWindow.span` and `window.span` accept fixed-length durations, including month, quarter and year units. `slidingTimeWindow.span` also accepts integer milliseconds. Other spellings, including negative or zero spans, produce `unsupported`. Use the case-sensitive `timestampField` argument to select the input timestamp field.

The bundled `series.memlimit` default is `1KiB`. Saved-result assessment treats both the omitted default and an explicit memory cap as unverified limits; returned rows do not establish whether the cap affected completeness.

`series()` produces `@timestamp` and `_duration`. Listing either field or `@id` for collection produces `CQL_SERIES_RESERVED_FIELD`. To collect their input values, use `collect()`.

Correlation must be top-level in an independent query, cannot follow aggregate/source replacement, and cannot combine with join. Generic correlation can inherit an ordinary prefix context; the specialized typed stage has stricter sole-stage placement. Mandatory queries cannot aggregate/replace/define streams or nest correlation. Aggregation queries can aggregate but cannot replace/define/nest correlation. Labels are unique across both lists. Links target a different mandatory label and bare field; place them directly in named pipelines. At the end of a filter expression, links can follow a space or `AND`, as in `kind=sample join_id <=> origin.join_id`. Use a pipe between a filter function and a link. Mandatory links are last (only further links may follow). In an aggregation query, the links stand directly before the aggregate, after every filter and assignment. Supply at least two queries in total, including at least one mandatory named query. Connect all mandatory queries using equality links or shared `globalConstraints`. Use a `within` window of at least one second.

Assigned aggregates obey the same placement rules as bare calls. Correlation input constraints are grounded before the first aggregate, including assigned reducers. `case` alternatives and `match` arms are filter queries: they may filter, assign or transform, but cannot call aggregates, `join`, `selfJoin` or `selfJoinFilter` (`CQL_BRANCH_FUNCTION`). Aggregate and join before or after the conditional. Function arguments with their own subqueries or sub-aggregates keep their argument-specific rules, and none of them may hold `join`, `selfJoin` or `selfJoinFilter` (`CQL_JOIN_PLACEMENT`); the subquery of `join` is its own query and may join at its top level. `selfJoin` and `selfJoinFilter` must also run on the event stream before aggregation or source replacement (`CQL_JOIN_PLACEMENT`).

Mandatory named queries may be passed as unnamed query arguments, a single `query=label:{...}`, or a `[...]` list (`query=[...]` or unnamed `[...]`); mixing `query=` or a query list with additional query arguments is rejected (`CQL_DUPLICATE_ARGUMENT`). Mandatory named queries may specify include fields or explicit all-fields. Aggregation queries may specify after/before anchors referring to mandatory names; other attribute/context combinations are unsupported.

`sequenceBy` and `jitterTolerance` require `sequence=true`. Jitter must not exceed `within`. When you set both `jitterTolerance` and `sequenceBy`, start `sequenceBy` with `@timestamp` or `@ingesttimestamp` to avoid `CQL_JITTER_SEQUENCE_FIELD`. Set `iterationLimit` from 1 through 20. It defaults to 10. [Jitter requirements](https://library.humio.com/release-notes/rn-1-246-0.html) · [Iteration limit](https://library.humio.com/release-notes/rn-1-239-0.html)

When a correlation has at least two mandatory queries and `sequenceBy` names a field already equated across mandatory queries via `globalConstraints` or a same-field `<=>` link, `CQL_CORRELATION_SEQUENCE_BY` warns that equal values fall back to later `sequenceBy` fields and then `@id` instead of default timestamp ordering. Root names a mandatory query. Temporal offsets cannot use custom non-timestamp `sequenceBy` dimensions. A single open interval offset must be smaller than `within`. Same-anchor zero or reversed intervals and provably reversed timestamp order are rejected. With different anchors, actual timestamps determine the interval. The `within` argument does not bound a closed interval. [`correlate()`](https://library.humio.com/crowdstrike-query-language/functions-correlate.html)

Aggregation queries require a static at-most-one-row proof. Count/scalar reducers, qualified stats and head(1)/tail(1) can establish it; multiplicity-expanding operations can invalidate it. `collect(multival=false)` alone does not prove one row: add a later head(1)/tail(1). A reducer after repeated extraction can restore the bound. Correlation exports fields under `Label.field`, including each mandatory query's built-in `Label.@id`, `Label.@timestamp`, `Label.@ingesttimestamp`, and `Label.@timestamp.nanos` (unless dropped or projected out in that query), plus enabled constraint values; bare `@id` and `@timestamp` are not exported, and `includeConstraintValues=false` removes the implicit constraint-value export route. Unknown include-all shapes remain unknown, not universal evidence for names below that prefix. An accepted correlation always carries the informational `CQL_CORRELATION_CAPABILITY` note about target capability, timestamps and runtime behavior.

`CQL_UNEXPORTED_FIELD` warns when the query reads a field that a correlate does not export: after the correlate, a name outside its outputs; inside it, a field that correlate reads from a named query, such as either field of a link, or `@timestamp` when no `sequenceBy` is given, and that the query does not output at that point. In an aggregation query that point is its first aggregate. The warning names the fields and the named query they were expected from. A `QUERY.FIELD` read after the correlate is reported when that named query removed the field, for example with `drop`, even when the query has `include: *`. A name after the correlate that carries no query label is reported against correlate itself, which names the fields of each query `QUERY.FIELD`. A field removed after the correlate is not reported against it, and a later `select`, `table` or aggregate ends this tracing. `grounding.basis` keeps "not exported by preceding query" for each such field; with `--require-observed` the field is listed in `grounding.missing` instead of a warning. A read that `CQL_DROPPED_FIELD` also reports gets both warnings.

The same code names a missing key or included column when a join subquery or a table defined in the query has excluded it. A lookup file with unknown columns requires separate evidence.

`CQL_JOIN_MAX` warns when a `join` without `max` includes a field, other than a join key, that a later filter or `test()` in the same query compares with `<`, `<=`, `>` or `>=`, as a time-window test does. `join` keeps one matching subquery row per key unless `max` is set, so the comparison may test only one of several matches. The check follows the included field and its copies made by a `:=` or `eval` expression through later filters and `test()`. Any other stage ends the check, including `rename`, an aggregate, `case`, `match` and a function written with `:=`. A `:=` or `eval` that sets the field from anything else stops following it, as does a filter that must match a regex with a named capture of the field. A subquery that returns one row, such as one ending in `head(1)`, is not reported. A one-row-per-key `groupBy` also suppresses the warning, even when followed by ordinary comparisons or `select`. The `groupBy` can leave out join keys that a `selectFromMax` or `selectFromMin` in its function includes. A `groupBy` `limit` in the subquery is not taken into account.

## Availability and optional function observations

Run `cqlmatic status` for the version and date of the bundled query reference. `CQL_ARGUMENT_UNKNOWN` gives an `invalid` outcome when an argument is missing from that reference. `CQL_UNSUPPORTED_FUNCTION` gives an `unsupported` outcome when the checker lacks a function. Check shows errors before notes and warnings when it refuses a query. When an error shows a concrete CQL form, use it to repair the query and check again. For a name the checker cannot identify, compare the spelling and the reference version with your platform. For `lookup()`, see `match()`.

`CQL_LEGACY_FUNCTION` is informational. Check accepts `rdns()`, `pow()`, `mod()`, `shannon_entropy()` and `to_radix_10()`. Use `reverseDns()`, `math:pow()`, `math:mod()`, `shannonEntropy()` and `parseInt()` in new queries. When replacing `rdns()`, retain the address field through the aggregate that precedes `reverseDns()`. [`reverseDns()`](https://library.humio.com/crowdstrike-query-language/functions-reversedns.html)

The function ledger records minimum versions, feature flags, lifecycle and resource conditions separately from Query applicability. `CQL_TARGET_REQUIREMENT` warns when a form needs a version newer than 1.267 or when a newer version enforces a rule the query violates. This warning is nonblocking. With `--fail-on-warning`, it returns exit code 1. Other unverified prerequisites produce informational notes. Documented introduction versions through 1.236 are omitted from these notes.

Only the exact forms covered by the optional cases below can qualify through automated capability evidence. For other functions and forms, verify the documented prerequisite on the target. `CQL_TARGET_OBSERVED` is informational evidence for a matching form, and `CQL_FUNCTION_LIFECYCLE` warns about experimental, beta or deprecated usage. Examples of prerequisites include:

- `array:intersection`, `array:union`, `array:reduceRow` and `array:reduceColumn` require `ArrayFunctions`; the latter three carry experimental-use warnings in the reference.
- `beta:repeating` requires `RepeatingQueries`, is beta, and has no effect on an ordinary historical query. Its presence or a successful no-op does not confirm repeating behavior.
- `remoteTable` requires Falcon NG-SIEM and an accessible configured federation connection. CQL and other connection languages use different query forms. `readPersistedAggregation` requires an existing tagged aggregation; stored-result support is documented from 1.252 and rollup from 1.263. `persistedAggregationTable` reads the same results into a table and is documented from 1.270. The `include` argument in either function requires version 1.271 or newer. [Persisted aggregation field selection](https://library.humio.com/release-notes/rn-1-271-0.html)
- Lookup files/tables, IOC data, unexpired MaxMind data and DNS resolution are external prerequisites. Syntactic acceptance does not verify availability, permission, data freshness, lookup matches or enrichment output.
- `explain:asTable` is experimental ad hoc profiling that replaces ordinary results; its reference excludes scheduled searches, triggers and combination with correlate. Two-pass joins, live table snapshots and ordered sequence functions have distinct context restrictions.

After an ordinary field pack is active, inventory offers a separate optional function-check phase. It can be deferred without losing field-discovery progress. The shipped cases cover the four `ArrayFunctions` operations above and `math:sqrt`; they use fixed temporary-event queries and defined expected results. They do not cover all function names, argument forms, resource types, parser contexts or feature flags.

The inventory actions are `prepare-capabilities`, `dispatch-capability`, `submit-capability`, `pause-capabilities` and `resume-capabilities`. Preparation requires the confirmed environment, a caller-attested authorization-context identifier, the verified host session, finite attempt/time allowances and protected evidence of a provider-enforced search lifetime. Dispatch reserves one exact case and returns its tool arguments; it does not call MCP. Relay it only through the authorized host, retain the complete result and exact termination settlement, then submit them. Failed/retried attempts consume the same allowance. Unresolved termination blocks later inventory dispatch; pause/resume retains the original remaining budget.

An observation qualifies only for the exact authorization context, environment/CID and view, case revision and resource binding. The current fixed cases use no external resource binding. A completed result must satisfy its expected-output check; an error, timeout, missing result or different output remains `unknown`. A newer unknown attempt does not inherit an earlier success. Dated positive evidence expires after 30 days and must be refreshed for the same scope. Generation/checking uses `context.execution_context_id` to match that authorization context; the same CID alone is insufficient. This evidence does not change the ordinary field pack or attest general tenant functionality.

## Runnable examples and expected results

[Query-reference examples](../examples/query-reference/README.md) provide complete synthetic requests, canonical rendered CQL, expected diagnostics and offline commands for rate aggregation, arrays, independent-source joins, table lookup, buckets/order and named correlation anchors. Existing [endpoint classification](../examples/endpoint-classify.request.json) and [process grouping](../examples/process-count.plan.json) cover endpoint filters/ordered branches and grouping; reuse them instead of treating narrative examples as executable contracts.

These examples run with no pack and therefore exercise query construction/static acceptance, not observed grounding. No target query is executed. Review actual result warnings, source bindings, missing policies, caps, event ordering and field meaning before using a query against real data.

## Knowledge beyond executable coverage

Use `cqlmatic catalog 'TOPIC' --limit 10` for attributed knowledge, `catalog --functions --limit 250` for executable function contracts, `catalog --recipes` for recipes, and `catalog --profile` for limits. See [bundled knowledge provenance](../data/provenance.json) and the [official CQL documentation](https://library.humio.com/crowdstrike-query-language/) for broader language details. Lookup support does not expand checker coverage. For example, `dedup` remains unsupported; grouping plus projection only answers the narrower unique-key-row request, discards other columns, and still has grouping ceilings.

A leading or trailing pipe in the top-level query, or a leading pipe in a subquery with a stage, produces an informational `CQL_EMPTY_STAGE` note. A pipe by itself still warns because the query has no stage. Interior empty stages, trailing pipes in subqueries, and leading or trailing pipes in `case` and `match` branches are syntax errors. Boolean operators accept `and`/`AND`, `or`/`OR`, `not`/`NOT`; `like`, `true` and `false` use lower case. Other casing and reserved free-text words report `CQL_RESERVED_WORD`; quote reserved words to search for text.

`head`, `tail`, `sort` and `table` limits are 1..200,000 or `max`. `groupBy` limits are 1..1,000,000 or `max`. Set `top` limits from 1 through 24,576. With default settings, `top` ranks exactly up to 24,576 distinct items in historical searches and 6,144 in live searches. Beyond those thresholds, `top` can miss rows and overestimate counts. `top(error=...)` values outside 0–100 produce a version warning because the platform enforces that range from 1.269. See [top](https://library.humio.com/crowdstrike-query-language/functions-top.html), [sort](https://library.humio.com/crowdstrike-query-language/functions-sort.html) and [groupBy](https://library.humio.com/crowdstrike-query-language/functions-groupby.html).

`tail` warns with `CQL_TAIL_WITHOUT_TIMESTAMP` when the known input projection lacks `@timestamp`; unknown projections do not warn. Writing `@timestamp` again restores it. See [tail](https://library.humio.com/crowdstrike-query-language/functions-tail.html). `text:editDistanceAsArray.asArray` must end in `[]`, for example `asArray="distances[]"`; its output members use that array base.

Unquoted filter values and free-text words cannot contain `$`. Put such text in double quotes. Use `check --param NAME=VALUE` or the request's `parameters` object to check `?name` with a sample. Use `?{name=default}` to put a default in the query. Choose a value that fits the parameter's position. A default can be empty (`?{name=""}`). Defaults such as `?{name=a-b}` and `?{name=a/b}` supply text. A default is one value, never a list, a function call or an expression. For a list, put the brackets around the parameter, as in `in(user, values=[?{name="a"}])`. Quote a default that starts with `/`. A parameter referenced in a default needs its own value even if you supply a value for the outer parameter. A bare name can include adjacent stars and slashes. For example, `?host*` refers to `host*`, and `?host/bin` refers to `host/bin`. Write `?"host"*` to put the star after the parameter reference. To bind a path using a shorter parameter name, supply the full path as the value. A bare `?` requires double quotes. Inside double quotes or regex literals, `$` and `?` are ordinary characters.
