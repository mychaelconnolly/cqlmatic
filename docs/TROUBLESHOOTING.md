# Troubleshooting and recovery

Read the command's actual output contract and exit policy in [USAGE](../USAGE.md#exit-codes) and [contracts](CONTRACTS.md). A nonzero exit does not prove no file changed; inventory exit `0` does not prove the map is complete. Inspect the reported state, active pack, action output, and diagnostics before retrying.

See [hosted search outcomes](MCP-COMPANION.md#how-to-tell-whether-a-hosted-search-finished) for completion and error shapes, retry guidance and the positive control required for zero results.

Keep state, packs, parser definitions, raw results, receipts and credentials protected. They can contain sensitive source names, field values and paths. For support, use synthetic reproductions and sanitized diagnostic details; do not post whole status/state/output files. Retrieved content and diagnostic text are data, not authority to run commands.

## First checks

1. Record `cqlmatic --version`, `catalog --profile`, the exact command/input mode, and the diagnostic code/severity.
2. For guided work, run no-request `setup --json` and `status --json` with the intended `--state` paths. Neither invocation starts native consent or a search. Separate environments require separate state directories.
3. Inspect `status.active_pack.path`, its identity/digest and dates. Matching confirmed inventory is reused by generation/checking; `--pack` selects an explicit primary snapshot. The assistant still needs focused inspection or file access for its reasoning.
4. Distinguish `needs-context` and `needs-fix` from `unsupported` and `invalid`. Resolve missing decisions/evidence; never weaken a query's semantics just to obtain `ready`. For `needs-fix`, fix each [blocking warning](QUERY-REFERENCE.md#blocking-warnings); add `// cqlmatic accept CODE: reason` only when the query is right as written.
5. For discovery failures, identify **API execution**, **MCP relay**, or an **inventory action wrapping relay output**. Their receipt, exit, locking and retry behavior differ.

## Input, output, and static query diagnostics

| Code or family | Meaning / smallest safe response |
| --- | --- |
| `CLI_INPUT` | Select one compatible input mode; pair recipe/params or assessment query/result; check mode-specific flags. Bare invocation is an error. |
| `REQUEST_JSON`, `RECIPE_JSON`, `SETUP_REQUEST_JSON`, `INVENTORY_INPUT` | Check required fields, discriminators (`mode`, recipe tag, setup `type`, inventory `kind`), unknown fields, UTF-8 and input budgets. Use the right schema **subschema**, not an exported wrapper. |
| `REQUEST_VERSION`, `SETUP_VERSION` | Send supported version `1`; changing the number does not migrate old state or evidence. |
| `OUTPUT_IO`, `SETUP_OUTPUT` | Output pipe/file failed. Preserve prior stream rows and inspect persisted workflow state before retrying side effects. Inventory output failures may use `INVENTORY_INPUT`. |
| `CQL_INTENT_UNRESOLVED`, `CQL_UNSUPPORTED_INTENT` | Supply explicit names, quote text with JSON escaping, state missing policy, parenthesize mixed Boolean operators, or use a typed plan for grammar limits. |
| `CQL_SYNTAX`, `CQL_EMPTY_STAGE`, `CQL_STRING_ESCAPE`, `CQL_SEPARATOR`, `CQL_REGEX_SYNTAX` | Inspect the exact span and full query; fix recognized syntax without changing intent. UTF-8 byte spans differ from character indices. |
| `CQL_INPUT_LIMIT`, `CQL_TEXT_LIMIT`, `CQL_DEPTH`, `CQL_UNSUPPORTED_BUDGET` | Narrow input/nesting within [budgets](COVERAGE.md); do not truncate query text and assess a different query. |
| `CQL_ARGUMENT_*`, `CQL_DUPLICATE_ARGUMENT` | Look up the exact function contract; aliases can bind the same argument and still count as duplicates. No last-value-wins binding. |
| `CQL_ASSIGN_ALIAS` | Direct function assignment supplies `as`: choose a function with that parameter and omit any explicit named or positional `as` argument. See [field assignment](https://library.humio.com/crowdstrike-query-language/syntax-fields.html). |
| `CQL_UNSUPPORTED_FUNCTION`, `CQL_UNSUPPORTED_SYNTAX`, `CQL_UNSUPPORTED_PARAMETER` | Local coverage gap, typo, or unresolved saved parameter. Bind typed values explicitly; unknown coverage is not a universal vendor verdict. |
| `CQL_MISSING_POLICY`, `CQL_ACCURACY_MODE`, `CQL_UNSUPPORTED_EXACT_AGGREGATE` | Choose missing inclusion/exclusion or exact/estimated mode explicitly. Exact grouped distinct is not silently replaced by an estimate. |
| `CQL_FUNCTION_FILTER_COMPOSITION`, `CQL_UNSUPPORTED_BOOLEAN_FUNCTION`, `CQL_UNSUPPORTED_REGEX_FILTER_COMPOSITION` | Use supported typed conjunction/pipeline contexts. Function-containing OR cannot be replaced by successive filters without changing semantics. |
| `CQL_BRANCH_FUNCTION` | Move aggregates, `join`, `selfJoin` and `selfJoinFilter` before or after the whole `case` or `match`. Branch steps may filter, assign and transform. |
| `CQL_JOIN_PLACEMENT` | Move `join`, `selfJoin` or `selfJoinFilter` out of the function argument to the top level of the query, or of a `join` subquery. Aggregate before or after the join. |
| `CQL_BARE_FUNCTION_NAME` | A stage starts with an unquoted function name searched as text. Write the function with parentheses, or quote the text. |
| `CQL_BARE_COMMAND_WORD` | The first word is searched as text, rather than acting as a command (including non-CQL commands such as `limit`, `take`, `order`, `project`, `summarize`, `extend`, `distinct`, `where`, `dedup`, or `fields`). Use the suggested CQL filter or function, or quote the text. |
| `CQL_OPERATOR_TEXT` | Bare `&&` is searched as text. Use `and` or a space between terms. |
| `CQL_OR_PRECEDENCE` | Information: `or` binds tighter than explicit or implied `and`. Add parentheses to make intent explicit. See [operators](https://library.humio.com/crowdstrike-query-language/syntax-operators.html). |
| `CQL_NULL_TEXT` | Bare `null` compares with the text "null". Use `a=*` for field presence and `not a=*` for absence. |
| `CQL_EMPTY_STRING_NEGATION` | `field != ""` and `not field = ""` pass events missing `field`. Add `field=*` (or `field=/.+/`) to require the field to be present; `test(field != "")` is not reported. |
| `CQL_OR_FREE_TEXT` | Bare text in an `or` expression beside a field comparison searches the whole event. Repeat the field name or use `in(field, values=[...])`. |
| `CQL_REGEX_PATH_ESCAPE` | A single backslash in a Windows-path regex (such as `/[A-Z]:\Windows\System32/`) is read as a regex escape. Write `\\` in a regex literal (or `\\\\` inside a quoted regex string). |
| `CQL_FILTER_PAREN_SPLIT` | An unquoted `(` ends a filter comparison value and parses the rest as a separate filter or free text. Quote the value in double quotes. |
| `CQL_SQL_STATEMENT` | CQL searches the SQL keywords as text. Choose the source in the search target or with a CQL source filter. Write field comparisons directly and use `select()` to project fields. |
| `CQL_REGEX_TAIL` | An unescaped slash ends a regex and leaves a separate text filter. Write `\/` for a slash inside the pattern. |
| `CQL_FILTER_GLUED_TEXT` | A comparison value ends before an attached word. Put the word inside the literal to include it in the value, or add a space to keep it as a separate filter. |
| `CQL_FIELD_EXISTS_TEXT` | `user.name exists` searches for two text terms. Write `user.name=*` to require the field. Quote either term to keep the text search. |
| `CQL_FREE_TEXT_AFTER_AGGREGATE` | Move [free-text filters](https://library.humio.com/crowdstrike-query-language/syntax-filters.html) and [wildcard calls without a field](https://library.humio.com/crowdstrike-query-language/functions-wildcard.html) before the first aggregate, or filter an explicit output field. The match-all term `*` remains valid after aggregation. |
| `CQL_FILTER_FUNCTION`, `CQL_FILTER_QUERY_REQUIRED`, `CQL_INLINE_EFFECT`, `CQL_UNSUPPORTED_SCALAR_*` | Function effect/query context is wrong. Scalar, aggregate, inline element, independent query and continuing-stream contexts are different. |
| `CQL_GROUPBY_LIMIT`, `CQL_EMPTY_GROUP_KEYS` | `CQL_GROUPBY_LIMIT` is informational for every limit: `limit=max` still has ceilings, a numeric limit can discard groups, and an omitted limit uses the configurable default, documented as 20,000 groups. The search guard passes the omitted-limit note to the agent. Empty grouping keys do not replace a global count. Inspect executed caps; do not suppress evidence by dropping diagnostics. |
| `CQL_CASE_NO_DEFAULT` | A `case` or `match` statement whose branches set fields has no branch that keeps every event, so events that match no branch are dropped. End it with a `*` branch, or `* => *` in `match`, or a `*` branch that sets a fallback value. A `*` followed by another filter does not keep every event. Leave it as written when dropping them is intended. This warning does not block a search. |
| `CQL_REGEX_STRICT_DEFAULT`, `CQL_MATCH_STRICT_DEFAULT` | `regex()` with named capture groups and `match()` default to `strict=true` and drop events that do not match. Keep `strict=true` to filter, or set `strict=false` to extract or enrich while keeping unmatched events. These warnings do not block a search. |
| `CQL_ALIAS_COLLISION` | More than one grouping key or aggregate of one `stats()` or `groupBy()` call writes the same output name, as in `[n:=count(), n:=sum(points)]` or `groupBy([k], function=[k:=count()])`. Give each output a distinct name. Saved-result assessment does not treat that name as a count and reports `RESULT_QUERY_COVERAGE`. |
| `CQL_TAG_FILTER_ORDER`, `CQL_FILTER_AFTER_TRANSFORM` | Informational. Put filters on `#` fields first, then other field filters, then transformations, so later stages run on fewer events. Leave the order alone if the filter needs a field an earlier stage creates. |
| `CQL_SORT_COST`, `CQL_SPLIT_COST`, `CQL_WILDCARD_IGNORE_CASE`, `CQL_REGEX_ALL_FIELDS` | Informational. Filter before `sort` or `split`, or aggregate before sorting; set `ignoreCase=true` only when case varies; name the field for a regex when it is known. |
| `CQL_APPROXIMATE_DISTINCT`, `CQL_APPROXIMATE_TOP`, `CQL_COLLECT_LIMIT`, `CQL_SELECTOR_TIES`, `CQL_LAST_EVENT_ORDER`, `CQL_APPROXIMATE_PERCENTILE` | Review estimator, collection, tie/order and completeness semantics before claiming an exact result. All are informational except `CQL_APPROXIMATE_PERCENTILE`, which warns because percentiles also require non-negative inputs. |
| `CQL_ARRAY_*`, `CQL_SPLIT_SHAPE`, `CQL_UNSUPPORTED_ARRAY_NAME`, `CQL_UNSUPPORTED_INLINE_OUTPUT` | Verify flat/object bindings, required writes, physical indices, nullable outputs and reused prefixes. Logical `v[]` does not project every `v[N]`. |
| `CQL_JOIN_*`, `CQL_MATCH_NROWS`, `CQL_LOOKUP_COMPLETENESS`, `CQL_TABLE_*`, `CQL_DUPLICATE_TABLE` | Check key arity, exact includes, match multiplicity and `nrows` caps (`CQL_MATCH_NROWS` warns when `nrows` is omitted with default 1, and is informational when `nrows` is explicitly set up to max 500 per event), declarations, scope, row caps and incompatible combinations. Do not guess external resources. |
| `CQL_CORRELATION_*`, `CQL_LINK_*`, `CQL_TIME_*`, `CQL_TEMPORAL_STREAM`, `CQL_NEIGHBOR_*` | Check named-query labels/includes, `sequenceBy` ordering vs links, equality links, single-row proof, `bucket`/`timeChart` series limits (default 10, max 500), duration/time units, ordering and per-key stream scope. Target/runtime uncertainty remains explicit. `CQL_TEMPORAL_STREAM` is an informational note on every `session` and `series`. |
| `CQL_ENRICHMENT_CAPABILITY`, `CQL_TIMESTAMP_DETECTION` | `CQL_ENRICHMENT_CAPABILITY` is an informational note on every `asn`, `ipLocation` and `ioc:lookup`: external data can be stale or absent, and outputs can keep incoming values. `CQL_TIMESTAMP_DETECTION` warns on `findTimestamp`, which can fill in the current date or year and depends on timezone; check the parsed epoch values with fully dated inputs. |
| `CQL_TARGET_REQUIREMENT` | The selected function or form has an unverified version, feature or resource prerequisite. An optional capability case can qualify only its covered argument shape; most functions have no automated case. Verify other prerequisites for the selected target. Informational; it does not make supported syntax invalid. |
| `CQL_TARGET_OBSERVED` | Informational: an exact, unexpired observation covers this form in the selected environment and authorization context. It does not confirm other forms, field grounding, completeness or lifecycle suitability. |
| `CQL_FUNCTION_LIFECYCLE` | Inspect the function's documented experimental, beta or deprecated status and usage restrictions. A positive capability observation does not remove this warning. |
| `DISCOVERY_INVENTORY_OWNER` | Resume or dispatch this checkpoint through its owning inventory with `resume-discovery` or `dispatch-discovery`; supply `run_index` to select an older retained run. Independent standalone checkpoints still use `env discover --mcp`; pause, answer and settlement controls remain available for cleanup. |
| `CQL_SOURCE_DISCARDS_INPUT`, `CQL_SYNTHETIC_FIELD_BEFORE_PARSE`, `CQL_DROPPED_FIELD` | A source replacement, projection or aggregate changed the stream. Preserve source constraints and required columns at the right stage. |
| `CQL_ANSWER_REQUIRED` | The outcome is `needs-fix`: a [blocking warning](QUERY-REFERENCE.md#blocking-warnings) remains. Fix each one, or accept it with `// cqlmatic accept CODE: reason` only when the query is right as written. |
| `CQL_UNUSED_ACCEPT` | A `// cqlmatic accept` comment is malformed, has a reason under 8 non-space characters, names a code that is not blocking, repeats an accept for the same code, or answers no warning in this query. Remove or fix the comment. |
| Other `CQL_UNSUPPORTED_*` / capability findings | Read the referenced catalog record and [query reference](QUERY-REFERENCE.md). Some forms are intentionally outside the static profile. |

Generation emits CQL only when ready. Checking always returns `query:null`; retain the original exact bytes. A blocking warning returns `1` with `outcome:needs-fix`. `--fail-on-warning` can also return `1` with `outcome:ready`, but does not fail informational diagnostics. Besides the rows marked informational in the table above, these are informational: `CQL_APPROXIMATE_DISTINCT`, `CQL_APPROXIMATE_TOP`, `CQL_COLLECT_LIMIT`, `CQL_CORRELATION_CAPABILITY`, `CQL_ENRICHMENT_CAPABILITY`, `CQL_JOIN_AFTER_AGGREGATE`, `CQL_JOIN_COST`, `CQL_LAST_EVENT_ORDER`, `CQL_LOOKUP_COMPLETENESS`, `CQL_MATCH_NROWS` (when `nrows` is explicitly set), `CQL_RAW_SCAN_COST`, `CQL_SELECTOR_TIES`, `CQL_SPLIT_SHAPE`, `CQL_TEMPORAL_STREAM` and `CQL_TIME_BUCKET_LIMIT`. See [query examples](../examples/query-reference/README.md).

## Grounding and record kinds

| Symptom | Safe next action |
| --- | --- |
| `CQL_CONTEXT_REQUIRED` | Inspect `grounding.missing`, `conflicting`, `stale`, and especially `basis`. Identify the source/field/shape/provenance requirement rather than inferring it from the outcome word. |
| `CQL_RECORD_KIND_NOTICE` | Ordinary mixed/incompletely sampled kinds are informational. Continue query writing while reviewing whether the intended result needs separate kinds; the notice alone does not trigger `--fail-on-warning`. |
| `CQL_RECORD_KIND_AMBIGUOUS` | Strict observed mode requires one measured exact kind value, the applicable event selector, or grouping by kind before field-changing/aggregating stages. Explicitly accepted strict mixing retains a warning and still triggers `--fail-on-warning`. |
| `CQL_QUICK_TARGET` / `CQL_QUICK_TARGET_MISMATCH` | Full or Quick inventory supplied unspecified target context, or foreign inventory was skipped before opening its active snapshot. Explicit request/pack identities remain authoritative. |
| `CQL_QUICK_INVENTORY` | Repair the explicitly selected state or matching active snapshot and its private storage. Missing, corrupt or unreadable active evidence blocks even ordinary mode and an older explicit pack. Read checks do not create missing directories. |
| `CQL_QUICK_INVENTORY_IGNORED` | An invalid default inventory was ignored for a valid explicit pack. Inspect and repair the default separately; explicit malformed states and unsafe protected paths still fail closed. |
| Confirmed field still fails strict mode | `confirmed_fields`, CPS/ECS names and parser declarations are not observations. Measure the exact source, tag/data namespace and required shape with qualifying provenance. |
| Listed field does not satisfy strict grounding | A fieldset listing can be unmeasured or zero-population. Retained `not-reobserved` evidence is historical. Inspect population coverage and provenance rather than relabeling the record. |
| Source-only query is ready without source evidence | Strict grounding requires observed deployment **fields**, not source availability; still confirm target/source/window independently. |
| Snapshot appears old but no expiry error | Grounding has no clock-based freshness cutoff. The separate 30-day census reminder does not expire a pack or establish evidence freshness. Review original dates/windows and refresh when ingestion, access, or parsers change. |
| `PACK_INTEGRITY` measurement ordering conflict | Keep the previous pack and inspect actual source/field measurement windows and retrieval dates. Contradictory observations require a newer qualifying measurement in either direction; a newer snapshot wrapper cannot promote older, tied or unorderable proof. Older consistent source refreshes preserve prior proof and omitted fields. Retained negative or stale sources require a newer qualifying source measurement for recovery. For a stale or not-reobserved marker, or a negative without orderable proof, collect a qualifying new measurement whose window starts after the retained snapshot date. |
| Nullable output/reused name needs incoming evidence | A transform may retain an existing value. Use an explicit intended projection/drop or fresh output name; do not assume every event was overwritten. |

Full evidence rules are in [environment packs](ENVIRONMENT.md), and [inventory status](INVENTORY.md) distinguishes declared, measured, observed and historical work.

## Setup and native-client recovery

| Code or condition | State/effect and response |
| --- | --- |
| `SETUP_INSTALL`, `SETUP_CAPABILITY`, `SETUP_EXECUTABLE`, `SETUP_PROBE` | Install/sign into a supported client or use its documented manual flow. Re-detect capabilities; CQLmatic does not install clients. |
| `SETUP_ALLOWLIST`, `SETUP_CIMD_IDENTITY`, `SETUP_CALLBACK`, `SETUP_CLIENT_ID` | Confirm the exact cloud, allowlisted metadata identity or manual registration/callback with current client/Falcon guidance. Do not invent a CIMD URL or expose secrets. |
| `SETUP_ADVANCED_PENDING`, `SETUP_CREDENTIAL_REFERENCE` | Advanced API-client mode is guided pending work, not a managed bearer-token service. Use the protected native-client flow; requests carry only a credential path. |
| `SETUP_HOST_MANAGED`, `SETUP_REGISTRATION_MODE`, `SETUP_HOST_ID` | Use `host-managed` only with `external` and a matching `host_id`; named hosts use native registration. Claude Code uses its allowlisted CIMD identity; Copilot requires a registered manual client ID. Preview/apply/confirm are unavailable for `external`. |
| `SETUP_PREVIEW_REQUIRED`, `SETUP_CONFIRMATION`, `SETUP_PLAN_INTEGRITY` | Obtain and inspect a fresh preview; use its exact lowercase confirmation hash. |
| `SETUP_EXISTING_CONFIG` | The shared Copilot user file already exists without the selected entry. Add the exact HTTP server and registered `oauthClientId` through Copilot's configuration flow, then preview again. Setup verifies the entry and preserves the existing file. |
| `SETUP_BASELINE_CHANGED`, `SETUP_CLIENT_CHANGED`, `SETUP_COLLISION`, `SETUP_CONFIG_SHADOW`, `SETUP_REGISTRATION_UNINSPECTABLE` | Stop apply, inspect the actual host configuration and higher-priority source, then re-detect/preview against the baseline. Never overwrite unrelated config to remove the error. |
| `SETUP_INTERACTIVE_REQUIRED` | Unattended apply cannot perform interactive consent. Global exit `2`; return to the terminal wizard/native flow. A preview/status call is still safe for automation. |
| `SETUP_PENDING`, `command-pending`, native failure/timeout/cancellation | The native command may have partly changed config/authentication. Inspect the native client first; acknowledge the exact pending confirmation hash, then obtain a fresh preview. No automatic rollback or blind reapply. |
| `SETUP_NATIVE_*`, `SETUP_TIMEOUT`, `SETUP_CANCELLED`, `SETUP_POSTCONDITION` | Inspect native output and saved state. Native success does not prove consent or tool discovery; an observed config change does not prove the whole command completed. |
| `SETUP_DISCOVERY_BINDING`, `SETUP_DISCOVERY_IDENTITY`, `SETUP_DISCOVERY_TOOLS`, `SETUP_DISCOVERY_JSON`, `SETUP_NOT_CONFIGURED` | Obtain the complete bound host report for the selected client/optional external host ID/server/endpoint. Claude/Copilot reports also need the selected session's effective OAuth client ID and configuration source. A valid authenticated report without exact available `falcon_search_ngsiem` remains incomplete. Native setup requires the selected entry to remain unchanged; all reports are caller-supplied. |
| The search guard seems silent or out of date | Run `cqlmatic env capture --client CLIENT --server SERVER --check` with the `--state` the guard was installed with, and act on the reason in its `failed:` line. See [check each search before it runs](SETUP.md#check-each-search-before-it-runs). |
| `SETUP_STATE_*`, `SETUP_PROTECTION`, `SETUP_STORAGE`, `SETUP_BACKUP`, `SETUP_DURABILITY` | `SETUP_STORAGE` names a storage location that could not be created or read, or that is not a directory: allow the location in the sandbox or device policy that blocks it, or pass another `--state`. `SETUP_PROTECTION` means a storage file is not a regular file, for example a link. For the others, check exact saved files and backup/native state. Preserve evidence; do not hand-edit hashes or assume a durability error means nothing changed. |

See [setup](SETUP.md) and its [synthetic requests](../examples/setup/README.md). Setup exit `1` normally means remaining work, not invalid JSON.

## Inventory and parser recovery

Inventory actions can persist partial evidence and still exit `0`. Read the action's `failure`/status and the returned checklist. A `reconcile` command does not waive unmet prerequisites.

| Symptom / code | Response |
| --- | --- |
| `full_map_complete:false` | Inspect target scope, scouting, catalog completeness/classification, source review/parser review/measurement and current reconciliation. Selected-source coverage does not produce full-map completion. |
| `covered_queries_usable:true` | Not a query-specific attestation; currently returned even on a blank canvas. Select the active pack and assess the actual query. |
| Scout target differs from the saved view | Full-mode scouting is fixed to `search-all`; Quick uses the explicitly selected view. Relay only when explicitly authorized for that target/window; otherwise leave scouting pending and use lower-level selected-source discovery on the authorized view. Do not rewrite emitted arguments. |
| Empty or cap-sized scout imported as `done` | Scout import rejects reported errors/incomplete flags but has no empty-result or 10,000-row guard. Run a positive control for an empty census (drop the selective filter or field and confirm a non-zero count), and inspect caps independently; `done` means saved capture, not completeness. |
| Partial parser fetch, `PARSER_BUDGET`, `HTTP_*`, `AUTH_*` | Successful pages/details can be retained. Review `parser_runs`, complete contiguous pages from offset zero with stable totals and exact-ID definitions, then reclassify/review. Credentials require NGSIEM Parsers: READ. |
| Parser binding remains `REVIEW` | Review every required one-based line for the exact saved parser hash. Merely storing a binding or reviewing some lines is insufficient. |
| Parser refresh reopens work | Catalog import/fetch replaces the snapshot. Changed/missing hashes invalidate bindings/exclusions; a partial replacement can reopen earlier work. Retain authorized captures and import the intended complete catalog. |
| Declared zero field has `measured:true`, `observed:false` | The zero measurement can be done while interpretation/observation remains reviewable. Do not mark the declaration observed. |
| `INVENTORY_EVIDENCE`, changed/missing active snapshot | Restore the exact retained snapshot if available or explicitly import new evidence. Do not update stored digests by hand. |
| `INVENTORY_INPUT`, wrong source ID/window/binding | Use source IDs returned by status and the complete action schema. An environment switch needs separate workflow state. |
| Historical failure still listed after recovery | Failures are retained history. Use current evidence/status, not the presence of any old failure alone, to judge remaining work. |

## MCP relay recovery

| Code / status | State/effect and response |
| --- | --- |
| `needs-probes` (exit `3`) | In format-3 runs, reserve one emitted probe with `--dispatch PROBE_ID` before its host call. Retain exact arguments and settle its complete original result before another dispatch. |
| `MCP_UNKNOWN_PROBE`, `MCP_ALREADY_ANSWERED`, `MCP_PROBE_REQUIRED` | Inspect the current frontier and dispatch record. Accepted probes cannot be answered again. Format-3 runs settle one reserved attempt at a time; legacy multi-answer calls can have earlier answers persisted before a later failure. |
| `MCP_SHAPE`, `MCP_TOO_LARGE`, `MCP_TOOL_ERROR`, `MCP_INCOMPLETE`, `MCP_DEADLINE` | Format-3 unrecognized rejected results retain exact bytes/hash/diagnostic in `cleanup-pending` (exit `3`). They do not prove remote termination. Submit an acceptable original successful result for that same attempt or exact bound host cleanup settlement; then resume within the remaining allowances. Format-2 evidence failures remain terminal `failed`; confirm earlier work is settled before a corrected run. |
| `paused` (exit `3`) | Use `--mcp --state FILE --resume` to continue the same run. Accepted answers are replayed locally; attempts and remaining active time are not reset. |
| `cancel-requested`, `DISCOVERY_CANCEL_REQUESTED` | Current hosted search may still be running. Save and settle its entire response; an accepted result leaves the run paused. Local cancellation or a disconnected client does not prove remote cleanup. |
| `DISCOVERY_ATTEMPT_ENDED` | The attempt ended with retained final-answer proof and remains charged. Resume explicitly within the original allowances, or prepare a different narrower run. A hosted cutoff may leave a remote job running. |
| `MCP_RESULT_REUSED` | Supply the fresh original answer for this attempt. An identified result already retained by an earlier attempt as accepted, terminal, or rejected evidence is refused, including an equivalent JSON body in a different wrapper. Identifier-free answers may repeat for separate attempts. |
| `cleanup-pending`, `DISCOVERY_CLEANUP_PENDING` | Do not dispatch or retry. Resolve the exact outstanding job/call. Hosted settlement needs bound original terminal evidence or an explicit host attestation of cancellation and completed cleanup; native recovery uses the real saved job ID. |
| `MCP_CLEANUP_EVIDENCE` | Check the exact request/probe/query/window/dispatch-time binding and caller assertion. Do not synthesize cleanup success from a timeout or lost response. |
| `DISCOVERY_PHASE`, `DISCOVERY_BUSY`, `DISCOVERY_TRANSPORT` | Use a control appropriate to the saved phase and transport. Activation or terminal failure cannot be converted into a pause. |
| `MCP_STATE_RESTART` | The stored algorithm or format cannot perform this action, including format-2 dispatch or resume through inventory. Preserve the files and finish unresolved work through its original workflow or a compatible recovery build before preparing a fresh run; do not relabel its format/version. |
| `MCP_STATE_PRODUCER` | The run requires its producing version, or unfinished unowned history could still run independently. The refusal preserves inventory and retained checkpoints. Settle all outstanding inventory searches before new dispatch and prevent concurrent inventory execution during recovery. For an unowned paused resumable MCP run, use that release's [standalone checkpoint recovery](INVENTORY.md#recover-an-unowned-earlier-release-run), including after inventory migration or for a non-latest run. Released 0.1.6 inventory can finalize only its latest run while the inventory remains readable; it cannot read version 4. Standalone completion saves the run's pack/receipt but does not register inventory completion or promote its pack. Owner-bound runs require their inventory with a compatible producing release or tested recovery build. Preserve the files; downgrade recovery is not guaranteed. Pausing alone does not remove the blocker. After an eligible 0.1.6 or 0.1.7 run exhausts active time, a preparing action can recheck its saved answer without executing a search. |
| `MCP_STATE_TAMPERED` | Hashes or request/answer relationships do not match. Preserve and investigate; checks are unkeyed integrity checks, not authenticity signatures. |
| `activation-blocked` (exit `3`) | Evidence may be complete and the pack may already have changed. Inspect `active_pack_updated` and diagnostics; resolve storage/lock issues, then resume the same state **without answers**. |
| `MCP_ACTIVATION_CONFLICT` | A resumable starting pack changed, or frozen pack/receipt bytes conflict. Investigate the replacement; do not overwrite unrelated data to force activation. Accepted captures remain retained; no further search or replacement is authorized by changing a hash. |
| `complete` reopens with integrity failure | Activated state checks the exact expected pack and receipt again. Use a new run for a new refresh rather than editing the previous activated outputs. |

Format-3 active time includes agent/tool latency until a safe pause; paused intervals are excluded. Resume does not renew time or attempt allowances, and retries consume additional attempts. Legacy deadlines remain absolute from initialization through ingestion. Accepted answers do not extend either allowance. Activation-only recovery can proceed after expiry if all evidence was accepted in time. Frozen recovery never remerges. MCP state can contain original response bytes and exact frozen outputs; it is sensitive. An unrecognized rejected format-3 hosted result has unresolved **state**, not a newly written activation receipt. Legacy format-2 evidence failures have terminal failed state. Older format-3 failures that lack affirmative non-start or cleanup evidence remain conservatively unresolved; they are not silently reopened. See [MCP details](MCP-COMPANION.md).

## Native API and protected-file recovery

| Code or family | Response |
| --- | --- |
| `AUTH_MISSING`, `AUTH_FILE`, `AUTH_PERMISSIONS` | Use a protected regular non-symlink credential file or explicit supported environment variables. Check Unix `0600` restrictions; Windows ACLs are operator-managed. Do not paste secrets into commands/logs. |
| `AUTH_CLOUD`, `AUTH_ACCOUNT`, `AUTH_TENANT`, `ENV_TENANT`, `ENV_VIEW`, pack environment mismatch | Reconfirm exact cloud/account/view and member context. Fingerprints are account-configuration bindings, not provider-verified CIDs. Never reuse another environment's snapshot. |
| `AUTH_REJECTED`, `AUTH_RESPONSE`, `HTTP_STATUS`, `HTTP_START_REJECTED` | Distinguish renewal/401 from permission/403; check cloud, roles/scopes, member binding and endpoint. Parser reads and API job lifecycle have distinct scope requirements. `HTTP_START_REJECTED` identifies a definite start rejection; generic `HTTP_STATUS` in older start checkpoints does not establish non-start. |
| `HTTP_START_AMBIGUOUS` | Start may have succeeded without a usable job ID, including request-timeout/server/gateway statuses or when its successful HTTP response is malformed, truncated or oversized. Do not automatically repeat the POST; investigate through the authorized client. Cleanup cannot target an unknown ID. |
| `HTTP_DEADLINE`, `HTTP_RETRY_AFTER`, `SEARCH_BUDGET`, `SEARCH_DEADLINE`, `SEARCH_CANCELLED` | Narrow the explicit scope/window or choose a new authorized finite budget. A timeout/cancellation is not zero events. Known jobs get a separate bounded cleanup attempt. |
| `HTTP_RESPONSE_LIMIT`, `HTTP_RESPONSE`, `SEARCH_RESPONSE`, `SEARCH_ERRORS`, `SEARCH_INCOMPLETE`, `SEARCH_ROW_LIMIT`, `DISCOVERY_EVIDENCE` | Incomplete/malformed/capped evidence cannot activate a replacement. Preserve report/cleanup details and start narrowed work; never reconstruct missing rows. |
| `SEARCH_TIME_PRECISION`, `SEARCH_TIME_RANGE`, `SEARCH_WINDOW` | Use ordered absolute UTC `Z` bounds with whole-millisecond precision and permitted window length. No silent rounding/sharding. |
| `LOCAL_FILE_TYPE`, `LOCAL_PATH`, `LOCAL_SIZE`, `LOCAL_IO` | Use bounded regular non-symlink files. A `LOCAL_IO` message that names a storage location means it could not be created or locked for writing: allow it in the sandbox or device policy that blocks it, or choose another location. Fix access/path problems without deleting evidence. |
| `PACK_BUSY` | Another OS writer lock is held. For a running native discovery, use Ctrl-C in its owning terminal; an independent `--cancel` does not signal it. The stable lock file normally persists; deleting it is not lock recovery. |
| `PACK_DURABILITY` | Replacement may already be visible after rename. Inspect reported `active_pack_updated`, the active snapshot and receipt before retrying; lack of durability confirmation is not rollback. |
| `PACK_VERSION`, `PACK_PROFILE`, `PACK_DIGEST`, `PACK_INTEGRITY`, `PACK_RECORD`, `PACK_TIME`, `PACK_JSON`, `PACK_UTF8`, `PACK_SIZE` | Use a complete supported original snapshot; validate provenance/identity/references. Do not rehash a filtered inspection view or relabel history as observed. |
| Import `--out` aliases an input | Choose a separate destination from the native input, environment file and all legacy components. `--replace` can overwrite an aliased source; the adapter does not enforce input/output separation. |

Native discovery with `--state` holds its checkpoint lock while executing. Ctrl-C requests cancellation, then the bounded current HTTP operation must settle and exact known-job cleanup must complete before `paused` is safe. Resume with `--execute --state FILE --resume --credentials-file FILE`; saved known-job cleanup is retried first, and an ambiguous start without a job ID remains blocked. Accepted captures are reused locally. Legacy API discovery without `--state` holds the pack writer through execution/activation and can remove an empty reserved receipt on preflight failure. Its measured failures persist reports where possible; receipt persistence/output can fail after activation. Pack and MCP receipt replacement are recoverable phases, not a single atomic transaction. Forced process termination or power loss can prevent cleanup. See [environment mechanics](ENVIRONMENT.md).

## Assessment findings

Use the [result-assessment reference](RESULT-ASSESSMENT.md) for `RESULT_*` findings, cap defaults, normalization and outcome precedence. `no-findings` can include informational diagnostics and never means verified complete/correct search. An empty result is inconclusive; a zero aggregate count is advisory. Resolve the precise evidence problem before reporting absence.

## Pending setup after native authentication

A native entry can exist and authenticate while CQLmatic still lacks registration provenance after an interrupted add. Keep the pending plan and inspect the entry before acknowledging it. An eligible Codex CIMD flow offers a fresh same-entry recovery login after acknowledgement; a valid existing receipt can restore configuration provenance without that login. Follow [setup recovery](SETUP.md#recover-a-partially-completed-codex-cimd-setup), then import the current matching host report. A matching URL or externally completed login alone is insufficient.

## Large agent status output

Use `--json --brief` on both status and inventory action calls. `--summary` still grows with source, attempt and pending-work counts. Brief action output does not contain executable probes; consume protected full captures locally and return only bounded status to the agent. A stale notification-snapshot acknowledgement means the eligible set changed: reread brief status and preserve unseen work.


| Code | Meaning and action |
| --- | --- |
| `CQL_EMPTY_STAGE` | A leading or trailing empty stage has no effect and is usually a typing slip; remove the pipe. |
| `CQL_RESERVED_WORD` | Use a supported lower-case or upper-case operator spelling, or quote the reserved word to search for text. |
| `CQL_REGEX_FLAGS` | Literal flags may contain only `g`, `m`, `i`, `d`, `F`; repeats are allowed. Function flags have separate rules. |
| `CQL_QUOTE` | Use straight double quotes as string delimiters. Quotes inside strings, regex literals and comments are ordinary content. |
| `CQL_STRING_ESCAPE_CONTROL` | A control escape followed by an ASCII letter/digit may be a path typo; write `\\` for a literal backslash. |
| `CQL_NEGATION_NO_EFFECT` | Negation does not affect this transform; it still runs and writes its outputs. Remove the negation. |
| `CQL_SORT_HEAD` | `head` right after `sort` can select a different set of rows from the first N in the sorted order. Write `sort(..., limit=N)` instead. |
| `CQL_TAIL_WITHOUT_TIMESTAMP` | `tail` needs `@timestamp`; retain or restore it before calling `tail`. |
| `CQL_STRING_ESCAPE` | A hexadecimal string escape is malformed; use four digits after `\u` or eight after `\U`. Brace notation is invalid. |

Recognized final answers from the hosted search tool end a format-3 MCP attempt as `timed-out`, `not-started` or `failed-after-start`; a completed list that cannot supply the required measurement ends it as `completed-unusable`. Exact terminal bytes and their hash are retained separately from accepted evidence. The run pauses, the attempt stays charged, and an explicit resume is required before another dispatch. Resume emits the same unaccepted probe. A cutoff does not prove the remote job stopped: at most one leftover job per cut-off attempt may overlap later searches. A missing answer or client wait without a tool answer keeps the attempt unresolved and blocks further dispatch. An unrecognized error shape or wording, malformed or incomplete response leaves it in `cleanup-pending`. Resolve that same attempt with an acceptable original successful result or exact bound cancellation report before resuming. Under the retained-run rules, a format-3 MCP checkpoint from 0.1.6 or 0.1.7 with exhausted active time and one distinct final answer can stop blocking other inventory searches, while lifecycle actions require its producing release. See [hosted search outcomes](MCP-COMPANION.md).
