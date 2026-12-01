# CQLmatic v0.1.15

CQLmatic now stops a query that carries a specific mistake, where it used to pass the query with a warning. A check that would have said `ready` says `needs-fix`, generation returns no query, and the search guard for Claude Code and Codex denies the search until the query is fixed or the warning is accepted in a comment. Discovery also records how a field's sampled values are written, such as an address with a port, so you can see that before you group or join. The checker catches more mistakes, and several inventory steps are easier to finish.

## Checking

- **Blocking warnings.** Warnings that name a specific query mistake, such as `CQL_SORT_HEAD` or `CQL_DROPPED_FIELD`, or a source or field the selected map has no evidence for (`CQL_UNMAPPED_SOURCE`, `CQL_UNMAPPED_FIELD`), now block. A result that would be `ready` is `needs-fix`: `check` and `generate` exit `1` without `--fail-on-warning`, `generate` returns no query, and the diagnostics end with the error `CQL_ANSWER_REQUIRED`. Other warnings still leave a query `ready`. The [query reference](docs/QUERY-REFERENCE.md#blocking-warnings) lists the blocking codes.
- **Accept a blocking warning when the query is right as written.** Add the line comment `// cqlmatic accept CODE: reason` to the checked query, naming one of the blocking codes. The reason needs at least 8 non-space characters, and one accept covers every warning with that code. The accepted warning becomes informational. A malformed comment, a reason that is too short, a code that does not block, a second accept for the same code, or an accept with no warning to answer is reported as `CQL_UNUSED_ACCEPT`, which also blocks. Typed plans carry no comments, so a generated query cannot accept a warning.
- **New warnings.** `check` warns about SQL-shaped filters (`CQL_SQL_STATEMENT`), text attached to a quoted or regex comparison value (`CQL_FILTER_GLUED_TEXT`, `CQL_REGEX_TAIL`), and `user.name exists` written as a text search (`CQL_FIELD_EXISTS_TEXT`). `CQL_ALIAS_COLLISION` reports more than one grouping key or aggregate of one `stats()` or `groupBy()` call writing the same output name, as in `[n:=count(), n:=sum(points)]`. All five block.
- **Fewer warnings on correct queries.** `default(field=...)` no longer reports `CQL_DROPPED_FIELD` for a field an earlier `select([...])` left out or a `drop` removed. An indexed read of an aggregate's array output, such as `out[0]` after `array:union(..., as=out)`, no longer reports it either. `CQL_UNMAPPED_FIELD` no longer compares a source the map lists no fields for.
- **Notes that no longer fail a run.** `CQL_APPROXIMATE_TOP`, `CQL_SELECTOR_TIES`, `CQL_LAST_EVENT_ORDER`, `CQL_TEMPORAL_STREAM` and `CQL_ENRICHMENT_CAPABILITY` are informational, so `--fail-on-warning` no longer fails on them.
- `series(memlimit=...)` accepts a decimal number with an optional B, KB or KiB unit in any letter case, such as `1kb` or `0.5KiB`.

## Search guard

- For Claude Code and Codex, the hook that checks each search before it runs now denies a search whose check outcome is `needs-fix`. The reason begins `CQLmatic check blocked this search:` and lists each unanswered blocking warning. The guard never denies the outstanding probe of a running discovery. Its other answers still make no permission decision.

## Discovery and the map

- **Value shapes.** Discovery records the written form of sampled values as `value_shapes` on each field, such as `bare_ip` or `ip_with_port` and `domain_user` or `text`. You can tell before grouping or joining whether a field holds an address with a port or a qualified account. Each source with events takes at most one extra search of up to 10 events projected onto up to 20 measured fields. The pack stores only structural tags, never the sampled values; as for every discovery search, the protected receipt and checkpoint keep the raw answer. With the standard candidates, Quick sources + fields can now take up to 22 searches per source and Full up to 211.
- **`env inspect`** shows each returned field's `value_shapes`, including those from stored value samples and, when it reads the inventory, from saved and captured search observations. `--full` returns a view marked `enriched: true` with `source_pack_digest` when it adds hints, and the stored pack unchanged otherwise. With no file, `env inspect` reads the saved inventory's active pack, or the active pack of the inventory named by `--state FILE`.
- **Quick discovery** gives normalized analyst fields such as `source.ip` and `user.name` priority over platform metadata when candidates exceed the 20-field population cap.
- **After a knowledge revision change,** discovery can resume or recover when the same retained snapshots still reproduce its starting pack. A paused request keeps its original allowance.

## Inventory

- **Finish a cancelled discovery in place.** The new `settle-cancelled-discovery` action settles a host-confirmed cancelled discovery attempt without leaving `env inventory`, and a full `next-probe` reply shows the report fields CQLmatic already holds as `cancellation_report`.
- **Scout import.** `import-scout` accepts a request without `arguments` and uses the prepared scout's exact arguments. Given arguments are still checked.
- **Brief replies.** `dispatch-refresh` and `dispatch-capability` refuse `--brief` with `INVENTORY_BRIEF_DISPATCH` before reserving anything, because a brief reply cannot carry the search arguments. Brief `prepare-scout`, `prepare-refresh` and `prepare-capabilities` replies now say what to do next.
- **Refused results.** Delivering the same refused result file again for a discovery attempt reports its recorded reason without using another entry of the attempt's 16-entry rejection history, so a different result can still be recorded.
- **Schema.** `cqlmatic --schema inventory` describes the protected host evidence, settlement and cancellation report files as `refresh_host_evidence`, `refresh_settlement` and `delegated_cancellation`. The examples include one synthetic file of each.
- **Refresh and census.** The first refresh of a source compares its `@sourcetype` labels with those in the saved census and queues review for a new label. Importing a census from an earlier window keeps the counts from the latest window.

## Saved searches and capture

- Saved-query observations and capture hooks accept searches that only filter events with `in`, `cidr`, `wildcard`, `text:contains`, `text:startsWith`, `text:endsWith` or a `regex` without captures, and that project with `table([...])`. Host metadata such as `@timestamp` returned beside a projection is ignored. Assignments, captures, aggregates and joins are still refused.
- Saved-query and captured observations record value shapes for their positive fields. Observations saved by earlier releases replay unchanged.

## Grounding and assessment

- Grounding recognizes direct writes to flat array elements and measured array members in saved packs. Strict event filters use saved observations only for a matching event family, and positive literal `in()` filters exclude evidence from disjoint families.
- For a relaxed type filter, `check --require-observed` treats a mapped source whose `sourcetype` repeats its `type` the same as a source with no `sourcetype`.
- `assess` distinguishes a hosted search rejected at start from a polling failure after the search started. It does not read a zero under a colliding output name as a zero count and reports `RESULT_QUERY_COVERAGE`.

## Upgrading

- **A query that passed can now stop.** A query that 0.1.14 reported `ready` is `needs-fix` in 0.1.15 and exits `1` when it carries a blocking warning, such as `CQL_SORT_HEAD`, or one of the new warnings that 0.1.14 did not report, such as `CQL_FIELD_EXISTS_TEXT`. A script or agent loop that reads exit `0` from `check` or `generate` as "nothing to fix" will stop on these queries. Fix the query, or add `// cqlmatic accept CODE: reason` when it is right as written. 0.1.14 ignores that comment, so a query that carries it still checks there.
- **The search guard starts denying.** If the guard hook is installed for Claude Code or Codex, it denies a `needs-fix` search as soon as the hook runs the 0.1.15 executable. If your hooks name a version-specific executable path, re-run `cqlmatic env capture --client CLIENT --server SERVER --install` with the new executable after moving to it, with the same `--state` you installed with. If you installed with `--program`, pass a `--program` that runs the new executable.
- **Finish, pause or settle an unfinished discovery run with the 0.1.14 executable before you upgrade.** Discovery checkpoints prepared by 0.1.14 and earlier stay readable for status and completed evidence, but 0.1.15 cannot continue or pause them, and it refuses `prepare-discovery` while such a run is unfinished and not paused. Once the run is paused, 0.1.15 prepares a run for a different request, such as a new window; an identical request is refused so the paused run keeps its allowance. CQLmatic 0.1.15 can inspect discovery checkpoints in format 2 from 0.1.0–0.1.14 and in format 3 from 0.1.6–0.1.14.
- **Search limits.** A source with events can take one more search than in 0.1.14, for its value sample. Without `population_fields`, the fewest searches a request needs is unchanged, so a `max_queries` that 0.1.14 accepted is still accepted. A request whose `population_fields` name a data field needs one more search for each such source; `prepare-discovery` refuses a lower `max_queries` and names the new minimum. Read `minimum_all_live`, `expected_high` and `below_expected_high` in the `prepare-discovery` reply to see whether your limit covers the new figures.
- **Brief dispatch.** Remove `--brief` from `dispatch-refresh` and `dispatch-capability` calls; 0.1.15 refuses it there with `INVENTORY_BRIEF_DISPATCH`.
- **Packs.** Packs written by 0.1.14 stay readable.
- **Going back to 0.1.14 is not guaranteed.** 0.1.14 cannot read a pack written by 0.1.15 and reports `PACK_PROFILE`. Once 0.1.15 has completed a discovery run in an inventory, 0.1.14 `status` fails on that inventory with the same error. Once 0.1.15 has saved or captured a search observation in it, 0.1.14 `status` fails with `INVENTORY_INPUT`. Once 0.1.15 has prepared a discovery run in it, 0.1.14 still reads it but refuses further discovery with `MCP_STATE_RESTART`. An inventory that 0.1.15 only read, or changed with actions such as `set-discovery-mode`, `confirm-target`, `reconcile` or `import-scout`, stays usable by 0.1.14. Keep a copy of your state before upgrading if you may need to go back.

See [installation](docs/SETUP.md) for the package for your platform and the [changelog](CHANGELOG.md) for every change.
