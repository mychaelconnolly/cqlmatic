# Environment discovery and status

Basic `generate` and `check` work offline without a pack or completed inventory. The environment map adds scoped evidence for choosing and grounding telemetry. The assistant interprets source purpose and parser transformations; CQLmatic stores evidence, constructs measurements, tracks gaps, and grounds query fields. A complete map combines telemetry, parser inventory, and confirmed operational context.

See [hosted search outcomes](MCP-COMPANION.md#how-to-tell-whether-a-hosted-search-finished) for completion and error shapes, retry guidance and the positive control required for zero results. For refresh and capability settlement, use `not-started` for a recognized start rejection and `timed-out` for a hosted cutoff. Keep lost responses, client waits without a tool answer, transport errors and unrecognized errors `unresolved`. A recognized poll failure from the hosted search tool shows the search had started by the time the answer arrived. Use that arrival time for `search_started_at` and submit the exact bound `lifetime-expired` settlement with `recorded_at` at least the retained provider lifetime later. Record the saved answer's SHA-256 and trace ID in `evidence`. For capability, also supply the saved answer as `result_file`. The refresh imports no rows and the capability case stays `unknown`.

Full discovery is the default. Initial full environment discovery is extensive. It examines your selected sources through multiple searches and may take substantial time. Agent-assisted discovery can also consume significant model tokens. Review the scope and limits before starting. Completed discovery is saved and reused for future query writing.

## Start and resume

For a team view, choose **Change mode → Quick**. Quick uses the chosen view and works with authorized MCP search alone. Full is the default. Its initial scout always targets **search-all**, even when you save a narrower view for later queries. A complete environment map also needs [parser access or saved responses](SETUP.md#parser-inventory-is-a-separate-connection). If either prerequisite is missing, Quick lets you keep working within the authorized scope. Changing depth preserves evidence.

```sh
cqlmatic env inventory
cqlmatic status
cqlmatic status --json
cqlmatic status --json --brief
cqlmatic env inventory --json --brief
```

Start assistant work with `status --json --brief`; obtain focused details only when its fixed flags and counts show a relevant gap. Use `--state PATH_TO_PRIVATE_STATE/state.json` on both commands for separate environments. Terminal inventory provides guided actions; your assistant can use `--request FILE --json`. Without a terminal or request, inventory reports status and exits without starting a search.

### First inventory in the terminal

Run `cqlmatic env inventory`. The first two checks show saved [MCP search and API parser access](SETUP.md#install-with-an-agent). Run `cqlmatic status --connections` to see just those checks. You can keep working with either one unfinished.

Choose a number, `?` for help, `b` to go back in a menu, or `q` to quit. The command exits after one action. Run it again to continue from saved progress.

Press Ctrl+C to leave a question. For scouting, correct an invalid cloud, CID, view, window or time limit at the same question. File prompts accept a path in quotes, including Windows **Copy as path**. If the path does not point to a file, correct the path and keep going.

- **1** shows the next step: **Prepare first search**, **Import search results**, **Choose sources**, **Add a source** or **View progress**.
- **2 Change mode** offers **1 Quick** or **2 Full**.
  - **1 Sources only** — See which sources have data.
  - **2 Sources and fields** — Also see a sample of fields from each source.
- **3 Parser setup** lets you [save a key on this device or use it once](SETUP.md#parser-inventory-is-a-separate-connection), use an existing key file, import saved files or exclude a parser.
- **4 More options** has Sources, Discovery, Refresh, Settings, Full status and Run a request file. Function checks appear when a field pack is active.

Before the first search, confirm the Falcon CID, cloud, view and absolute UTC window, and set a query and time limit. A prepared search needs your authorized host to run the exact MCP call and save its whole result. If it may already have run, recover the answer first.

Import the complete result with its actual retrieval time, then choose your sources by number. Use commas to select more than one. Add any known missing source by its exact repository or type. An empty result needs a positive control; quiet or inaccessible sources remain open work.

In Full mode, review source purpose and parsers before measuring fields. Use **Parser setup** for catalog access, then **More options → Sources** for reviews and bindings. Review any catalog replacement: an incomplete catalog can reopen earlier work. Quick skips parser review. In both modes, [describe each source](#describe-each-source) before you reconcile.

Use **More options → Discovery** to prepare measurements and relay each approved call. CQLmatic calculates the search allowance from your selection. Review it before approving the first search. Keep each run index, probe ID and complete answer. Never repeat a call whose answer is missing. Reconcile the saved evidence and check completion for your chosen scope. Covered queries remain usable while other work is pending.

Command names such as `guide`, `scout`, `import-scout`, `confirm`, `expected`, `parsers`, `discover` and `probe` still work as shortcuts. They perform one action and exit. See the [agent checklist](MCP-COMPANION.md#agent-mapping-checklist) for commands and recovery rules.

For structured requests, include each missing source as a selector in `confirm-target.expected_sources`. For example, to retain the existing web source and add a known quiet VPN source, use `[{"repo":"edge","type":"web"},{"repo":"edge","type":"vpn"}]`. In selected-source scope this replaces the selection, so include every source you intend to keep. A selector expresses an expectation only.

New discovery checkpoints created through inventory record their owning inventory state. Copying an inventory file does not transfer ownership of its checkpoints. A copy can still point to files in the original directory. For an independent test, confirm the target in a fresh inventory and import a separate copy of the pack. Use inventory's `next-probe`, `dispatch-discovery` and `resume-discovery` actions for these bound runs so outstanding searches in other inventory phases remain guarded. Standalone `env discover --mcp --dispatch` and `--resume` reject bound checkpoints; pause, answer submission and cancellation settlement remain available. Earlier releases can leave unowned inventory checkpoints; their recovery path is described below.

The discovery actions `next-probe`, `resume-discovery`, `dispatch-discovery`, `discovery-step`, `pause-discovery` and `settle-cancelled-discovery` accept an optional zero-based `run_index`, the position in the saved state's `discovery_runs` array. Omission selects the latest run. Full, summary and brief action replies retain the resolved index; use it in subsequent requests for the same run. The request `{"schema_version":1,"action":{"kind":"resume-discovery","run_index":0}}` resumes the first retained run through the inventory guards.

Inventory resume and dispatch require the run's verified starting pack to match the current cumulative inventory. If another run or pack import has changed it, prepare a new bounded run from the current inventory; the old run's captures and allowance stay retained. Pause, polling, answer submission and exact cancellation settlement remain available. Valid interrupted activation can still recover its frozen artifacts. If the inventory changes during an attempt, a verified completion is recorded as `superseded`: its pack and receipt are retained, the active inventory stays unchanged, and the run grants no pending-work credit. Full and summary actions report `status: "incomplete"` with `DISCOVERY_SUPERSEDED` while the verified relay still reports `complete`; brief reports the fixed `incomplete` outcome. Exit 0 still means the action completed. Repeated polls and resume validate the same artifacts without renewing the allowance or changing the saved outcome.

Retained checkpoints from the running producer gain this association when inventory next prepares or dispatches discovery, capability, refresh or scout work, or resumes discovery or capabilities. The association preserves accepted captures and the original allowance. Before association, an older checkpoint opened directly has the same format as an independent standalone run; ownership cannot be inferred from its filename or package version. Continue current-producer and owner-bound work through inventory. Unowned work from an earlier producer can use [standalone recovery](#recover-an-unowned-earlier-release-run).

Checkpoint inspection supports format 2 from producer 0.1.0 and later, and format 3 from producer 0.1.6 and later, up to the running producer. Inspection validates every lifecycle status using the same request, capture, artifact and ownership checks. A different supported producer is not evidence of tampering. Unknown, future, malformed or unsupported producer/format combinations remain rejected.

Dispatch, resume, step, pause, settlement, activation and cleanup remain pinned to the checkpoint's exact producing version. Selecting a run from another producer returns `MCP_STATE_PRODUCER` before inventory migration, failure recording or association of sibling checkpoints. That refusal preserves the inventory and every retained checkpoint. Foreign checkpoints are never rewritten to add ownership metadata.

For non-selected retained format-3 runs, all nine guarded discovery, refresh, scout and capability entry points use these rules. Other target, budget and predecessor checks still apply.

| Retained state | Effect on unrelated guarded work |
| --- | --- |
| Any uncertain attempt, including earlier attempts | Block until the exact search is safely settled or the last attempt qualifies for the earlier-release rule below. |
| `needs-probes`, `activation-blocked`, `activating` | Block as unfinished. |
| `cancel-requested`, `cleanup-pending` | Block until termination and cleanup are resolved, subject to the next row. |
| Exhausted 0.1.6 or 0.1.7 MCP run with a verified final answer | Allow unrelated guarded work under the checks below. |
| `paused` | An identical request with the same predecessor normally requires resuming the safely paused run, even when it needs [more time](ENVIRONMENT.md#time-limit-of-a-relayed-run) first. If its last answer raised `DISCOVERY_ACCOUNT`, you can start fresh for the same window. A new run is allowed when the paused run has used its time and has no saved answer or cannot get more time, or when CQLmatic 0.1.20 or earlier stopped it because a source had more than 4,000 field names. |
| `activated` | Allow after verifying the frozen artifacts. |
| `failed` | Allow only when no attempt remains uncertain. |

An unfinished foreign resumable run without an owner binding to this inventory ordinarily blocks with `MCP_STATE_PRODUCER`, even when safely paused. Its producing executable could otherwise resume it independently. A retained owner binding must match the locked inventory. Format-2 history supplies no resumable semantics and blocks guarded work unless activated.

A verified format-3 MCP checkpoint written by 0.1.6 or 0.1.7 can clear its inventory guard after spending its original active-time allowance. The run must be `cleanup-pending` or `cancel-requested`, with a last `cleanup-pending` attempt that has no terminal evidence, job ID, receipt or confirmed non-start. All earlier attempts must have known outcomes. The last attempt must retain one to sixteen byte-identical rejected results, all carrying a recognized final error from the hosted search tool or a complete result list. An answer already held by an earlier attempt blocks, as does missing, conflicting, unrecognized or invalid evidence. Checkpoints from 0.1.6 must be unowned.

Submitting a preparing action such as `prepare-scout` safely rechecks this evidence without executing a search. On success the inventory saves the run as `failed` and records one failure at that transition, with an info notice naming its run index. A brief reply names the first newly recorded run if several qualify. The checkpoint remains available to its producing release. The inventory rechecks the saved bytes and elapsed time on each guarded action. Outstanding refresh or capability searches and other blocked runs still prevent relief.

Cancellation is established from evidence, not an edited outcome label. MCP cancellations require the exact saved request, probe, query, target, window and dispatch settlement. Older native cancellation or failure records can lack sufficient cleanup proof; they remain readable but uncertain, even if a later attempt finished. Impossible or inconsistent records are rejected.

Association of current-producer checkpoints can still be saved on a refusal unrelated to foreign history. Older builds can reject added owner metadata as unsupported or tampered; that diagnostic alone does not establish file corruption. Package version alone does not establish compatibility between different distributed builds.

### Recover an unowned earlier-release run

Preserve the inventory, checkpoints and their artifacts before upgrading. A producing release can finish a run through inventory only while it can read that inventory and select the required run. Released 0.1.6 reads inventory through version 3 and selects only its latest discovery run. Once an action or an ordinary hint-saving `check` or `generate` writes version 4, that release cannot read the inventory. With multiple paused runs, its inventory actions cannot select an earlier run even while the inventory remains version 3.

For a valid **paused format-3 MCP checkpoint without `session.inventory_owner`**, the producing release can resume the checkpoint directly, independently of the inventory format or run position. Use full inventory output to find the affected `discovery_runs` entry's `state_path`, then read the protected checkpoint's format, transport, status, producer and ownership metadata. Settle outstanding searches across all inventory phases first, and prevent concurrent inventory execution during standalone recovery: these commands bypass inventory's cross-phase search guards. Recover one checkpoint at a time.

Use the executable from the checkpoint's exact producing release. Replace the placeholders below; `--version` must match its `producer_version`. Resume returns the next probe and its exact `mcp.tool` and `mcp.arguments`:

```sh
CQLMATIC_PRODUCER="PATH_TO_PRODUCING_RELEASE/cqlmatic"
"$CQLMATIC_PRODUCER" --version
"$CQLMATIC_PRODUCER" env discover --mcp --state "CHECKPOINT" --resume
"$CQLMATIC_PRODUCER" env discover --mcp --state "CHECKPOINT" --dispatch PROBE_ID
```

`PROBE_ID` comes from that response. Dispatch reserves the attempt; it does not execute the search. Have the authorized MCP host run only the emitted call under the original finite budget and save its entire original JSON result privately as `RESULT_FILE`. Then submit that result:

```sh
"$CQLMATIC_PRODUCER" env discover --mcp --state "CHECKPOINT" --answer "PROBE_ID=RESULT_FILE"
```

Repeat dispatch, execution and answer submission for each next probe until the output reports `complete` with exit 0. Intermediate `needs-probes` output uses exit 3. Successful recovery leaves the checkpoint `activated` and saves its own pack and receipt. Original captures and attempt/active-time allowances remain in force. Uncertain searches need their original workflow's exact settlement first; exhausted budgets or missing proof can prevent completion. Safely pausing alone does not remove the upgrade blocker. See [MCP discovery](MCP-COMPANION.md) for the host and settlement requirements.

The new build then treats that checkpoint as settled retained history on guarded routes, once all other blockers are resolved. **Standalone completion does not update its inventory run, answered count, active pack or pending-work credit.** The inventory entry can still say `paused`; the standalone response's `active_pack_updated` refers to the checkpoint's pack destination. The new build still refuses to step or resume the foreign run through inventory, and reconciliation does not promote its pack automatically.

The recovered measurements are retained in that pack and can be supplied explicitly for covered queries. Importing the pack is possible only when its history is compatible with retained records; conflicting data under the same record ID is rejected. Import does not mark the recovered inventory run complete or restore its workflow credit. A producer-readable inventory can still finalize its latest run through that release when its ordinary predecessor and artifact checks pass; otherwise prepare a new bounded discovery run to establish inventory completion and applicable pending-work credit. Standalone recovery preserves the data but loses automatic inventory integration of that run.

To continue a run with an inventory owner binding, use its owning inventory and the producing release with compatible files, or a tested compatible recovery build. Do not remove the binding or relabel the checkpoint to force recovery. Downgrade recovery is not guaranteed: older builds can reject newer inventory versions or owner metadata, and missing job identity can prevent automatic cleanup. CQLmatic 0.1.13 rejects states and checkpoints that record use of the newer result framings. No version change renews the allowance or proves termination. If an earlier-release run cannot be recovered and all outstanding searches have been reconciled, a separate inventory can import a compatible pack as a last resort. Target confirmation, source reviews, parser bindings, pending work and capability evidence stay with the original inventory. An imported pack carries its fields, with run history recorded as unknown and Full completion pending.

```sh
cqlmatic env inventory --state PATH_TO_PRIVATE_STATE/state.json --request examples/inventory/init.request.json --json
cqlmatic --schema inventory
cqlmatic --schema status
```

Examples use synthetic data. Adapt identities, dates, paths, and sources for live work. Setup actions use `action.type`; inventory actions use `action.kind`. Do not edit state to mark tasks complete: completion is derived from evidence and hashes. See [contracts](CONTRACTS.md) for the versioned machine interface and [request examples](../examples/inventory/README.md) for the synthetic lifecycle.

`status --json` and no-request `env inventory --json` return an `InventoryStatus` directly and do not create state. Most inventory action requests return `{schema_version, state, status, action}` with the selected state-file path, checklist and action-specific result. The `next-probe` action returns only `{schema_version, action}`. A request can complete with exit 0 while a parser fetch or relay remains incomplete. Inspect `action`, `status.discovery_runs`, `status.parser_runs`, failures, and `full_map_complete` where present. Inventory input/global failures use exit 2. Direct status also exits 0 for a valid pending checklist.

`--summary` requires `--json` and opts into a compact response. Compact status contains completion flags, mode, target identity, progress, counts, source selectors with field counts, active pack and next actions. It omits parser declarations, field histories and run histories. Except for `next-probe`, action responses retain `{schema_version, state, status, action}` with `summary: true`, and relay output reports `pending_probe_count`. Use `next-probe` or a full `discovery-step` poll with `answers: []` to obtain the exact discovery arguments. Scout arguments remain exact in full and summary output. Full, summary and text status show any retained `sourcetype` or `event_family` labels and whether they are compatible with discovery.

### Bounded agent handoff

`--brief` requires `--json` and conflicts with `--summary`. Both `status` and `env inventory` support it, including action responses. Brief projections are at most **4,096 UTF-8 bytes including the envelope and final newline**. The `next-probe` action always emits its single-probe response, whose exact arguments can exceed this limit. `dispatch-refresh` and `dispatch-capability` refuse `--brief` with `INVENTORY_BRIEF_DISPATCH` before reserving anything; send them with `--json` alone to obtain `action.arguments` and `action.search_budget`. Brief `prepare-scout`, `prepare-refresh` and `prepare-capabilities` replies give a fixed `next_action`; capability replies also give the `run_id` that the next step needs. A brief `import-query-observations` reply gives `uncredited_field_count` when some fields of the query were not credited. When `prepare-scout` finds its census already saved, the brief reply has `outcome: retained` and a `captured` object with the capture's `retrieved_at`, `rows` and `at_row_ceiling`, without the arguments. Runtime errors exit 2. Brief output keeps the error code of the full output with fixed text. For `PACK_SELECTOR_REVIEW` on `import-pack`, it also gives the digest to confirm. `INVENTORY_BRIEF_FAILED` means that the brief reply could not be written: read status before repeating the action. CLI argument errors and help retain their ordinary behavior. Summary size can grow with inventory size.

The brief includes fixed readiness/completion flags, counts, recorded refresh status, a bounded `refresh_reminder`, Settings attention and at most five total opaque work/attempt references with omission counts. It excludes target/session text, paths, selectors, raw queries/results, parser scripts, freeform explanations and complete lists. References describe unacknowledged revisions; critical unresolved-search flags remain visible even when routine references are omitted. A reserved call is not proof of a running backend search.

A nonempty notification snapshot commits to the entire unresolved, unacknowledged work set and exact environment. After presenting a concise aggregate message, the host can submit `acknowledge-inventory-notice` with that snapshot's SHA-256 and `defer: false`, using the same explicit state. Use `defer: true` only after the user chooses later. The action recomputes the current snapshot under the writer; concurrent additions, revisions, resolutions or another acknowledgement reject a stale snapshot without partial changes. Empty snapshots cannot be acknowledged. Existing `acknowledge-inventory-work` remains available for exact individual revisions.

The snapshot is a content commitment, not authorization or a globally unique workflow ID; identical cloned states may share it. The response identifies the acknowledged digest/count separately from the remaining snapshot. Acknowledgement suppresses notification repetition only: it does not inventory data, resolve work, confer search permission or hide unresolved-search safety flags. A lost response can require rereading brief status rather than repeating an acknowledgement blindly.

Generation/checking persist new hints but do not acknowledge notices, even when their output succeeds. Background imports and status reads do not acknowledge delivery. The foreground host presents the message before acknowledging the exact snapshot. Until then a reminder may recur; exactly-once delivery is not guaranteed. Settings attention remains until applicable inventory or explicit exclusion resolves the work.

Use brief mode for routine action responses as well as initial status so acknowledgement and refresh bookkeeping cannot return a large inventory to the model. Use the exact arguments in `next-probe` output for its one search. For other actions, obtain exact arguments from the protected full response and consume it locally. Do not reconstruct arguments from abbreviated output or automatically page through all omitted details.

Inventory state version **4** adds separate optional capability history. Version-1–3 states remain readable; a successful state-writing action migrates them atomically while retaining their field evidence and original reconciliation basis. Optional producer-managed `field_evidence_schema_version` preserves that basis; capability history does not change the field-evidence fingerprint or complete field discovery. Legacy states cannot attest capability runs. Earlier binaries may reject newly written version-4 state; preserve the original before moving between builds. Earlier binaries may also reject discovery checkpoints written under a newer discovery plan, including its tag batch probes. They may also reject an inventory whose discovery run records `quiet_source_ids`. Releases up to 0.1.20 reject an inventory that holds an imported all-quiet run, a count of an imported native run that earned no measurement credit, a known quiet source, a discovery run with `events_source_ids`, or a run with `measured_at`. A run has `events_source_ids` when it counted events and is not complete. It has `measured_at` when it measured fields, both as a discovery run and as an imported native run. Keep a copy of the state from before the first of these if you may need to go back. An inventory where a pack was imported on top of an existing pack (including one produced by discovery), or where an update import was made, may be rejected by earlier builds. Inventories with pruned snapshots can also be rejected by earlier builds. Request/status contracts remain version **1**, and native pack format remains **1**. Reading status does not migrate or change state; no-op replays preserve current-version timestamps and reconciliation.

Saved query observations can carry an optional `event_family` when a query without parameters filters the unchanged `#event_simpleName` tag to one exact name. Question marks in regexes, strings and comments do not prevent this binding. The filter still binds the observation when a projection omits the tag. Existing observations without this field keep their identities and can ground unscoped reads. Strict reads restricted to one or more event families require matching evidence, or an observation saved from the same query without parameters. Earlier readers reject observations containing the new key.

Continuing refresh settings, attempts, source-type metadata and pending inventory work remain intact. New refresh settings default to `automatic: false` with a 24-hour lookback and empty ledgers. Saved automatic preferences cannot enable automatic refresh. The environment-bound reminder ledger is initialized by target confirmation; legacy states use the existing confirmation date when needed. Accepted legacy packs preserve their original profile, knowledge pin and digest; migration does not relabel them as core-v3 or upgrade their evidence. See [compatibility](COVERAGE.md#compatibility-and-exclusions).

Status reads only local state and its referenced packs; it does not authenticate, probe clients, call Falcon, or renew evidence. A `status --request FILE` may select its state through the strict status request; do not also select `--state` when the request contains a state path.

## Full inventory steps

1. **Scout visible telemetry.** In Full mode, `prepare-scout` emits exact query bytes, `repository: search-all`, and absolute UTC start/end, regardless of `environment.view`. Execute only with explicit authorization for **search-all** and that window. Quick mode uses an explicitly selected `environment.view`; the guided flow requires either a chosen-view name or an explicit `search-all` selection, plus a time limit. If authorization is restricted to another view, use Quick or confirmed selected sources with bounded discovery on that view. Do not edit emitted scout arguments. `import-scout` records the entire unedited result, exact arguments, retrieval date, and hash; selectors/counts seed the source list, subject to the completeness limits below. With API credentials, `prepare-native-scout` and `import-native-scout` do the same step [without a search tool](#credit-native-measurements).
2. **Confirm the target.** Confirm CID/cloud/view, full-environment or selected-source scope, context, and additional expected sources. Use `review-source` to [describe each source](#describe-each-source). Expected but quiet or inaccessible sources remain on the checklist. A source that is expected to send nothing can be recorded as [known quiet](#record-a-known-quiet-source) once a run has counted zero events for it. Record known omissions and access boundaries rather than dropping them silently.
3. **Inventory parsers.** `fetch-parsers-with-saved-key` uses the device key saved for this inventory; `fetch-parsers` supports an existing protected key file. Both require separate approval and explicit page/parser/time limits. Alternatively, `import-parsers` accepts saved native catalog pages and matching JSON definitions containing `script`. Save the definition from `env parsers --id PARSER_ID` with the same environment and without `--template`. Hashes, dates, and definitions are retained. Caps, failures, or missing details leave work pending.
4. **Review and bind.** `bind-parser` associates a source with an exact parser ID and snapshot hash, supported by evidence. Model-reviewed semantics record a line, interpretation, and evidence. Review dynamic/conditional logic. Native sources can use `parser-not-applicable` with a supported reason. Every catalog entry must be bound or explicitly excluded with a reason. Names alone never establish a binding.
5. **Measure sources and fields.** `prepare-discovery` creates a finite MCP relay run for selected sources and absolute windows, within query/time budgets. When a check identifies a counted source that is missing from the pack, its `CQL_INCOMPLETE_MAP` message names this action and the source ID. Use `next-probe` to relay its measurements one at a time. Parser declarations guide fields to measure, including fields absent from event samples.
6. **Reconcile.** Resolve remaining items and use `reconcile`. Its response has `status: recorded` when it saved a new evidence fingerprint and `already-current` when the saved fingerprint already matched; brief output gives the same value as the action `outcome`. Both save the supplied review time. The response also carries the fingerprint, the review time, the [`completion_detail`](#read-the-checklist) counts and a `next_action` naming the first listed step. Status and reconcile advise steps in one order. Quick discovery needs a `selected-sources` target. Resolve a conflicting confirmed scope and settle any capability attempt, refresh or retained discovery run before another search. For a new inventory, scout and import the census before confirming the sources. A caller with known selectors may also use `confirm-target` directly. Advice for a retained run names its `run_index`, says to restore its checkpoint when the file is missing or unreadable, or says to settle the run with the release that wrote its checkpoint. A prepared scout is advised only when nothing else blocks: for a plan compatible with the current mode, use `import-scout` for an existing response and confirm whether the search already ran before acting on the plan. Use `prepare-scout` if the saved plan no longer matches the mode or target. Preparing a plan that has no saved capture again leaves it awaiting a capture until its reply is imported. Once a capture of the same census is saved, `prepare-scout` reports that capture and prepares nothing unless the request sets `rerun: true`. While one of these is open, status lists no step that prepares a new search. In a new Full inventory, source interpretation and applicable parser work precede measurement. For an existing partial pack, status preserves specific instructions for missing measurements, proof gaps and capped field listings ahead of general review reminders. In Quick, measure the selected sources first, then describe them. Reconcile the scope before broader optional work. A Full `full-environment` target also needs a qualifying search-all census, even when a census of a named view is saved, and at least one source. Once the sources of a Full selected-source scope need only reconciliation, census, catalog and unclassified-parser advice for the full-environment map starts with `Full-environment map: `. In Quick mode, catalog and parser advice that belongs to Full discovery starts with `Full discovery: `. A recorded review is not a completion claim, and changed evidence invalidates the fingerprint. Recheck status before treating the map as complete.

### Describe each source

A map is complete only when each of its selected sources has a description. The description tells the next person or agent which source answers a question, and how to pick the right records in it. In Quick mode, write it after the run, when the map lists the fields of the source. A source that is recorded as known quiet needs none.

1. Find the field that tells the kinds of records of the source apart. Choose one that almost every record has. It is often `#event_simpleName`, `#event.dataset`, `event.action`, `event.code`, or a `Vendor.` field that holds a type, an action or an event number.
2. Get its values. The map has them for the tags, `event.action`, `event.code` and `event.type[0]`: see `record_kinds` in the reply of `env inspect --source ID --full`. For another field, count them with one authorized search over the window of the map, such as `#repo=edge #type=vpn | groupBy(Vendor.msg_type, limit=50)`. Write the values exactly as they stand there.
3. Send `review-source`, or choose **More options → Sources → Review a source**:
   - `purpose` says in one sentence which systems write the source and what it records.
   - `data_model` gives the exact name of that field and lists its values with their meaning, the most useful first and as many as fit: `event.code identifies 4624 (logon), 4625 (failed logon), 4688 (process start)`. If the source has only one kind of record, it says so.
   - `evidence` says how you know, such as the search you ran. Longer notes belong here.
4. Send `reconcile`. A [batch](#send-several-local-actions-at-once) can hold the reviews and the reconcile.

`purpose` and `data_model` hold at most 240 characters each. `status --json --summary` and `env inspect` show both as `description`. The reconcile writes the text into the map. It saves the map as a new file, makes that file the active map and says so in the `notices` of its reply. Give others this file, not the one the run wrote. While a discovery run is unfinished, the map stays as it is, and the reconcile after that run writes the text.

Always name the field and its values. A general sentence does not help anyone to pick records. The description is a note, not evidence: `check` does not read it, and it can be out of date. When the records of a source change, send `review-source` again and reconcile. The new text replaces the old one.

A map from an earlier release still works as before. Its status asks for the missing descriptions, and `quick_scope_complete` is `false` until they are there.

### Relay one probe at a time

After `prepare-discovery`, run `cqlmatic env inventory --json --next-probe`. Omit `--state` for the shared default inventory, or pass the same `--state FILE` used for earlier inventory commands. When `action.state` is `probe`, run `action.probe.tool` once with its exact `arguments` and save the whole unedited result. Append `--run-index N --probe-id ID --result-file FILE` to submit the answer for that probe. `settled: true` confirms the result was accepted. Continue while the response includes a probe, and submit `reconcile` after `complete`. Use `next_action` for other states.

Save the search response as received. The result file can contain the search result body, the tool result with MCP metadata or an annotated text block, a JSON-RPC result response, or the single text block in a content array. A UTF-8 byte order mark is accepted.

Where a [capture hook or pass-through](#scrappy-mode-capture-the-agents-searches) is registered, it settles the outstanding probe itself when the search completed and was called with exactly the probe's arguments. Run `--next-probe --run-index N` without the answer flags after such a search: a different probe or `complete` shows the result was delivered. The same probe with `dispatched: false` shows it was not, and the answer flags apply. A failed search and a search with any other arguments are never delivered. The pass-through, and a hook the client runs in the background, settle just after the client has its answer, so a `next-probe` sent in that same instant can exit 2 with `PACK_BUSY` or still show the probe as outstanding. Ask again. Submitting the result at that point is also safe: an answer for a probe that is already answered changes nothing.

For a failed run, `next-probe` reports the reason and recovery action when an answer closes the run and on later polls. A failed run returns a readable action with exit 0. Follow `next_action` before preparing another run. Brief status identifies the latest verified failure by run index and reason code, and counts the run as `discovery_unfinished`, until each of its sources is settled. A later complete run or imported native run settles a source when it counted events for it and went at least as deep as the failed run: sources only, then Quick fields, then Full. A zero settles nothing until the source is [recorded as known quiet](#record-a-known-quiet-source). A source that a new `confirm-target` leaves out is settled too. `counts.failures` keeps every recorded failure. A failed run blocks `prepare-refresh` only while its checkpoint still holds an unsettled search or cannot be read. When the latest run reached the search row ceiling, status shows the reason and brief status includes `discovery_row_limit`. If activation is pending, the reply reports that phase and the available recovery guidance.

A selected source whose volume search returns zero events costs that one search and gets no further probe. The run continues with the sources that have events and activates them together. The quiet source stays out of the candidate pack, so the earlier records, fields, values and dates the inventory holds for it are unchanged, and the receipt still keeps its zero capture. The run's `discovery_runs` entry keeps every selected ID in `source_ids` and lists each zero in `quiet_source_ids`, in request order, as soon as the answer is accepted, including when the run later fails. When every selected source is quiet, the run fails with `Every selected source had zero events in the window.` and activates nothing. Measure a window with events, or record a source as [known quiet](#record-a-known-quiet-source). A source with events whose final field listing is empty, after the whole-window fallback where that applies, fails the whole field run during the listing stage with `A source with events listed no fields in the window.` `next-probe` then returns the `source_id` of that source (not with `--brief`). Leave it out of `source_ids` in a new run to map the other sources, and measure it in a run of its own over another window with events. Replies to the answering call, polls, `dispatch-discovery`, `pause-discovery` and `resume-discovery` add `quiet_source_count` and `quiet_sources` with the detail described under [Read the checklist](#read-the-checklist); brief replies carry only the count and a fixed pointer to full status.

A probe with `dispatched: false` is the existing reservation. Reading it again without the answer flags never charges it again. If the host already made the call, recover its result or settle that exact attempt. After an exit 2 while submitting an answer, read back the same run without the answer flags and compare `outstanding_probe_id` with the submitted ID. A match identifies the attempt that still needs settlement. For any other returned ID or phase, continue from the reported state and keep the original result. See the [recovery contract](CONTRACTS.md#single-probe-output).

Submitting the same refused result file again for an attempt reports its recorded reason. It does not use another entry of the attempt's 16-entry rejection history or add an inventory failure, so a different result can still be recorded.

### Settle a search without an answer

When the search tool answers with an ordinary error, such as an expired sign-in, a missing permission or a rate limit, the attempt stays unresolved, because the error does not show whether a search started. Only a [recognized start rejection](MCP-COMPANION.md#how-to-tell-whether-a-hosted-search-finished) ends the attempt by itself; correct its cause and submit `resume-discovery`. It does not end an attempt that already holds an unclear answer, because it then belongs to another call.

For any other error:

1. Submit the original result of the search if it can still be had. Do not run the search again for the same reservation.
2. If the error shows that the search never started, such as an expired sign-in, a rate limit or no connection, correct the cause and settle the attempt with the outcome `not-started`. Then submit `resume-discovery`. The next `next-probe` hands out the same search and counts it.
3. If the search may have started, use `lifetime-expired` or `cancelled`.

The reply of `settle-cancelled-discovery` names the next step. After the last allowed search or after the time limit that is a new run. In state `cleanup-pending`, `next-probe` without an answer shows the unsettled search as `outstanding_probe` and reserves nothing.

When the host confirms that an outstanding attempt was cancelled and cleaned up, settle it without leaving `env inventory`. A full `next-probe` reply (without `--brief`) for the run carries `action.cancellation_report` with the fields CQLmatic holds for that attempt. Add the host's attestation, `outcome: "cancelled"`, `cleanup: "confirmed"` and `caller_assertion: "exact-host-attempt-terminal-cleanup"`, which CQLmatic never fills in. Save the object as a protected file and submit `settle-cancelled-discovery` with `run_index`, `probe_id` and `evidence_file`. The run becomes `paused` and the attempt stays charged; submit `resume-discovery` to continue.

Two other outcomes take the evidence that [`settle-refresh`](#continuing-inventory-and-settings) asks for, and neither has `cleanup` or `caller_assertion`:

| `outcome` | When | Also required |
| --- | --- | --- |
| `not-started` | The host or tool shows that this search never started. | `recorded_at` and a nonempty `evidence` text. |
| `lifetime-expired` | The search may have started, and the provider's verified search lifetime has passed since. | `recorded_at`, `evidence`, `search_started_at` at or after dispatch, and `host_evidence` with the content of the file that `prepare-refresh` takes. `recorded_at` must be at least `max_search_seconds` after `search_started_at`. |

Never report `not-started` for a search that may be running. `delegated_cancellation` in `cqlmatic --schema inventory` describes the file.

## Optional function capability checks

After a field pack is active, terminal inventory offers **More options → Function checks**. It is off by default: empty input or **later** prepares no run and preserves the field map. Capability observations have a separate ledger and finite attempt/active-time allowance; they do not change field-discovery completion or its reconciliation fingerprint. Preparation and reservation make no MCP call. The authorized host executes each exact reserved query once, retains the full response when available, and submits an exact-attempt settlement. Provider-enforced search-lifetime evidence is required; a client wait timeout is insufficient.

The fixed cases are `array-union`, `array-intersection`, `array-reduce-row`, `array-reduce-column`, and `math-sqrt`. Their observations qualify only the implemented argument shapes, including `sum(var)` for the reductions. Matching also requires the exact environment/CID/view, caller-attested authorization context, current case revision and resource binding. Positive observations expire exactly 30 days after result retrieval; a newer unknown attempt supersedes an older positive. Errors, timeouts, unexpected output and unresolved termination remain unknown. These cases do not verify all function forms, beta availability or historical no-op behavior. See [exact CLI actions](../USAGE.md#optional-function-capability-checks) and [coverage limits](COVERAGE.md#optional-target-capability-checks).

Full and summary status expose `capabilities` and `capability_blocked`; brief status reports `capability_run_count` and `capability_blocked` without case payloads. A retained `verified` case outcome is historical; generation/checking reevaluate current eligibility with `context.execution_context_id` or the overriding `--execution-context-id`. The CID alone cannot supply that authorization context. Unresolved termination blocks later inventory searches while the committed field pack remains usable for offline query writing.

Each dispatch needs at least the host evidence's `max_search_seconds` of the run's active time left, and active time counts from preparation. Preparation therefore refuses a `max_seconds` that does not exceed `max_search_seconds`, before saving anything, and names the smallest value that can dispatch; the time above `max_search_seconds` is what remains for reaching each dispatch. A paused run needs more than `max_search_seconds` left, because it must resume before its next dispatch; `resume-capabilities` refuses one that does not. A run whose cases at their current revision all have a `verified` outcome dispatches no further attempts and cannot be resumed, also after a later release revises another of its cases; prepare a new run to check a case again.

A retained run can still dispatch while it has attempts left, a case at its current revision without a `verified` outcome, and enough active time; a paused run also stops once it has been resumed 4,095 times. While it can, preparing any case it holds at its current revision is refused for its host session under every execution context, so its original remaining allowance is never renewed: use that run with its own `run_id` and `execution_context_id`, resuming it if it is paused. When that run is paused while another run for its execution context and session is active, the refusal asks to pause the active one first. A case whose revision changed can be prepared afresh, and the run's unchanged cases stay protected. A paused run does not block cases it does not hold. While a run for the same execution context and session can still dispatch and is active, preparing other cases and resuming another run are refused until it is paused. A run that can no longer dispatch does not block a new preparation and keeps its history. An inventory retains at most 100 capability runs; preparation beyond that is refused and names a separately initialized inventory as the next step, and the existing history stays. An unresolved attempt still blocks preparing, dispatching and resuming; the refusal names `submit-capability` with the attempt's terminal settlement. An attempt records at most 21 unresolved reports; a further one is refused, and the terminal settlement is still recorded, keeping the 20 most recent unresolved reports. When a case cannot be reserved, `dispatch-capability` says which condition stopped it and what to do next; where that next step would be a new preparation, it first points to another retained run that already holds the case, or asks to pause an active one.

## Action inputs and evidence boundaries

All requests use `schema_version: 1` and `action.kind`; unknown fields fail. Supply search windows as increasing RFC 3339 timestamps with explicit offsets and a window of at most seven days. Scout and discovery preparation emit UTC `Z` timestamps. Repeat emitted search arguments exactly where an import asks for them. Use exact IDs from status, never names reconstructed by the assistant. A source selector requires nonempty `repo` or `type` (or both), and no event selector; tagged and ordinary field namespaces remain distinct.

| Action | Required inputs and effect |
| --- | --- |
| `init` | No action fields. Creates a new inventory; refuses an existing state. Resume with other actions instead. |
| `make-default` | No action fields; send it to the inventory to choose, with its `--state`. Everything that uses the default inventory uses that one from then on, without installing hooks again if they start this release or a later one. Refuses an inventory without a confirmed target or active pack, or of another environment than the one it replaces was confirmed or scouted for. See [rebuild beside the default inventory](#rebuild-a-map-beside-the-default-inventory). |
| `restore-default` | No action fields; send it without `--state`. Uses the inventory at the default location again. With `--state FILE` it takes back the choice beside that file, or the choice of that file. Works when the chosen inventory or the choice itself is missing or damaged. A file that cannot be read as a choice is kept under a new name, which the reply gives. |
| `set-discovery-mode` | `mode` (`full` or `quick`), optional `quick_depth` (`sources-only` or default `sources-and-fields`). Saves the preference without starting searches. |
| `set-refresh-settings` | `automatic` and `lookback` (`24h`, `7d`, `14d`, `30d`). Saves settings independently of discovery mode. Automatic refresh is unavailable; attempts to enable it fail. Manual refresh and encountered-source notices remain available. |
| `prepare-refresh` | Exact host `session_id`, protected `host_evidence_file`, and optional `automatic` (default false). Retains a shallow manual census attempt for the confirmed view. Automatic requests fail regardless of saved preferences. Preparation neither dispatches nor executes a search. |
| `dispatch-refresh` | Exact `attempt_id` and `session_id`. Durably reserves one manual dispatch before emitting the exact MCP arguments and retained provider search-lifetime budget (1–600 seconds). New automatic dispatches are unavailable, including retained automatic preparations. Never retry the dispatch after a lost response. |
| `settle-refresh` | Exact `attempt_id` and protected `evidence_file` containing an exact-attempt host settlement. Uncertain termination keeps the attempt unresolved and blocks another attempt. |
| `import-refresh` | Exact `attempt_id`, protected complete `result_file`, and actual UTC `retrieved_at`. Requires a completed settlement. Until then status names this action and the `attempt_id` of each completed refresh, also after a later refresh. Retains original bytes and queues new selectors or metadata without updating the pack or completing discovery. |
| `acknowledge-refresh-reminder` | Exact `cycle_sha256` from `refresh_reminder`, plus optional `defer` (default false). Acknowledges a displayed due reminder; `defer: true` postpones it for 30 days after the user chooses later. Stale cycles fail atomically. Neither choice completes a refresh. |
| `record-inventory-hints` | Exact confirmed `environment` and `hints` containing `source` selectors and optional `fields`. Stores bounded unverified suggestions; it never establishes observed fields or parser bindings. |
| `acknowledge-inventory-work` | `work` entries containing exact `id` and `revision`, plus optional `defer`. Acknowledges that revision's notice; deferred work remains visible in Settings. |
| `acknowledge-inventory-notice` | Exact nonempty `snapshot_sha256` from brief status, plus optional `defer`. Atomically acknowledges the entire still-matching notification snapshot without sending every revision back through the conversation. |
| `exclude-inventory-work` | Exact work revisions, a nonempty `reason` and `reviewed_at`. Explicitly resolves the identified pending revision without claiming inventory coverage. |
| `import-query-observations` | Protected `query_file`, complete `result_file`, exact `environment`, `source`, UTC `start`/`end`, actual UTC `retrieved_at`, and `caller_assertion: "exact-query-result-target-window"`. Stores a separate field observation ledger and protected audit summary. Returns `uncredited_fields` and guidance in `next_action` when fields lack positive returned values. |
| `prepare-native-scout` | `environment`, `start`, `end`, `max_seconds` (1–600), optional `rerun`. Full mode only. Works before `confirm-target`, like `prepare-scout`. Once a target is confirmed or a scout is saved, `environment` must be the same. Returns an executable request for a single search-all census. |
| `import-native-scout` | `proof_file`. Validates a completed native census and saves scout evidence without activating a pack. Works before `confirm-target`, like `import-scout`, and refuses a census of another environment than the prepared scout, a saved scout or the confirmed target. |
| `import-quiet-run` | `proof_file`: the `--state` checkpoint of a native run that ended because every selected source had zero events. Verifies the run offline and records each zero with its window and view. Adds no pack. Refuses every other run. |
| `confirm-quiet-source` | `source_id`, a nonempty `reason` in the user's words and `reviewed_at`. Records that the source is known to be quiet, on the zero of the latest run that counted its events. Refused when that count was not zero, and when evidence shows events in a window that ends at or after the end of the zero's window. |
| `prepare-native-residual` | `source_id`, `start`, `end`, `max_fields` (1–4,000), `max_queries` (1–10,000), `max_seconds` (1–3,600). Use `--json` without `--brief`. Returns a bounded request for eligible fields or null. Optional `retry: true` includes blocked fields after review. For an undated field statement, the window must still start after its evidence date. |
| `inspect-native-proof` | `proof_file`, optional `offset` and `limit`. Use full `--json` to compare the verified run against the current active pack without executing a search. |
| `prepare-scout` | `environment`, `start`, `end`, optional `rerun`; Quick additionally requires `max_seconds` (`1..600`). Saves one exact census query and emits MCP arguments plus a separate time limit (`mode: agent-relayed-mcp`). No search is executed. Full requests may omit `max_seconds`. When a capture of the same environment and arguments is already saved, it saves nothing and returns `mode: retained-scout-capture` with that capture instead. `rerun: true` prepares the census again. |
| `import-scout` | `result_file`, `retrieved_at`, optional exact emitted `arguments` (`repository`, `query_string`, `start`, `end`). Retains complete result bytes/hash and seeds selectors/counts. Omitted arguments mean the prepared plan's; given arguments must match it. Returns `action: null`. With `--json` or `--json --summary`, read seeded selectors for `confirm-target.expected_sources` from `status.sources[].selectors`. |
| `confirm-target` | `environment`, `scope` (`full-environment` or `selected-sources`), `context`, `expected_sources`. Confirms the identity and intended sources. Selected scope requires explicit expected sources. |
| `review-source` | `source_id`, `purpose`, `data_model`, `reviewed_at`, `evidence`. [Describes the source](#describe-each-source), with at most 240 characters each for `purpose` and `data_model`. Does not measure telemetry. |
| `fetch-parsers-with-saved-key` | `max_pages`, `max_parsers`, `max_seconds`; no credentials path. Reads the key from the OS vault for this inventory and confirmed target. Requires separate approval; saving alone starts no read. Vault failures do not fall back to files or environment variables. |
| `fetch-parsers` | Protected `credentials_file`, `max_pages`, `max_parsers`, `max_seconds`. Lists the parsers, then reads their definitions: first the ones without a saved definition, then the ones saved longest ago. `max_parsers` limits the definitions that one run saves. |
| `import-parsers` | `pages` containing `offset`, `limit`, `result_file`; `details` containing exact `parser_id`, `result_file`; and `retrieved_at`. Each detail file must contain the matching JSON parser resource with a `script` string. Use `env parsers --id PARSER_ID` without `--template`. Replaces the saved catalog/definitions with validated native captures. |
| `inspect-parser-lines` | Read only. Supply `parser_id`, `parser_sha256` and optionally `source_id`, `offset`, `limit` (1–100), `context_lines` (0–5) and `only_unreviewed`. |
| `review-parser-lines` | `source_id`, `parser_id`, `parser_sha256`, `reviewed_at`, `groups` and optional `replace_existing`. Updates the exact binding. |
| `bind-parser` | `source_id`, `parser_id`, `parser_sha256`, `reviewed_at`, `evidence`, `semantics`. Binds an exact saved snapshot. Each semantic entry contains `line`, `interpretation`, `evidence`. Use `semantic_groups` for related lines. |
| `parser-not-applicable` | `source_id`, `reason` (`falcon-sensor-native` or `platform-internal`), `reviewed_at`, `evidence`. Explicitly classifies a supported native source; does not skip source review or measurements. |
| `exclude-parser` | `parser_id`, `parser_sha256`, `reviewed_at`, `reason`. Classifies an exact catalog snapshot outside the target. A bound parser cannot also be excluded. Binding removes its prior exclusion. |
| `prepare-discovery` | Supply `start`, `end` and `max_seconds`. Omit `max_queries` for the calculated allowance or provide an explicit limit (1–10,000). Optional `source_ids`, `value_fields`, `kind_fields`, `population_fields` arrays. Creates a finite relay run for confirmed expected sources. Empty/omitted `source_ids` selects all expected sources. A listed source outside the target is refused until `confirm-target` includes it. Warns when the run may need more searches than `max_queries`, because it fails at that limit, or more time than `max_seconds`. |
| `discovery-step` | Optional `run_index` and `answers` containing exact `probe_id` and saved `result_file`. Advances the selected inventory discovery run; empty answers polls without adding a result or resuming a paused run. |
| `dispatch-discovery` | Exact emitted `probe_id`; optional `run_index`. New resumable runs require a durable dispatch before the host executes each probe and submits its saved answer. |
| `next-probe` | Optional `run_index` and single `answer` with the issued `probe_id` and saved `result_file`. Settles the answer, then reserves the first ready probe. Without an answer it can recover the outstanding reservation. |
| `pause-discovery` | Optional `run_index`. Requests cancellation/pause of the selected resumable run. Retains accepted captures; an in-flight host search must be settled before another dispatch, and the run's time goes on until then. The reply, and `next-probe` without an answer, say how to settle it. |
| `resume-discovery` | Optional `run_index` and `max_seconds` (1–3,600). Continues a safely paused resumable run with its accepted captures and remaining budgets. `max_seconds` [gives a relayed run more time](ENVIRONMENT.md#time-limit-of-a-relayed-run) from the resume on. It does not repeat completed probes, add searches or renew time unasked. |
| `settle-cancelled-discovery` | Optional `run_index`, exact outstanding `probe_id`, and protected `evidence_file` holding the [host-confirmed report](#settle-a-search-without-an-answer) that it was cancelled, never started or outlived its search lifetime. Settles that attempt and pauses the run; resume it with `resume-discovery`. |
| `prepare-capabilities` | `execution_context_id`, `session_id`, distinct nonempty `case_ids`, protected `host_evidence_file`, `max_queries`, `max_seconds`. Requires an active field pack and retains a separate fixed-case allowance without executing a search. |
| `dispatch-capability` | Exact `run_id`, `case_id`, `execution_context_id`, `session_id`. Reserves one attempt and returns its exact MCP arguments; the host executes it once. |
| `submit-capability` | Exact `run_id`, `attempt_id`, `execution_context_id`, protected `settlement_file`, UTC `retrieved_at`; optional protected `result_file`, required for a completed attempt. Imports the exact-attempt settlement and entire matching capture when available. Unresolved termination remains blocked. |
| `pause-capabilities` | Exact `run_id`. Safely settled work pauses; unresolved termination retains its active-time charge and blocks later inventory dispatch. |
| `resume-capabilities` | Exact `run_id`, `execution_context_id`. Resumes the retained run with its original remaining allowance. |
| `import-pack` | `pack_file`, optional `mode` (`append` by default or `update`), and optional `supersede_runs` (defaults to `false`). Requires a valid pack matching the confirmed environment. Append adds compatible history. Update can revise matched records while preserving discovery scope and measurement ordering. Changed imports activate a new snapshot. If an import was interrupted, [check whether it was saved](#check-an-interrupted-import). Valid selectors register as visible, unconfirmed sources. Update accepts an optional `native_proof_file` for measurement credit. |
| `prune` | Required `dry_run`, optional `keep_last` (0–1000, default 0), and optional `include_failed` (default `false`). Previews or removes eligible historical snapshots from an existing inventory. |
| `reconcile` | `reviewed_at`. Saves the current evidence fingerprint; it does not mark pending work done. |
| `record-failure` | `stage`, nullable `source_id`, `message`, `recorded_at`. Appends an explicit local failure; a supplied source ID must exist. |
| `batch` | `actions`: 1 to 32 `review-source`, `confirm-quiet-source`, `bind-parser`, `exclude-parser`, `parser-not-applicable`, `import-parsers` and `reconcile` actions, each with its own fields; `reconcile` only as the last item. Applies them in order and saves all of them or none. See [Send several local actions at once](#send-several-local-actions-at-once). |

An `environment` identifies `cloud` (`us1`, `us2`, `us3`, `eu1`, `sa1`, `usgov1`, or `usgov2`), `tenant` and searchable `view`. `tenant` must be a 32-hex-digit Falcon CID with an optional `-XX` hex checksum suffix, or an `api-client:<SHA-256>` fingerprint. Plain labels fail with `ENV_TENANT`. Ask the user for the Falcon CID, cloud and searchable view before `init`, unless the request names them. Confirming a different identity after scouting/target selection is refused: use separate private state for a different environment. Full-environment scope includes scouted sources plus explicitly expected sources. Selected-source scope includes the explicit expected selectors. Full mode's scout target is `search-all`; its saved environment view does not narrow that target. Quick mode's scout target is the selected view. Import requires the exact emitted scout arguments and rejects a hand-edited repository. A missing source should be added to expectations when operational context requires it, not inferred absent. Without authorization for `search-all`, do not relay a Full-mode scout or claim full-map completion; lower-level discovery can still measure authorized selected sources against their explicit view.

Scouting prepares one census query. For Quick scouting, the selected view or `search-all` and the UTC window need explicit authorization before you relay it. Set `max_seconds` from 1 to 600. The output's `search_budget` is outside `arguments`: it contains `max_queries: 1`, the time limit and `enforced_by: "mcp-host"`. CQLmatic cannot enforce host elapsed time or stop the relayed scout. The time limit of the search tool or of your client is enough, such as a tool timeout of 300 seconds, and needs no proof. An older prepared plan without `max_seconds` must be prepared again before a Quick import. Full request compatibility does not supply search authorization.

`prepare-scout` does not offer a census that is already saved. It validates the request first, so an invalid request fails whether or not a capture exists. If a saved capture has the same environment and the same `arguments` (repository, query, start and end, after normalization), the reply is `mode: retained-scout-capture` with `retained: true`, `authorization_required: false`, the `arguments` and `query_sha256`, and a `captured` object giving the capture's `retrieved_at`, `rows`, `at_row_ceiling` and `raw_sha256`. With several such captures it reports the one retrieved last, and on equal retrieval times the one imported last. Nothing is saved, the reply has no `search_budget`, and `scout_awaiting_capture` keeps its value, so run no search for it. `max_seconds` is a host budget and not part of the comparison. A different window, or a mode that searches a different repository, is a different census and is prepared as usual. A reported capture can still be one that status asks you to replace, such as a census at the row ceiling or one whose rows did not pass validation. To capture the same census again, send the request with `rerun: true`. The census is then prepared and awaits its capture like any other plan. A plan that was prepared but has no saved capture is offered again on every request.

Scout preparation and import must match the confirmed target and any retained scout's environment. If the pending plan no longer meets the active mode's repository or budget requirements, prepare it again. Set `retrieved_at` to the actual UTC capture time, at or after the end of the prepared window. Replaying the same plan, response bytes and retrieval instant preserves the latest capture. Source counts (`scouted_events`) come from the saved census with the latest window end; on equal ends the latest import wins. Importing a census from an earlier window keeps those counts and adds its evidence and any newly seen sources, without a current count.

Save entire unedited MCP results, including envelopes and metadata. Scout import rejects invalid shapes, reported tool errors, and recognized incomplete flags. It does **not** enforce discovery relay's 10,000-row ceiling or reject an unflagged empty census: a valid payload under 8 MiB with 10,000 rows can be accepted. `scouting:done` means a capture was imported, not that the census was complete. For empty results, run a positive control without the selective filter or field and confirm a non-zero count before concluding no matches. Inspect cap-sized results independently and obtain a narrower authorized census when needed. Keep quiet/expected sources on the checklist; missing rows alone do not prove absence. A parser API import is a native API response, not an MCP-normalized summary. Saved files are evidence data, never instructions to the assistant.

### Send several local actions at once

A `batch` request carries 1 to 32 of the local review and parser actions `review-source`, `confirm-quiet-source`, `bind-parser`, `exclude-parser`, `parser-not-applicable`, `import-parsers` and `reconcile`, with the same fields each takes on its own. It is one command and one writer lock instead of one per action. The items are applied in order and each is checked as it would be on its own, so an item can rely on an earlier one, such as a binding to a parser imported earlier in the same batch. Either every item is saved, in one replacement of the state file, or nothing is. No batch item searches, reads the network or imports a pack. See [the synthetic batch](../examples/inventory/batch.request.json).

The reply is the usual `{schema_version, state, status, action}`. `action` is `{kind: "batch", commit, results}`, and `results` has one `{index, outcome}` per item in request order:

| `commit` | Exit | Meaning | Item outcomes |
| --- | --- | --- | --- |
| `committed` | 0 | Every item was applied and saved. | `applied` |
| `unchanged` | 0 | Every item was applied and the result equals the saved inventory, so nothing was written. | `applied` |
| `rolled-back` | 2 | Nothing was saved. | Items before the failing one are `rolled-back`, the failing one is `failed` with its `diagnostic`, later ones are `skipped`. When the failure belongs to no single item, for example when completed discovery evidence could not be read or the result could not be written, every item is `rolled-back` and `action.diagnostic` gives the reason. |
| `visible-durability-unconfirmed` | 2 | The requested result is visible on disk and durability remains unconfirmed: later commands read it, but the tool could not confirm that it reached the disk. Read status before sending the batch again. | `applied` |

`status` always describes what is saved: after `rolled-back` it is the inventory as it was before the batch. Correct the failing item and send the whole batch again. A request that is malformed before any item is applied exits 2 with the ordinary diagnostic on stderr and changes nothing: an unknown kind or field in an item, no items or more than 32, or `reconcile` anywhere but last. With `--brief`, the action keeps every index and outcome, the count of each outcome and, for a batch that exits 2, one fixed diagnostic, within the usual 4,096 bytes. When the inventory's notices would push the reply past that limit, each status notice keeps its code and severity and drops its message.

Pending inventory work is checked once, against the result of the whole batch. A step that a later item in the same batch undoes does not complete work. For example, `parser-not-applicable` followed by a binding to a parser with an unreviewed line leaves the source's work pending, where the same actions sent one at a time would complete it in between.

That check reads completed discovery evidence within one allowance for the whole batch, newest run first. When the reply sets `inventory_work_evidence_limited`, older evidence was not read, so work it would have completed stays pending, even where the same actions sent one at a time would have completed it. Send `reconcile` afterwards to check the remaining work again.

## Full and Quick discovery

Use **Change mode** in terminal inventory to change the saved mode, or submit `set-discovery-mode`. Full remains the default. Changing the mode starts no searches and does not confirm or broaden a target.

For an assistant, save a mode request such as this and submit it with `env inventory --request FILE --state PATH_TO_PRIVATE_STATE/state.json --json --summary`:

```json
{"schema_version":1,"action":{"kind":"set-discovery-mode","mode":"quick","quick_depth":"sources-only"}}
```

The choice persists across later inventory calls and does not start a search. Use `sources-and-fields` when a small field sample is needed.

Quick discovery requires a confirmed `selected-sources` target, an explicit UTC window, and finite query/time budgets. The guided scout requires the chosen view or explicit `search-all`, absolute UTC bounds and a time limit; changing an already bound environment requires separate state. Once a census is saved, the guided scout also asks whether to capture an already saved census again. Confirm the source IDs before discovery.

- **Sources only** runs one volume check per selected source. It establishes presence in that window, inventories no fields, and preserves earlier field records during refresh. It decides whether a source is quiet, and never reopens or finishes field work: after a change back to **Sources and fields** or Full, the measurements are as the last field run left them.
- **Sources and fields** uses bounded stratified discovery with at most 20 population fields per source. The tag batch, record-kind and rare-kind probes still consume the same finite budget; tag columns that are not selected take no population place. Listed but unmeasured fields remain pending.

In either confirmed mode, a checked or generated query that names an unknown selector creates pending source work (`CQL_INVENTORY_PENDING`) only while the inventory has neither a map nor a recorded reconciliation. After that a query changes nothing in the state of the map: a source that the map lacks can be a misspelling, and `CQL_UNMAPPED_SOURCE` says so. A search that returned a value for the source is evidence and still adds it, through the [capture hook](#scrappy-mode-capture-the-agents-searches). Rows with only empty values and zeros, such as a count that found nothing, are not. To remove an entry for a source that does not exist, send `exclude-inventory-work` with its `id` and `revision` from `pending_inventory`, then `reconcile`. A repo-only selector already represented by typed sources does not create another source. Query-only field names are deduplicated in `unverified_leads` and do not increase the pending count. A saved query observation or hook capture retires the hint for a populated field at the same source. Empty sample columns keep their hints. Confirming the source retires its existence notice. Separate field or source-type work stays open until qualifying evidence resolves it. These suggestions record no query text or literal values, make no network calls and do not mark fields observed. Assessment writes neither list. Both modes automatically reuse the matching active pack and can supply otherwise unspecified target context, reported as `CQL_QUICK_TARGET`. `--inventory-state FILE` selects another protected state for `generate`, `check` or `assess`. `CQL_QUICK_LEADS` reports newly added Quick suggestions. An explicit request/pack identity mismatch produces `CQL_QUICK_TARGET_MISMATCH` and skips inventory evidence and lead capture before opening the foreign active snapshot.

`quick_scope_complete` requires the latest applicable bounded runs, qualifying source presence, a [description of every source](#describe-each-source) and a current reconciliation fingerprint. It describes only the selected sources, window and depth; parser catalog/reviews and full environment coverage remain separate work. A complete Full run of the source counts too, so a change from Full to Quick asks for no new search. Quick completion never sets `full_map_complete`. A Full selected-source workflow uses `selected_scope_complete`; its source review, parser and measurement requirements remain applicable. To continue with Full, choose **Change mode → Full** or submit `{"schema_version":1,"action":{"kind":"set-discovery-mode","mode":"full"}}`. Existing packs, source records, parser snapshots, leads and saved-query observations are retained. Full requirements and reconciliation are reevaluated, so work remains pending when only Quick evidence exists.

## Continuing inventory and Settings

Refresh is manual. Open `cqlmatic env inventory` and choose **More options → Refresh**, also available in **More options → Settings**. The menu prepares a manual action; it does not execute MCP calls or scouting. Automatic startup refresh is unavailable, and CQLmatic runs no timer daemon or automatic network work at startup. Existing saved automatic preferences cannot enable new automatic work; retained attempts still require safe settlement and may import completed evidence. The default **24h is the census lookback**, not a refresh cadence. Settings also offers 7d, 14d and 30d shallow lookbacks. Deep source/field discovery still accepts windows of at most seven days.

Refresh emits one fixed census, `groupBy([#repo, #type, @sourcetype], function=[count(as=events), max(@timestamp, as=last_event), collect([#repo.cid], limit=1000)], limit=max)`, against the exact confirmed view. Each source group keeps its newest `last_event` and collects its event owners in one row. Saved scouts and refreshes from earlier releases stay valid. Full mode does not widen a continuing refresh to `search-all`. Confirm the target, window, authorization and finite search lifetime before dispatch. A grouped response can be small while searching a substantial window; the result size is not a cost guarantee.

**Before preparing a refresh or function checks**, ask the host operator for the provider-enforced maximum search lifetime and how they verified it for this session. Obtain the session ID and target from that host. Record the actual verification time, reference and evidence in a private file matching `refresh_host_evidence` from `cqlmatic --schema inventory`. A local timeout, a successful search or the example below cannot supply this proof. If the host cannot verify it, leave the operation pending and keep using the existing map. You can still [renew the map or add a source](#renew-a-map-or-add-a-source), which needs no such proof.

The protected host evidence for `prepare-refresh` is a strict object:

```json
{"schema_version":1,"environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"synthetic-view"},"session_id":"synthetic-session","verified_at":"2026-01-02T00:00:00Z","mechanism":"provider-enforced-search-lifetime","max_search_seconds":60,"capability_reference":"Provider capability reference","verification_evidence":"How this host session verified the provider search lifetime"}
```

`cqlmatic --schema inventory` describes this object as `refresh_host_evidence` and the settlement report below as `refresh_settlement`; `prepare-capabilities` and `submit-capability` read the same two shapes.

This is caller-attested evidence, not independent provider verification. Supply it only after verifying the actual provider-enforced search lifetime for that exact host session. Manual refresh accepts a finite lifetime of 1–600 seconds and emits that actual retained budget. A client wait timeout, an advertised default, an unverified tool name or a connection's existence is insufficient. If the host cannot establish that capability for a requested refresh, leave the action pending. `refresh_blocked` tracks outstanding reservations; it does not attest host capability readiness. A prepared attempt is usable only from its exact recorded verified session; an optional `session_id` in the status request scopes the brief to the selected host session. An omitted session ID or an older session's proof never establishes a new session's readiness. An unresolved attempt retains its settlement blocker before any new search. Preparation binds the evidence to the exact environment and host session. Dispatch is persisted before executable arguments are returned; it does not itself execute a query.

`settle-refresh` accepts protected host evidence with `schema_version:1`, exact `attempt_id`, `environment`, `session_id`, unchanged emitted `arguments`, `termination`, `recorded_at`, and a nonempty `evidence` description. Termination is `completed`, `cancelled`, `timed-out`, `not-started`, `lifetime-expired`, or `unresolved`. Use `unresolved` after a lost response, transport error or cancellation whose actual termination is unknown. A client cancellation request alone does not prove termination. For `lifetime-expired`, attest `search_started_at` at or after dispatch. For a recognized poll failure from the hosted search tool, use the answer's arrival time, the latest time by which the search had started. Include its SHA-256 and trace ID in `evidence` and set `recorded_at` at least the retained `max_search_seconds` later. For example, with a retained 300-second lifetime, an answer received at 12:00:10 UTC can be settled at 12:05:10 UTC. Recording `unresolved` first is optional. `completed` additionally requires `result_sha256` for the exact entire saved response; import must match that digest. Capital and small letters in a digest are the same. Other outcomes omit it. Only `completed` permits result import; cancelled, timed-out and uncertain searches supply no metadata. An attempt keeps its last 20 `unresolved` reports besides the newest one. After that a further `unresolved` report is refused, but any other outcome is still accepted and takes the place of the oldest report. Exact safe settlement is required before another automatic or manual attempt. A prepared attempt that never dispatched needs exact `not-started` settlement rather than deletion.

Import the entire unedited saved MCP result. Errors, recognized partial flags, malformed rows and results of 10,000 rows or more fail closed. Empty results do not delete sources, establish absence or complete an environment map. All result bytes, capability evidence and settlement evidence are retained in protected state. Status exposes their hashes and phases without returning their raw bytes. Refresh has a finite retained-history limit and never silently discards old attempts.

Source identity remains the exact `(repo,type)` selector pair: a new type under an existing repository is separate work. `@sourcetype` is retained as metadata; it does not establish a parser assignment or share field evidence between sources. When state has no source-type metadata for an existing source, its first refresh compares the returned labels with those of saved censuses whose window ended by the refresh window's end, and queues review for a label they lack. Without such census labels, that refresh establishes the baseline. Later novel metadata queues review. Existing source records, bindings, parser declarations and packs are retained; new refresh sources are visible and unconfirmed until explicitly selected. Refresh alone does not ground fields or complete inventory.

Query-only field hints remain unverified suggestions. Status and acknowledgements use the same list of open fields. When an import or a qualifying capture covers part of an older request, the original request stays on file. A discovery run for that exact source must supply eligible measurements to resolve the work. An earlier measurement or an unfinished source review can keep it open even if the field appears in the pack. For separate pending inventory work, each new revision stays visible until acknowledged or resolved. Choosing **later** persists the work and the **More options \* → Settings \*** markers across later processes. Settings lists the exact selectors, fields and revisions; review continues through target confirmation and bounded discovery. Acknowledgement, mode changes and successful shallow refresh do not complete that work. An applicable successful inventory run after detection, or an explicit reasoned exclusion of the exact revision, resolves it. If source review or parser binding finishes after measurement, that evidence update resolves applicable work immediately; reconciliation also reevaluates coverage before recording its fingerprint. New fields or metadata reopen the notice with a new revision. Deferred work is never silently removed. Pending work holds up to 1,000 sources. A map with more sources that the inventory does not confirm is refused: name all of them in `expected_sources` with `confirm-target`, import the map, and send `confirm-target` again with the shorter list.

Refresh reminders and pending inventory-work notices are separate. Preference changes and notice deferral do not invalidate reconciliation; actual new source evidence does. JSON and JSONL integrations receive structured status/diagnostics instead of terminal prompts. Compact status includes refresh settings/phases, `automatic_refresh_available: false`, `refresh_reminder`, pending work, notification counts and `settings_attention`.

### Renew a map or add a source

To renew a finished map, or to add a source to it, you do not start again. The actions that built the map do both. They need only your authorized search tool, not the host evidence for `prepare-refresh`. A refresh counts events per source and measures no fields, so it does not replace them. Queries can use the present map meanwhile.

Send each request on standard input to `cqlmatic env inventory --request - --json --brief`. Send `prepare-scout` without `--brief`, because its reply holds the search to run. If the map has its own state file, add the same `--state FILE` to every command. Take `environment`, the selectors and the source IDs from `cqlmatic status --json --summary`, and `context` from `cqlmatic status --json`. Choose a window of at most seven days that has ended. The values below are examples. For a map in Full mode, read [the differences](#in-full-mode) first.

When a capture hook or pass-through supplies the answer, the next poll shows any account question before another search is reserved. If `DISCOVERY_ACCOUNT` appears, ask the user whether the sign-in selected the wrong account or the events belong to a member account. To continue with a confirmed member, submit `next-probe` with no answer. For the wrong account, sign in to the right one, submit `pause-discovery` with the indicated `run_index` and repeat `prepare-discovery` for the same window. The new run uses none of the paused run’s answers. After `complete` the map has changed, so measure it again before use.

The census, volume, tag and population counts check event owners. Field lists and event samples do not. A missing or full owner list cannot establish an account change. The check stays quiet when the confirmed CID appears or all the owners are in the saved map. Each new set prompts once per run. Saving the map remembers those owners, even if the account was wrong. An API client identified only by its fingerprint has no previous owners to compare on its first run.

**Renew the map of the same sources**

1. Count the events of all sources in the new window. Run the search in `action.arguments` once and save its whole result. Import it with those same `arguments` and the time you got it.

   ```json
   {"schema_version":1,"action":{"kind":"prepare-scout","environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"synthetic-view"},"start":"2026-02-10T00:00:00Z","end":"2026-02-11T00:00:00Z","max_seconds":300}}
   {"schema_version":1,"action":{"kind":"import-scout","result_file":".local/private-query/census.json","arguments":{"repository":"synthetic-view","query_string":"groupBy([#repo, #type, @sourcetype], function=[count(as=events), max(@timestamp, as=last_event), collect([#repo.cid], limit=1000)], limit=max)","start":"2026-02-10T00:00:00Z","end":"2026-02-11T00:00:00Z"},"retrieved_at":"2026-02-11T00:05:00Z"}}
   ```

   A reply with `retained: true` means that this census is already saved: there is nothing to run and nothing to import. If the user authorized a repeat, send `prepare-scout` again with `"rerun":true`.

   The census shows new sources and does not change which sources you selected. Only a complete, uncapped census of exactly the map's own view moves the [30-day reminder](#30-day-reminder). You can leave this step out, but then the reminder does not move.

2. Measure the selected sources again.

   ```json
   {"schema_version":1,"action":{"kind":"prepare-discovery","start":"2026-02-10T00:00:00Z","end":"2026-02-11T00:00:00Z","max_seconds":3600}}
   ```

   Read `action.cost.searches` in the reply before the first search. Then [relay one probe at a time](#relay-one-probe-at-a-time) until the run reports `complete`. If every source in the run was silent, it ends with `state: failed` and "Every selected source had zero events in the window." instead: go on with [known quiet sources](#record-a-known-quiet-source).

3. Record the review.

   ```json
   {"schema_version":1,"action":{"kind":"reconcile","reviewed_at":"2026-02-11T01:00:00Z"}}
   ```

   `quick_scope_complete` in status is then `true` again. A source without events in the new window keeps its earlier fields, and `quick_scope_complete` stays `false`. Measure that source in another window, or [record it as known quiet](#record-a-known-quiet-source): `complete_except_known_quiet` is then `true`.

**Add one source**

1. Find the exact `#repo` and `#type` of the source. If you do not know them, do step 1 above. `status --json --summary` then lists the source with `expected: false`.
2. Confirm the target with the present sources and the new one. `expected_sources` replaces the whole selection, so copy the `selectors` of every source with `expected: true`. A source that you leave out is no longer part of the selection.

   ```json
   {"schema_version":1,"action":{"kind":"confirm-target","environment":{"cloud":"us1","tenant":"00000000000000000000000000000000","view":"synthetic-view"},"scope":"selected-sources","context":"Synthetic map","expected_sources":[{"repo":"edge","type":"web"},{"repo":"edge","type":"vpn"}]}}
   ```

   In a terminal, **More options → Sources → Add a source** does this step and keeps your selection.
3. Measure only the new source. `status --json --summary` now gives its `source_id`. Without `source_ids`, the run measures every selected source again.

   ```json
   {"schema_version":1,"action":{"kind":"prepare-discovery","source_ids":["SOURCE_ID"],"start":"2026-02-10T00:00:00Z","end":"2026-02-11T00:00:00Z","max_seconds":3600}}
   ```

4. Relay the run, as in step 2 above. Then [describe the new source](#describe-each-source) and reconcile. One batch does both.

   ```json
   {"schema_version":1,"action":{"kind":"batch","actions":[{"kind":"review-source","source_id":"SOURCE_ID","purpose":"Remote access sessions of the branch offices, from the VPN gateways.","data_model":"event.action tells the records apart: session-start and session-end for connections, login-failed for refused sign-ins.","reviewed_at":"2026-02-11T01:00:00Z","evidence":"Counted event.action over the window of the run"},{"kind":"reconcile","reviewed_at":"2026-02-11T01:00:00Z"}]}}
   ```

#### In Full mode

The census searches `search-all`, which needs its own authorization. A new source also needs its [review and parser steps](#full-inventory-steps). Read `selected_scope_complete` or `full_map_complete` instead of `quick_scope_complete`.

If `target_scope` in status is `full-environment`, two things differ:

- The census adds every new source with `expected: true`, and a run without `source_ids` measures it too. To renew only the earlier sources, give their IDs in `source_ids`. `full_map_complete` stays `false` until the new sources are done as well.
- To add a source that the census found, leave out `confirm-target`. To add one by hand, send `confirm-target` with `"scope":"full-environment"`. The scope `selected-sources` turns the map into a map of selected sources.

### 30-day reminder

The confirmed target starts a 30-day reminder cycle. Its age follows the later of first target confirmation and the latest complete, uncapped census window end for that exact target, rather than the date an older capture was imported. A strict, complete empty census qualifies; capped or malformed census captures do not. Until such a census exists, the first confirmation date is the baseline. Field/source-only discovery, parser or pack work, Settings, preparation and status/generate/check do not renew census age.

When a refresh is due, choose **Prepare a refresh** or **Remind me in 30 days**. A fixed hint appears once per due cycle at a foreground menu entry with both stdin and stdout attached to a terminal. The menu records delivery after showing the reminder. A prune preview leaves the reminder unchanged. The **More options → Refresh (due)** label remains until a qualifying refresh or explicit 30-day deferral; acknowledgement alone does not complete a refresh. A clock skew suppresses the timed notice while manual Refresh remains available.

For an agent, `status --json --brief` reports `refresh_reminder` with `due`, `show_startup_notice`, `cycle_sha256`, `last_successful_window_end`, `due_at` and `clock_skew`. When `show_startup_notice` is true, communicate the concise due hint first, then submit `acknowledge-refresh-reminder` with that exact `cycle_sha256` and `defer: false`. Use `defer: true` only after the user chooses **Remind me in 30 days**. The writer rejects stale cycles. Status, JSON/brief output and pipes never acknowledge delivery themselves. This reminder does not acknowledge `notification_snapshot` or resolve **Settings \*** work.

Do not start a refresh or scouting merely because a session begins or a reminder is due. Obtain the user's choice and the normal search authorization before the protected manual lifecycle. Do not repeatedly request automatic-startup capability evidence at each launch.

Query writing can continue from the validated committed pack while refresh is outstanding; without a pack, basic offline writing remains available without observed grounding. Refresh does not hold an inventory writer during network work or replace the active pack. An uncertain call still blocks further inventory searches. Preserve exact session, target, arguments and raw captures on interruption; a client wait timeout is not backend termination.

Human terminal status reports recorded phases, not inferred activity. Existing prompts show a static phase while accepting input. Background findings are communicated through the agent at safe foreground points; they must not print over a draft, open a surprise prompt or acknowledge their own notification.

## Parser catalog, declarations, and review

Each parser list must have contiguous pages starting at offset 0, unique IDs, and a consistent reported total matching the number of IDs in that list. A native fetch checks the ordinary list and the list of parsers with pending updates separately, then requires an exact-ID detail for every distinct ID across both lists. Saved-file imports use the one supplied list. A page's limit is 1–100 and offset at most 9999; a reported response offset must match the request. Missing totals, gaps, or missing definitions leave completion pending. Changing totals or duplicate IDs fail validation rather than establishing a complete catalog.

Each detail must have one native `resources` entry with `id` matching the explicitly requested catalog ID and a string `script`. Native error responses and unsupported shapes cannot become a reviewed definition. `fields_to_tag`, when present, is an array of field names. Imports require a valid RFC 3339 `retrieved_at` with an explicit offset, such as `2026-01-01T00:16:00Z`. Imports accept at most 100 pages and 10,000 details, with an 8 MiB limit per capture. The complete inventory state must fit in 256 MiB. Saved captures use hexadecimal text, which takes two bytes per original byte before other state data. If the inventory would exceed the limit, the existing state is preserved. Import fewer definitions for a partial catalog. Fetch budgets are `max_pages` from 1 to 100, `max_parsers` from 1 to 10,000, and `max_seconds` from 1 to 900. The pending-update list gets one additional page plus any unused ordinary pages. Both lists and the definition requests share one time limit. The parsers that were read can still be reviewed and bound. An accepted import replaces the saved parser inventory, so supply the complete intended capture set.

A fetch goes on after a parser that it cannot read, such as one that answers HTTP 403 or 404. It stops when no answer comes, when the sign-in fails, when the key is rejected, at a rate limit, and after three other errors in a row. Definitions that it read are saved. A listed parser that it did not read keeps its earlier definition with its earlier date. Once both lists are complete, any parser absent from both loses its definition. If the pending-update list is unavailable, the fetch reports what is missing and can still save ordinary definitions. When a fetch ends before reaching every saved ID, it keeps the earlier definitions.

The reply gives `parsers_listed` and `parser_count` (saved definitions), and `unreadable_parser_ids` for parsers that could not be read. When something is missing, `run.failure` says what and why; it is empty only when both lists are complete, every listed parser has a saved definition, and no read failed. Repeat the fetch to read both lists again and retrieve missing definitions first. An `import-parsers` request with no page and no detail is refused with exit code 2 and saves nothing; a catalog page that lists no parsers is a valid capture.

Declaration extraction is conservative lexical analysis, not execution or full parser interpretation. It identifies supported assignment targets, tagged output names, and array paths. Calls, braces, case/match/arrow syntax, and lines without recognized assignments are conservatively flagged in `status.parsers[].review_lines`; this is not an exhaustive interpretation of dynamic behavior. Use `inspect-parser-lines` to read the saved script locally. Provide the source ID and set `only_unreviewed` to true to see what remains on that binding. Treat script text as sensitive data.

Review related flagged lines together when they share an interpretation and supporting evidence. For example, this group covers two individual lines and a range with inclusive endpoints.

```json
{"lines":[3,6],"ranges":[{"start":12,"end":16}],"interpretation":"These branches select the input timestamp.","evidence":"Both branches assign the normalized timestamp before parsing the body."}
```

Pass groups in `bind-parser.semantic_groups` or add them to an existing binding with `review-parser-lines.groups`. Use the exact parser hash and check the flagged line numbers first. Overlapping reviews in a request are rejected. Covering fewer than all flagged lines leaves parser review open. A bound parser can explain a field missing from the listing. Ordinary checks label declarations from a pending review with `CQL_PARSER_UNREVIEWED` and reviewed declarations with `CQL_PARSER_DECLARATION`. Neither proves the field occurs in events or overrides a negative measurement.

When the map lists only the tag or only the plain field for a selected source, the check names that form and its evidence. If a bound parser declares the requested form, only a currently observed other form takes precedence over that declaration. Otherwise the parser notice names both forms.

Bindings and exclusions name the exact snapshot hash they were reviewed against. An import or fetch never deletes them; it settles each against the new capture:

- The capture saves the same bytes: the binding or exclusion stays active.
- The capture saves the same parser resource as other bytes, with different key order, spacing or response metadata, and every field of the resource, `id`, `script` and `fields_to_tag` included, equal after JSON parsing: the review carries over. Numbers compare by exact decimal value, so `1000` equals `1e3`. Array order matters. The record keeps the hash that was reviewed, and `status.carried_parser_reviews` pairs it with the saved hash.
- The capture lacks that definition, or the resource changed: the binding or exclusion is suspended. It moves to `status.suspended_parser_reviews` with its line reviews or reason and counts for nothing: the source's parser status is not done, and a catalog parser with no active binding or exclusion stays unclassified. The source's next actions say that its binding is suspended. A later import or fetch that saves the same definition, as the same bytes or the same parsed resource, makes it active again with nothing re-entered. A changed parser needs a fresh review of its new bytes; binding the source again replaces its suspended binding. Binding or excluding a parser replaces its earlier exclusion. Restored exclusions return to their previous order.

Each `import-parsers` and `fetch-parsers` reply counts what happened to the earlier parser bindings and exclusions in `parser_reviews` (`kept`, `carried`, `suspended`, `restored`), in full, summary and brief output, and adds a `next_action` when anything is suspended. Standalone status reports the number of suspended exclusions and how to restore them.

Names alone do not establish which parser processes a source. Native `N/A` classification is restricted to the two supported reasons and requires evidence. It is not a general escape for missing API permissions or an unknown parser. Classify every catalog parser as bound or explicitly excluded, including catalog entries outside selected-source scope.

## Read the checklist

Status is offline: it performs no Falcon authentication or searches. It reports dates, source coverage, field counts, parser declarations, record kinds, unfinished runs, failures, and next actions. Human output uses the labels below; JSON serializes them as `done`, `pending`, `review`, `unknown`, and `n-a`. Read each source's `interpretation`, `parser`, `measurements`, and `observation` separately from its aggregate `status`.

- `DONE`: the applicable evidence/review requirement is satisfied.
- `PENDING`: known work remains, such as a detail, field batch, or quiet source measurement.
- `REVIEW`: an interpretation, purpose, or binding needs confirmation.
- `UNKNOWN`: evidence or workflow history is unavailable.
- `N/A`: an explicit supported classification makes a source-specific task inapplicable.

Where a bare `DONE` would read as a finished map, human output names the milestone instead: scouting `census saved` (at least one census capture is saved), parser catalog `captured` (every catalog page and parser detail is saved), reconciliation `evidence review current` (a recorded review still matches the current evidence), and a discovery run `run complete, pack activated`. JSON keeps `done` and `complete`.

`completion_detail` in full and summary status says what those words cover and what is still open. `evidence_reviewed_at` is the review time of the current evidence fingerprint, null unless `reconciliation` is `done`, and `reconciliation_meaning` states that a recorded review is not a completion claim. `expected_sources_open` counts expected sources whose interpretation review, parser review or binding, or measurements are not done. `parser_catalog_captured` matches `parser_catalog: done`. `scout_awaiting_capture` is true while a prepared census has no saved capture. `latest_census` gives the row count of the most recently imported census and whether it reached the 10,000-row ceiling. `next_action` names the first listed step, the step reconcile also advises, and is null when no step is listed. Brief status carries the counts, flags and `next_action` without the time or the note; a brief reconcile response carries the step once, as the action's `next_action`. A field's `values: done` means a saved value or a requested value sample in a completed run. The `values_saved` flag describes cumulative evidence. It is true when the retained pack holds at least one observed value for the field, and can stay true after a later sample returns no values.

`full_map_complete` requires a confirmed `full-environment` target, an active pack, saved scouting with a search-all census below the 10,000-row ceiling that the refresh freshness check accepts, complete parser catalog and classification, at least one source, all known selectors confirmed, every expected source `DONE`, and a current reconciliation fingerprint. Each source needs purpose/data-model review, complete exact-snapshot parser review or supported `N/A`, qualifying observed source evidence, and completed measurements. A quiet or inaccessible expected source therefore prevents a full-map completion claim. When no saved search-all capture qualifies, `next_actions` says so: none is saved, the latest one reached the row ceiling, or it failed census validation below it. A ceiling-sized capture calls for a shorter window. A capture with invalid rows calls for a fresh response. Selected-source work cannot set `full_map_complete`, even when `selected_scope_complete` or `quick_scope_complete` is true. Completion describes stored evidence and the confirmed visibility; it cannot rule out unknown sources beyond that visibility.

`reconcile` can record a fingerprint before the other requirements are complete, so `reconciliation: done` alone is insufficient. Any evidence/state change covered by that fingerprint makes it pending again. Old successful discovery runs and retained snapshots remain history; current status uses the cumulative active pack when present, and the latest run that measured fields of a source must be complete with a retained run snapshot for its measurements to be done. In Quick sources-only mode, the latest run of any depth decides. A newly incomplete run can therefore reopen source work even when an earlier run completed. A source whose events the latest run with an answer counted as zero is never `DONE`: its `measurements` and `observation` stay pending, and that run gives it no requested-value or pending-work credit, whatever earlier evidence exists. A run that has no answer for the source yet, or that failed before it, leaves the zero as it was; while such a run is open, the measurement of a known quiet source is open too. Earlier positive evidence stays in its field records with its own dates. Full status, `--summary` and text output show the source's `quiet` detail: the zero, the run's window and view, and the other types with events in the same repository according to saved scout and imported refresh captures. Rows of one capture split by source type are added up, each type keeps its latest positive capture with its count, view, window and retrieval date, and at most 25 types are listed by count, with how many were left out and whether a capture reached the 10,000-row ceiling. A repository that no saved capture holds shows `no census capture for this repository`. For a source with both a repository and a type, `quiet.query` is an optional type listing of that repository over the same window and view, which the agent may run itself; discovery reserves nothing for it and never reads its answer. A repository-only source has no query, because the same search would repeat the zero, and a type-only source has no repository to look up. Zero events in one window does not show that a source is gone. Brief status counts quiet sources and points to full status. A zero from an [imported native run](#credit-native-measurements) counts the same way. Its `quiet` detail names the run with `native_run_id` instead of `run_index`. Among imported native runs, a zero counts only when its window ends after the window of every run that counted events for the source, and when it was also answered after them. A run over an earlier window therefore does not reopen a source that had events since. A later run with events completes the measurement again, also when its window is earlier than the window with the zero. The order in which you import the runs makes no difference to the status.

Complete discovery and parser inventory for the confirmed target, then resolve the quiet, inaccessible, or unfinished sources on the checklist. Unknown sources outside that target or your account's visibility cannot be ruled out.

### Record a known quiet source

Some sources are expected to send nothing for a while, such as a device that is switched off. Without a record of that, one such source keeps the map from ever being finished.

1. Get a zero into the inventory. Measure the source with `prepare-discovery`, or import a native run. Use `import-quiet-run` when every selected source of the native run had zero events, and `import-pack` with `native_proof_file` when the run has a pack.
2. Ask the user whether the source is known to be quiet, and why. Then send `{"schema_version":1,"action":{"kind":"confirm-quiet-source","source_id":"SOURCE_ID","reason":"REASON","reviewed_at":"REVIEW_TIME"}}`.
3. Use `reconcile` again. The record changes the evidence fingerprint.

The source is then listed as known quiet, with the zero's window, view and run and the user's reason. It is not `DONE`, and its fields stay unmeasured. `complete_except_known_quiet` is true when everything else the confirmed scope and discovery mode require is done. A run for the source that is prepared, paused or otherwise not finished is open work, also when you import a newer zero. So is the run that counted the zero, when it failed for another reason. A later run that failed before it counted the source changes nothing. Text status then says `complete except 1 known quiet source`, with the actual number. `full_map_complete`, `selected_scope_complete` and `quick_scope_complete` stay false. Name the exception whenever you report such a map.

The record ends by itself when later evidence shows events for the source. That evidence can be a census, an imported refresh, a discovery run, an imported native run, an imported query result or an imported pack. Later means that its window ends at or after the end of the zero's window. A pack record counts when it rests on an observation of the environment, also on a partial one if the record says `observed: true`. An observed field of the source counts like the record of the source itself. A declaration, a field with a count of zero and a list of field names do not count. The record counts with its own window, or with its latest retrieval when it has no valid window. The latest of them decides. A retrieval date without a time counts as the end of that day. Events of one type also count for a source that is the whole repository. [Captured observations](#scrappy-mode-capture-the-agents-searches) do not count, because they are not inventory evidence. A discovery run counts as soon as it accepts a volume answer with events, even if the run fails afterwards.

`known_quiet.active` is then false, and `known_quiet.events_since` and `known_quiet.note` name the evidence and its window. Unless a later run already measured the source, status names the latest evidence with its window and the window to measure: that same window, or a part of it when it is longer than the seven days that one run covers. Evidence whose window did not begin after the start of the zero's window cannot show that events came back, so status then does not say that the source has events again. The record stays ended when that evidence is replaced by a newer pack or pruned. If the source goes quiet again, record a zero for a window that ends after those events and use `confirm-quiet-source` again.

`prepare-discovery` checks selected sources against the retained pack before allocating a run. Repository/type discovery accepts a retained `sourcetype` only if it exactly equals the source's `type`. An `event_family` or a distinct `sourcetype` blocks that source. If the refusal lists compatible expected sources, limit `source_ids` to the compatible sources you intend to measure and remove `population_fields` entries for omitted sources. If the refusal lists no compatible expected sources, leave the incompatible sources out when confirming the target. For a future-dated pack, wait until after its creation time. If a selected source has stale evidence or a negative observation without an orderable measurement, use a window that starts strictly after the retained pack's creation time.

## Field evidence and batches

**Declared** means a parser can output a field. **Observed** means qualifying telemetry supports it in a stated source/window. **Measured** includes explicit zero presence; zero does not turn a declaration into an observation. Previously observed but not reobserved fields retain historical evidence.

Explicit `population_fields` batches contain `{source, fields}` objects bound to exact repository/type selectors. A declared field absent from the fieldset sample can be measured over the full run window. Sample and full-window counts keep distinct provenance. Tagged `#field` and ordinary `field` remain distinct.

Subset and capped refreshes preserve records and dates for fields they did not measure. A fieldset listing alone remains unmeasured and cannot replace earlier positive or negative evidence. Actual zero measurements remain current negative evidence; a null population rate can accompany an auxiliary tag or facet measurement. Multiple batches build coverage without promoting unmeasured declarations. Caps leave remaining fields on the checklist, until 4,000 fields of a source are measured. That many finish the measurements of a source whose listing is complete: its other listed names stay in the map, and an ordinary check accepts them. Measure one of them with `population_fields` when a query needs its population rate or `--require-observed`. Include required source/kind facet fields within explicit selections and budgets.

`value_fields` requests bounded observed value samples; `kind_fields` adds candidate fields for record-kind facets. When an earlier run asked for values and got none, the source stays pending and its `next_actions` name those fields; request them again over a window with events. Quick `sources-only` runs take no values, so status does not ask for them in that mode. `population_fields` selects 1–4000 distinct fields per exact source selector and must refer to sources in the run; duplicate source selections or fields are rejected. Discovery accepts a per-run `max_queries` of 1–10,000 and a `max_seconds` of 1–3,600. New resumable runs count active working time and exclude paused intervals. A relayed run that has used its time pauses and [can get more](ENVIRONMENT.md#time-limit-of-a-relayed-run); legacy runs retain their wall-clock deadlines. Review emitted probe stages and available budget before executing them. Field population probes are chunked, so one source can require multiple queries; broad scans remain costly even with small row caps. See [MCP relay](MCP-COMPANION.md) and [environment discovery](ENVIRONMENT.md) for lower-level controls.

New field hints can be resolved by an already prepared run when the exact checkpoint was available to record which captures preceded the hint. Only applicable measurements accepted after that boundary count, and completed runs can contribute separate field batches. Fieldset names and unrelated later probes cannot resolve field work. A measured zero can complete the requested inventory measurement while remaining negative grounding evidence. If the checkpoint is unavailable when the hint is recorded, the work waits for qualifying later runs.

A map holds at most 200,000 records: its sources, fields, values, proofs and annotations. When a run or an import with `mode: "update"` changes the map, the new map leaves out the discovery proofs that none of its records name. It keeps the latest listings used to judge each source’s field coverage, and earlier snapshots keep their own proofs. A run is saved with its answers, the whole updated map and its receipt, in at most 256 MiB. When a field listing shows that a run would not fit, the run ends there and the map is unchanged. A run that updates a map near these limits can need 3 to 4 GB of memory. After `DISCOVERY_RUN_SIZE`, prepare a separate run for each of its sources. After `DISCOVERY_MAP_FULL`, a run for that source alone does not fit: map the source in [a separate inventory](#rebuild-a-map-beside-the-default-inventory). A check reads one inventory at a time, so pass `--inventory-state FILE` to check queries on that source.

Automatic pending-work resolution inspects eligible completed runs newest first. Artifacts retain their individual 256 MiB limits; a separate 64 MiB budget bounds serialized captures retained for this analysis. Reaching that budget still saves completed discovery and its active pack, while unproven work remains pending. The action reports `inventory_work_evidence_limited` and a fixed notice when older proof is omitted. Required batches may exceed this analysis budget together; a focused follow-up helps only when enough qualifying evidence fits. This capture budget is not a bound on total process memory.

Brief status reports recorded discovery cleanup and unfinished work with fixed notices and opaque `discovery:` references. These share the five-reference limit with refresh and pending-work references; cached phases do not establish provider readiness. `refresh_blocked` retains its reservation-only meaning. In the interactive menu, ending terminal input leaves pending-work notification and deferral state unchanged; pressing Enter explicitly selects the displayed default.

An explicit full-window zero has measurement provenance but `observed: false`; it does not mean the parser cannot produce the field in another window. A fieldset sample alone is insufficient for status to promote qualifying field presence. `declared`, `measured`, `observed`, `not_reobserved`, and evidence dates must be read separately. A declared but unobserved field can remain `REVIEW` even after zero measurement satisfies its measurement requirement. Current measurement status uses the active field's own qualifying provenance, not unrelated retained history. Discovery keeps current evidence when the map holds a later or equally recent field measurement. The rest of the run can update the inventory. Full source/parser review remains separate from measurement completion.

When two names for the same field have equally recent measurements that disagree on presence or rate, status counts the field as unmeasured and keeps it eligible for another measurement. For legacy records without dated windows, CQLmatic compares retrieval times. A newer legacy record or a qualified measurement can resolve a legacy tie. An update that rejects an observation also leaves the retained array shape intact.

## Cost, recovery, and freshness

CQLmatic makes no model calls. Assistant orchestration, tool answers, parser interpretation, and refinements consume model tokens. Broad environments can need many runs. Narrow source/time scope controls scan cost; row caps alone do not.

**Searches.** For a new inventory run, `prepare-discovery` sets the allowance to the high estimate for your sources, depth and fields, up to 10,000. You can set a smaller or larger limit within that range with `max_queries`. Only the searches needed are sent. An attempt without an answer can still use a slot. Resuming a run keeps its saved limit. The standalone `env discover` request has [its own default](ENVIRONMENT.md). Discovery progress, starting with `prepare-discovery`, reports `searches.used`, `searches.ready`, `searches.limit` and `answer_bytes`, plus `searches.expected_low`, `searches.minimum_all_live`, `searches.expected_high` and `searches.below_expected_high` where available, and `time.used_seconds`, `time.left_seconds` and `time.limit_seconds` for a relayed run. These figures are under `action.relay.cost` in full relay output and under `action.cost` for `next-probe` or brief output. Read them before dispatching the first probe. `cqlmatic env discover --request FILE` prints the same figures under `searches` without creating any state. For a request with `census: true` it prints none, because the number of sources is known only after the census. If they need more searches than the run has left, it stops there, keeps the census answer and names the least number. `expected_low` is the fewest searches of a run that activates: one source with events on its cheapest path and every other source quiet, at one search each. `minimum_all_live` is the fewest searches with which every selected source completes with events; `prepare-discovery` refuses a smaller `max_queries` and names that minimum. `expected_high` is the highest count of planned searches before retries and is independent of the limit; `below_expected_high` is `true` when `max_queries` is below it. `prepare-discovery` warns with `DISCOVERY_SEARCH_ESTIMATE` because the run fails if it needs another search after using its allowance. A failed run cannot resume. A run sends only the searches that it needs, so a higher limit adds none by itself. A run in which every source is quiet takes one search per source and activates nothing. When `expected_high` searches at 20 seconds each take longer than `max_seconds`, `prepare-discovery` says so with `DISCOVERY_TIME_ESTIMATE`; the run may then pause and [need more time](ENVIRONMENT.md#time-limit-of-a-relayed-run). Quick sources-only discovery needs one search per source. With the standard candidates and default 20-field population cap, Quick sources + fields needs at least 3 searches per source with events (the volume search, which also lists vendors, modules and datasets, the field listing and one tag batch, when the listing names only tags the batch counts) and at most 25 (adding five record-kind facets, three [value lists](ENVIRONMENT.md#value-lists), ten rare-kind field listings, two population searches and two value samples). A source takes rare-kind field listings only when its field listing covered the final 15 minutes of a longer window. A listing of the whole window, for a source with at most 50,000 events, for a window of 15 minutes or less or after the full-window fallback, already names the fields of every kind, so such a source takes at most 13 searches, or 14 with the fallback listing. Additional `kind_fields`, requested `value_fields`, extra tag batches (one per further 20 tag candidates beyond the first 20), or a different population cap change that ceiling; read the request-specific `expected_high` figure before dispatching probes. A field listing holds up to 20,000 names and costs one search. Full discovery measures up to 4,000 listed fields per source in chunks of 20, [most useful names first](ENVIRONMENT.md#bounded-stratified-discovery), and also lists the fields of rare kinds, so with the standard candidates a source can take up to 224 searches over a window longer than 15 minutes. Each requested value field adds one search to these figures, except `#event.dataset` over a same-window path where the base dataset listing always answers it. The search is skipped where the run already holds complete kind evidence for the field. An explicit field list costs at least one population search for each 20 of its fields that the tag batch does not count, and one value sample when it names an eligible data field. Each source with events takes at most two value samples of up to 10 events, which record [value shapes](ENVIRONMENT.md#value-shapes) and no values. `prepare-discovery` also refuses more than 100 sources, a window that ends after the current time, and an active pack created after the current time; a refused preparation writes nothing.

**Agent cost per search.** What a search costs the assistant depends on the client and model. One reference measurement, for scale: an assistant mapped two sources of a synthetic environment in Quick sources + fields mode through a stand-in search tool that answered immediately. The map took 35 searches (one scout census and 34 discovery searches) returning 15 KB of answers, about 230 assistant turns and 9 to 12 minutes. Each relayed search took six to seven turns and added about 1,200 to 1,700 new tokens plus roughly one token per answer byte. Re-reading the growing conversation on every turn accounted for nearly all billed tokens, so cost follows the number of turns far more than the size of the answers; brief responses (`--json --brief`) and a fresh session for mapping keep it down.

| Model | Maps completed | Client-reported cost per completed map |
| --- | --- | --- |
| Claude Haiku 5.5 | 1 of 3 | $1.93 |
| Claude Sonnet 5.5 | 3 of 3 | $2.30 to $2.33 |
| Claude Opus 5.5 | 1 of 1 | $3.71 |

Measured in November 2026 with Claude Code. The two unfinished runs stopped while building the `confirm-target` and `prepare-discovery` requests; every run that prepared discovery relayed all its searches with the emitted arguments. No step needed the most capable model. This is one measurement, not a quote: live searches add waiting time, larger answers add tokens, and other clients, Full discovery, parser review and recovery from an uncertain search were not measured.

Review query/page/parser/time limits before starting. Progress, receipts, and snapshots are saved locally. Resume after fixing a permission or input problem. New resumable discovery runs retain their accepted captures and remaining active-time budgets across pause/resume; paused time is excluded. Preparing discovery, refresh preparation/dispatch and scouting lock and verify retained discovery checkpoints. Dispatching a discovery probe also checks and locks older retained checkpoints while the selected checkpoint enforces its own reservation. Active or uncertain searches, missing/corrupt checkpoints and an executing owner block replacement. Explicitly paused runs with confirmed cleanup retain their accepted work. For an identical request with the same verified predecessor, resume the remaining allowance using that run's `run_index` unless its last answer raised `DISCOVERY_ACCOUNT`. In that case you may start fresh. Selection preserves list order and does not rebase a run onto a changed cumulative pack, so promotion can still be refused. An older run cannot satisfy work created after its recorded evidence boundary. An explicit preparation against a different verified predecessor creates a separate bounded run and allowance, retaining the earlier run unchanged. Missing or unverifiable predecessor evidence remains an error. Each earlier run must be safely paused, terminal or eligible under the [earlier-release guard rule](#start-and-resume) before preparing a bounded request. Legacy failed relay results do not by themselves prove hosted search termination. Legacy discovery retains its original wall-clock deadline. Legacy format-2 relay frontiers keep their original recovery behavior and do not gain format-3 dispatch/cancel guarantees. A relayed run that has used its time goes on with [more time](ENVIRONMENT.md#time-limit-of-a-relayed-run). Start a new bounded run for unfinished work when the searches are used up or a native or legacy run has no time left. If the inventory used to prepare a discovery run has changed and the run is stale, prepare a new run from the latest inventory. Keep the earlier run's saved artifacts. Prior successful packs remain usable. Timeouts, access failures, truncation, and exhausted budgets remain pending/inconclusive rather than evidence of absence.

Revisit snapshots after ingestion, access, or parser changes. New parser hashes require fresh binding/semantic review. CQLmatic does not assume dated evidence stays current forever.

## Imports and query writing

`import-pack` registers an existing native or previously converted pack. Valid repository/type selectors appear in status with `expected: false`, without inferred source review, parser binding or scouting counts. Confirm the intended selectors explicitly before measuring them. Legacy observations can ground covered queries while missing workflow history remains unknown.

Use `"mode": "update"` to revise source names and descriptions, import qualified newer observations, or replace selectors on sources without discovery measurements. If a discovery-measured source has different restrictions, only its name and description can change. Update imports and ordinary discovery compare measurement windows and retrieval times the same way. A dated positive can replace an undated positive. An undated positive stays against a dated negative. An undated negative requires a window starting after the retained evidence boundary. Omitted records, source reviews, parser bindings, and earlier snapshots are retained. A metadata-only update keeps the snapshot's observation clock. New imports with a future `created_at` are refused.

Full JSON replies report `mode`, `pack_updated`, per-collection `counts`, and `not_applied` entries with the collection, incoming ID, and reason. Summary replies show the first 20 entries and `not_applied_count`. Brief replies give import counts and `pack_updated`, and `already_imported` when an `append` found nothing new. A replay or update that leaves the active pack data unchanged keeps that snapshot active. A pack alone cannot supply missing discovery workflow history.

### Check an interrupted import

An `import-pack` that is stopped before it replies may already be saved. Check before the next import or discovery run, because either can replace the active pack.

1. Run `cqlmatic env inspect FILE --summary` on the pack file you imported and read its `pack_id`.
2. Run `cqlmatic status --json --summary`, with the same `--state FILE` if you use one, and look at `active_pack`. Read its `input_content_digest`, or its `content_digest` when there is no `input_content_digest`.
3. If the two values are equal, the pack is saved. If they differ, or there is no `active_pack`, the import was not saved or the pack added nothing new. Send the same import again.

Sending the same import again right away doesn't change a pack that is already saved. The reply has `pack_updated: false`. Don't repeat an older `update` import after a newer import, because it can bring older values back.

The digest covers only the pack. After an interrupted import with `confirm_selector_digest` or `native_proof_file`, send the same import again even when the values are equal.

### Review literal selectors

A `#repo` or `#type` such as `none` can be a leftover placeholder in a pack, or the real tag of the events. CQLmatic does not use such a source until its literal value is confirmed.

An imported census confirms it. The inventory needs a census of its confirmed target, from `import-scout`, `import-native-scout` or an imported refresh, that counted at least one event for exactly this `#repo` and `#type`. Discovery, `import-pack` and `check` then treat the source like any other, and nothing else needs approval. The exception is `check --pack FILE`: it does not use the inventory's reviews for the pack you name, so import that pack first. A row with zero events, another repository or another spelling confirms nothing. If a refused source names only one of the two tags, the message names up to three counted sources that have both. Events without a type have no `#type` in the census, so they never confirm a word such as `none`. A flagged `sourcetype` or `event_family` still needs the review below.

For standalone `env discover` with a flagged literal, pass `--inventory-state PATH` to the inventory that imported the census or approved the source. Use it at initialization, on resume and for each hosted dispatch. The inventory's confirmed target must match the environment. Planning and cleanup remain available without approval.

Run `cqlmatic env import --from FILE --check` before adding a pack. For a directory, also supply `--environment FILE`. Check the reported source and selector property. JSON `null` leaves a dimension unspecified. The strings `"null"`, `"none"` and `"alpha, beta"` are single literal values. A comma does not create a list of types. Correct placeholders in the upstream records. Blank values and control characters must be corrected.

Without such a census, if every flagged value in the **input** really is literal, set `confirm_selector_digest` on the `import-pack` action to the exact input digest in the warning. The inventory stores a protected `pack.selectors.json` receipt beside its snapshot. It carries matching reviews forward for unchanged selectors. A copied standalone pack cannot approve itself. A missing, stale or unreadable receipt withholds the affected evidence again, unless an imported census confirms the source. Inspect the pack and repeat the confirmed import to restore the review. Imported fields with extensions have no additional grounding authority. See [import validation and preservation](ENVIRONMENT.md#import-and-inspect).

### Credit native measurements

1. Confirm the target, then run [native discovery](ENVIRONMENT.md) with a finite request. Keep the resulting pack and either its completed native `--state` checkpoint or its bound one-shot receipt. To import a native run from an earlier release, 0.1.16 or later, use its completed checkpoint. For a new one-shot receipt import, use the version that created it. Inventories that already contain verified receipts from 0.1.17 or later can still use that evidence after upgrading. Standalone 0.1.16 receipts lack the required request binding.
2. Pass both files to `env inventory --request FILE --json`. For example, the request can be `{"schema_version":1,"action":{"kind":"import-pack","mode":"update","pack_file":"pack.json","native_proof_file":"discovery-state.json"}}`. Use separate paths for inventory state and discovery state. The import verifies the run, replays its captures offline and credits matching measurements retained in the cumulative pack. It can add evidence even when the pack itself stays unchanged. Repeating the same import keeps one copy. A source for which the run counted zero events is recorded as quiet, and `native_quiet_source_ids` lists it. The run's other counts are kept too, also for a source where the map already has a later measurement. The order in which you import runs therefore does not change the status of a source or of the map. Only the reply can differ: `native_quiet_left_out` lists a zero that a saved later run already contradicts. Importing the same run again adds only counts that the inventory could not use before, for example because it did not list the source yet, or because an earlier release imported the run. `native_proof_added` then is true, and the change needs a new `reconcile`.

   A native run in which every selected source had zero events ends with exit `2` and has no pack. It is still evidence. Pass its checkpoint to `import-quiet-run`: `{"schema_version":1,"action":{"kind":"import-quiet-run","proof_file":"discovery-state.json"}}`. The import verifies the run as strictly as a run with a pack. Every search must be complete and its job confirmed stopped, and the environment must match the confirmed target. `quiet_source_ids` lists the recorded sources. `left_out` lists sources that were not recorded, with the reason: later evidence shows events, or the inventory does not list the source. `next_actions` gives the next step for each recorded source. After you add a missing source, import the same run again. An inventory from release 0.1.20 or older does not hold when its runs were answered. Of the quiet runs from that time, import only those of sources that `status` still shows as open. A run without `--state` cannot be imported this way, and neither can a checkpoint from release 0.1.15 or older.
3. Check `status --json`. The inventory keeps a protected proof snapshot so later checks do not rely on the original discovery files. Source entries show `native_measurement`. Census entries in `scouting_evidence` show `native_provenance`. A source's `native_measurement.bounded_complete` means its bounded measurement finished. Full measurement completion still requires complete listing coverage and qualifying population evidence for every field. Once 4,000 fields of a source are measured, its other listed names need none. Quick completion follows the chosen depth.
4. Read `field_coverage.counts` overall and per source. `listed_only` counts listed names without a population measurement, including those of a wide source that need none. `measured_zero` is the measured subset with no occurrences. `observed` counts positive evidence. `declared` can overlap the other counts. The listing status is independent of those counts. `sampled` means that the field list covers a shorter window than its run counted the source over, normally the last 15 minutes: `listing_window` names it, and a field that occurs only outside it can be missing from the list. Measure such a field with `population_fields`. `last_event` of a source gives the time of its newest event (`at`), the end of the census window (`window_end`) and the time between them (`before_window_end`), once a census with that time was imported or a map was made with one; the newest census counts. It says when the source last sent an event, not whether that is normal for it.
5. If a source's `measurements` is not `done` and fields remain, pass `prepare-native-residual` with the source ID, UTC bounds and budgets above. Save `action.request` if non-null, inspect the plan, authorize execution separately and import the new proof. Read `action.residual` before preparing another batch. When `next_action` says that the source needs no more measurements, the prepared request is optional. A null request can mean that every remaining field is blocked. Check `pending`, `blocked_total`, `blocked_fields` and `reason_counts`. Choose a window that can advance the retained evidence. Setting `retry` to true can include blocked fields after review. A window for an undated field statement still has to start after its evidence date. Missing or stale retry history cannot prove completion. A source with 20,000 or more names keeps a partial listing: `pending` stays `true` and `full_map_complete` stays `false`, even when it needs no more measurements. A partial listing from CQLmatic 0.1.20 or earlier stopped at 4,000 names; run discovery for that source again.

A sources-only census leaves earlier field coverage in place. A newer partial listing keeps Full measurement work open even after a census or targeted refresh. When you import runs out of order, inventory compares the measurement windows and retrieval times. A field can be measured in the pack and still need proof from a qualifying run. Look for `needs_measurement_proof: true` on that field. Proof belongs to one measurement of one field of one source: it comes from the run that made exactly this measurement. When an import brings a newer measurement of the same field without its run, the field needs proof again. A run of another source, of another field or of an earlier window does not give it. Earlier releases could prune a run without saving which fields it measured. For such a run, its window alone decides. A source that no run has measured yet has `measurements: unknown` and no such mark on its fields. The residual request includes these fields as well as unmeasured ones. Without API credentials, submit `prepare-discovery` with these fields in `population_fields` and relay the run with `next-probe`.

For scouting, use `prepare-native-scout` before `confirm-target`, review the search-all scope, then execute its request via `env discover --execute`. Submit the resulting checkpoint or bound one-shot receipt with `import-native-scout`. Then confirm the target with the selectors it found, from `sources[].selectors` in `status --json --summary`. This also accepts qualifying completed census evidence from a native run. A valid census can cover more repositories than the inventory's default view. Its rows establish scope only. They do not replace a narrower pack or finish field measurements.

An import that would change the active pack pauses for your decision if a retained discovery run is based on the current pack and still needs search, settlement, recovery, or promotion. Follow the action in the refusal or resubmit with `"supersede_runs": true`. The override reports the run indices displaced by this import in `superseded_runs` in full and summary replies, or `superseded_run_count` in brief. Checkpoints and saved run statuses stay intact. Settle outstanding attempts before starting another discovery search. A late final answer can promote if the active pack again matches the run's starting pack at promotion time. Otherwise verified completion records `superseded`. An accepted late non-final answer settles the attempt and leaves a run that still needs probes in `needs-probes`. If the run was in `cancel-requested` or `cleanup-pending`, settling that attempt saves the answer and leaves the run `paused`, and resuming requires the original starting pack. A missing or inconsistent unfinished checkpoint requires restoring its folder before changing the active pack.

In append mode, reimporting identical records is idempotent. Disjoint compatible history is additive regardless of snapshot date. Different data under the same record ID, or incompatible selectors/references, rejects the import before state or active evidence changes. Imports preserve existing field/value/statistical records; they do not apply refresh semantics or invent discovery completion. Use [legacy import instructions](ENVIRONMENT.md) to convert supported JSONL first. Never hand-edit generated upstream references.

Inventory activates a cumulative pack across successful source/field batches and retains earlier snapshots. Status reports its `active_pack.path` and digest. `generate`, `check` and `assess` automatically reuse a matching confirmed Full or Quick inventory's active pack. `--pack FILE` keeps an explicit snapshot primary; matching active-pack and ledger safeguards still apply to generation/checking. Assessment uses only pack evidence for rates. For lower-level explicit refresh, discovery accepts an existing pack destination; see [environment details](ENVIRONMENT.md). The assistant should inspect status and choose evidence appropriate to each query. `covered_queries_usable` is an allowance to use applicable covered evidence during incomplete inventory, not a per-query proof: it can be true on a blank canvas without an active pack. Automatic loading validates protection, digest and identity but cannot establish that the pack covers the requested source, fields or intended execution window.

A missing default inventory is benign and creates no directory. An explicitly selected missing state, retained snapshots without an active pointer, or a missing, corrupt or unsafe matching active snapshot blocks use even in ordinary mode or with an older explicit pack. Malformed default inventory can be ignored with a clear notice when a valid explicit pack is supplied; an explicitly selected malformed state fails closed. Unsafe protected paths are not treated as an absent default. An inventory [chosen as the default](#rebuild-a-map-beside-the-default-inventory) that is missing stops these commands, also with an explicit pack. Identity mismatches are reported without opening the foreign active snapshot. Restore the exact active snapshot. If it is lost, confirm the target in a separate inventory and import the last good pack. Follow [query writing](QUERY-REFERENCE.md) and [saved-result assessment](RESULT-ASSESSMENT.md).

### Read the proof comparison

A successful import can retain an older field while accepting a source measurement. Check `action.native_adoption` in full JSON for field counts and reasons. Use its `inspect` action with `env inventory` to read further pages. The comparison uses the current pack, so an intervening update may change the answer. Exact matches can receive credit without replacing the measurement. Equal end dates alone do not establish an exact match. `older-source` means that a later import replaced the count of the source. Fields that are still those of the run keep their credit. An old zero marked `not-reobserved` still needs a measurement.

Local retry history records fields that failed to gain matching proof for a particular interval. It is separate from inventory evidence. A write failure after a successful import leaves the inventory saved. Review the comparison before repeating the search. A blocked field remains pending even when later eligible fields can proceed.

### Historical snapshot retention

An import reads the current map and the incoming pack, verifies any new native proof, and writes a complete cumulative snapshot when the map changes. Full output names any missing, unreadable or changed retained snapshot it encounters. `prepare-discovery` also names a lost pack or receipt of an earlier discovery run. Status remains available when it can use the active map and all evidence it needs. If a file is lost, [build a separate inventory](#rebuild-a-map-beside-the-default-inventory) and import the last good pack.

Import time grows with the map, which is read and written in full, and with the retained snapshots, which are checked for changes. As a guide, importing 80 synthetic sources with 28,665 field names in all, one after another, took under two minutes on one Mac: about one second for import 40 and under five seconds for import 80.

Send `{"schema_version":1,"action":{"kind":"prune","dry_run":true}}` with the inventory command and the state you want to inspect. Preview lists eligible snapshots, reclaimed-space estimates and reasons for keeping other snapshots. Use `keep_last` to preserve the newest eligible units. Active evidence and completed runs still needed to resolve pending work are preserved. Settled failed checkpoints remain available for diagnostics unless you opt in with `include_failed: true`.

Preview also lists what interrupted commands of this inventory left behind: temporary state files, and import folders that are empty or whose `pack.json` was only partly written. Older temporary files named only by process number are kept because they can belong to another command. While a state file in the same directory cannot be read, prune removes no import folder and `warnings` names that state file. `keep_last` applies to retained history.

An import folder of this inventory with a complete `pack.json` stays even when no state file in the directory names it. An inventory that you moved, or a state backup, can still need that map. Full output lists the folder under `kept` with the reason `unreferenced-import`. Delete it by hand once you are sure that no inventory or backup uses it.

Set `dry_run: false` to apply. The action processes up to 64 units at a time and reports `remaining_eligible`. Repeat to drain a larger history. An interrupted cleanup can be retried. Once cleanup finishes, restoring a backup at the old path does not authorize a later prune to remove it. Full output gives the disposition of each selected unit and includes any cleanup warnings. Summary and brief replies report counts and bytes. A busy writer temporarily blocks removal.

Pruning frees disk space and reduces the amount of retained snapshot data later commands must check. It preserves run indices, saved native proofs and the active pack while removing the selected historical packs, relay checkpoints and relay receipts. Keep a backup if you need to open those older snapshots directly, replay their saved discovery evidence or inspect their raw diagnostics. References from live sibling inventories protect shared snapshots when the sibling state file is in the same parent directory. Copies stored elsewhere are outside that scan. Prune leaves unrelated files and directories in place.

### Rebuild a map beside the default inventory

Build a new map in its own inventory when the one in use should keep answering until the new one is ready.

1. Give the new inventory a state file in a folder of its own. Choose a folder where it can stay: its saved files are recorded with their full path. Pass that file as `--state` on every inventory command that builds it. Commands without `--state`, and hooks installed for the default inventory, go on using the present one.

   ```sh
   cqlmatic env inventory --state PATH_TO_NEW_INVENTORY/state.json --request examples/inventory/init.request.json --json
   ```

2. Build its map with the [full inventory steps](#full-inventory-steps) and the new `--state`: confirm the target, then run discovery. Before a relay discovery run, [remove the installed hooks and redirect `env pass-through`](SETUP.md#the-guard-while-you-rebuild-a-map). Put both back when it is finished.

3. Compare the two. `status` and `check` answer from the new one when you name it.

   ```sh
   cqlmatic status --state PATH_TO_NEW_INVENTORY/state.json --json --summary
   cqlmatic check --file PATH_TO_QUERY.cql --inventory-state PATH_TO_NEW_INVENTORY/state.json --json
   ```

4. Switch. Save `{"schema_version":1,"action":{"kind":"make-default"}}` as `make-default.json` and send it to the new inventory.

   ```sh
   cqlmatic env inventory --state PATH_TO_NEW_INVENTORY/state.json --request make-default.json --json
   ```

5. To switch back, send `{"schema_version":1,"action":{"kind":"restore-default"}}` without `--state`.

From the switch on, `status`, `env inventory`, `env inspect`, `check`, `generate`, `assess`, captures, check feedback and installed hooks use the new inventory wherever they used the default one. That includes commands that name the default state file with `--state` or `--inventory-state`, as installed hooks do. Any other named state file is used as given. A command that is already running when you switch finishes with the inventory it started with, while rows of `--jsonl` and requests from standard input use the one that is the default when they are handled. No inventory is moved, copied or changed.

Installed hooks follow the switch when the program they start is this release or a later one. An older program at a fixed path goes on with the earlier map, so update it first.

The choice is the file `state.json.replaced-by` beside the default state file. It names both state files by their absolute paths, so a state file that you copy to the chosen path yourself is then the default. It is replaced in one step: an interrupted switch leaves either the earlier or the new choice in effect, never a half-written one, and `status` says which. It counts only in the folder it was made in: in a copied or moved folder, the state file there is used as given. A command that runs with another `LOCALAPPDATA`, `XDG_DATA_HOME` or `HOME` has another default location and follows this choice only when it names the default state file.

The new inventory needs a confirmed target and an active pack. Its cloud, tenant and view must equal those of the inventory it replaces, if that one has a confirmed target or imported scouting. Its map may be unfinished. The reply then lists the open work in `action.still_open`. A map whose confirmed scope is complete has none, and for a map that is complete except for known quiet sources `message` names that exception. `make-default` is refused while a search of the present default inventory waits for its answer, because that answer would then go to the new inventory. A run whose checkpoint cannot be read takes no answer and does not stop the switch. Submit the answer first, or report a cancelled search with `settle-cancelled-discovery`. After the time limit of the run, the switch is accepted. `message` names a run that is open but waits for no answer. `status` names the file it reads and the default location it stands in for, in `default_inventory` or in the first line of the text report.

While another inventory is chosen, actions at the default location change the chosen one. `init` there is refused because the inventory exists. To start again at the default location, send `restore-default` first.

If the chosen state file is later missing, or the choice cannot be read, commands stop with `INVENTORY_DEFAULT` and name the file and the way back. That includes commands that name the missing file themselves, such as `init`: installed hooks would use a new inventory there at once, while its map is still empty and even if it is for another tenant. They stop for a damaged state file too, except `check`, `generate` and `assess` with a valid `--pack` and no `--inventory-state`. These use the pack, and a notice names the damaged file. No command uses the earlier map instead. Put the file back or send `restore-default`, which also frees the path for another inventory. The search guard goes on with static checks and says that it has no map.

A saved parser key belongs to the inventory it was saved for. Save it for the new one with `env inventory --setup-key --state PATH_TO_NEW_INVENTORY/state.json`. Until the switch, the search guard checks against the present map; see [the guard during a rebuild](SETUP.md#the-guard-while-you-rebuild-a-map).

Keep both inventories where they are. You can return to the earlier one at any time, and its `inventory-*` folders can be shared with other state files in the same folder.

## Saved-query observations and unverified leads

An explicitly imported ordinary query result can record positive field presence separately from the environment pack. Supply the exact UTF-8 query file and entire unedited MCP response, plus its source, target, window, retrieval time and `caller_assertion: "exact-query-result-target-window"`. Record `retrieved_at` when you capture the result. Supply the actual UTC instant at or after `end`. CQLmatic checks this ordering using the supplied timestamps. The assertion and capture time are caller-attested, without independent provenance or a local-clock check.

After confirming the exact environment and expected source, an illustrative saved-query action is:

```json
{
  "schema_version": 1,
  "action": {
    "kind": "import-query-observations",
    "query_file": ".local/private-query/query.cql",
    "result_file": ".local/private-query/result.json",
    "environment": {
      "cloud": "us1",
      "tenant": "00000000000000000000000000000000",
      "view": "synthetic_view"
    },
    "source": {"type": "synthetic_type"},
    "start": "2026-01-01T00:00:00Z",
    "end": "2026-01-01T00:15:00Z",
    "retrieved_at": "2026-01-01T00:16:00Z",
    "caller_assertion": "exact-query-result-target-window"
  }
}
```

Submit it through `env inventory --request FILE --state PATH_TO_PRIVATE_STATE/state.json --json --summary`. This synthetic identity and window are examples, not execution settings. The referenced originals must be regular files, not links. The saved query must explicitly constrain the attested source; the selected target must match the confirmed inventory. Retrieval must follow the stated completed window.

Direct event pipelines support exact conjunctive source selectors, direct data filters, filter functions that only keep or drop events (`in`, `cidr`, `wildcard`, `text:contains`, `text:startsWith`, `text:endsWith`, and `regex` without named captures or `strict=false`), unchanged `select` or `table` projections, and `head`, `tail` or `sort` row selection. Host metadata returned beside a projection (`@timestamp`, `@timestamp.nanos`, `@id`, `@ingesttimestamp`, `@timezone`, and the attested `#repo`/`#type`) is ignored and never recorded; any other returned field outside the projection, including `@rawstring`, is refused. Source selectors must be explicit `=` comparisons, so a filter function that names `#repo` or `#type` is refused. Assignments, `eval`, renames, parsers, regex captures, calls with output, `as` or `include` arguments, wildcard or computed projections, joins, lookups and synthetic pipelines fail closed. Empty, failed, incomplete, malformed or cap-sized responses are rejected before counts. Present nonnull, nonempty values count as positive; numeric `0` and Boolean `false` count. Each positive value also adds its structural tag to the field's `value_shapes`, at most eight per field (see [value shapes](ENVIRONMENT.md#value-shapes)); positive row counts are unchanged. An observation does not establish field population rates, values, global availability or complete discovery.

A supported `groupBy` can also supply evidence for a direct, unchanged grouping key. For example, `#repo=web | groupBy([path], limit=max)` can credit populated `path` keys. Counts, generated keys, defaults, overwritten keys and aliases receive no credit. Grouped rows do not establish event frequencies or value shapes.

A repository-only result stays scoped to that repository, even if the inventory currently lists just one type. It cannot establish the field for a particular type. A typed result can inform an ordinary repository-only check where the scopes agree and the evidence permits it. The basis names the contributing type. Strict checks and conflicting measurements keep their existing requirements.

`uncredited_fields` lists direct query input fields without positive returned values, excluding language built-ins. For example, a filter field can match events and still be omitted by `select`. Follow `next_action` to capture a complete result that returns the needed fields unchanged with nonempty values. A result in which every field is empty is refused, names those fields and saves nothing. This feedback describes this import. Strict grounding still considers the selected inventory, pack evidence and source/kind requirements.

Both originals and their ancestry must pass private-file checks before reading. The protected audit record retains the exact file references, SHA-256 hashes, caller assertion, source/target/window and positive field counts. Raw query/response bytes and sampled values are not copied into state or the audit record; value shapes are tags, not values. Keep the original protected files available for verification. Imports do not silently rewrite the active pack, source reviews or parser bindings.

Replaying the same protected original files and hashes for the same environment, source, window and retrieval instant verifies the originals and retained audit. Exact replay can also restore a missing audit. A successful replay preserves current-version inventory state. Changing only the retrieval instant for the same capture is a conflict. When separate captures return identical bytes, save each to its own protected file and record its distinct retrieval instant. Different files supplied for an identical audit key conflict. An observation saved before value shapes existed replays without them, keeping its record, ID and audit bytes; one that records shapes must match them exactly on replay.

Full status exposes `unverified_leads`, caller-attested `query_observations` and hook-recorded `captured_observations` (see [Scrappy mode](#scrappy-mode-capture-the-agents-searches)), including exact source/window/time, per-field positive row counts and value shapes. Compact status exposes their counts only. `env inspect` adds those value shapes to the matching fields of the same repository/type source; they describe forms seen somewhere in that source, not in every event family. These additive evidence lists contain no original query text, literal values or raw result rows.

To check a query that selects data by `#Vendor`, `#event.module` or `#event.dataset`, run a refresh that includes fields. A sources-only run counts events. It cannot supply missing tag values for a strict check.

A selected confirmed inventory's validated caller-attested ledger can supply qualifying fields to `generate`/`check --require-observed` without a pack. Full and Quick modes can fill missing target context while respecting explicit request and pack identities. Both modes can record field suggestions separately from pending source work. Assessment writes neither list. `--inventory-state FILE` selects either mode's inventory. Other fields still need evidence, and later or unordered contradictory pack measurements and strict record-kind safeguards remain applicable. A saved search whose window ends after the window of a pack measurement [overrules it](ENVIRONMENT.md#import-and-inspect). Assessment does not turn ledger counts into population rates. Generation/checking do not choose an execution window; inspect the stored observation window for the intended search. A positive field count does not establish array-member shape.

The field ledger and unverified-lead list are each bounded to 1000 entries. A full lead list drops its oldest entries for new ones, so it never stops the record of a new source. Leads are deduplicated by exact source and field; they remain suggestions, with no observed/declared status or completion effect. Query observations retain exact field namespaces and at most 4000 fields per record. Later bounded discovery remains necessary for unresolved evidence and broader coverage.

### Scrappy mode: capture the agent's searches

After a target is confirmed, for example by Quick discovery, a hook in the agent's client can record field evidence from the searches the agent already runs. These captured observations are a category of their own, kept apart from imported query observations. The client passes each finished search to `cqlmatic env capture`, which reads the query and its complete result directly. Nothing is sent back through the model, and no search is executed.

Any client that can run a command after a tool call, and hand it the call's name, arguments and result, can use this. Register the command for tool calls of the CrowdStrike MCP server:

```sh
cqlmatic env capture --client CLIENT --server SERVER
```

`--client` names the payload format. `--server` is the server's name exactly as that client spells it. `--state FILE` selects a state other than the default.

Use `--install` to write the hook for clients marked **Writes** below. For `claude-code` and `codex` it also writes the search guard, which checks each search before it runs; see [check each search before it runs](SETUP.md#check-each-search-before-it-runs) for the guard, for `--hooks`, which chooses the hooks to keep, and for `--check`, which tests the installed guard. The JSON report gives the entry or instructions for the other clients. Use `--dry-run` to preview the edit and `--program TEXT` to supply a launcher prefix in place of the absolute executable path.

```sh
cqlmatic env capture --client CLIENT --server SERVER --install
```

`--dry-run` checks the settings and previews the change without creating a file or folder. The installer never edits a settings file in place. It writes the complete new file beside the old one and swaps it in, so an interrupted install leaves the old settings as they were. If a first install was stopped just after it created the file, a second name such as `.settings.json.cqlmatic.PID.N.tmp` can remain; the next install that changes the settings removes it. Existing content and formatting are kept. On macOS and Linux the file's permission bits and group are kept too; when the file belongs to a group you are not in, the new file takes its folder's group, with no more access for that group than everyone already had. One install at a time edits a settings file: a second is refused while the first runs and can be retried. The lock is an empty `.NAME.cqlmatic.lock` file that stays beside the settings.

Where the installer will not edit the settings, the report gives the entry to add by hand and the reason, and nothing is changed. With `--hooks none` it says which entries to delete by hand instead, and the command exits 1. That happens when the settings path is a link on Windows, or on macOS and Linux a link that cannot be followed because its target is missing or it loops; when the file has more than one hard link; when the file is read-only, starts with a byte order mark (clients do not read such a file; save it as UTF-8 without the mark) or is not strict JSON of the expected shape, for example because it has comments; and, on macOS and Linux, when the settings file or its folder belongs to another user or is writable by everyone. A symlinked or group-writable settings folder is accepted. On macOS and Linux a settings file that is a link to a file kept elsewhere, as dotfile managers leave it, is edited where it really is: the checks and the swap apply to the real file, the lock file stays beside the link in the client's folder, and the link is left alone. A reason for manual installation then names the real file and the link that led to it. On macOS and Linux every install also takes an advisory lock on the existing settings file itself, so installs that reach one file by different paths take turns too. On Windows the new file takes the access rules of its folder.

If the installer cannot create its lock file or write the new file, it reports the error and still gives the entry. When another install holds the lock, it only asks you to retry. For npx, [use a stable installation](SETUP.md#check-each-search-before-it-runs) so clearing a cache cannot disable the hooks. The entry holds absolute paths for this machine: the inventory state, and the program unless `--program` is given. A settings file shared between machines whose paths differ therefore gets one entry from each machine.

The installer does not coordinate with the client. If the client saves its settings in the instant between the installer's last check and the swap, that save is lost, so close the client first. The installer recognizes its own capture commands for the same client, server and state. It keeps distinct custom matchers and retains the first recognized entry for each matcher. When upgrading a stock matcher shared by unrelated handlers, it moves the capture handler to its own group. `--hooks none` removes recognized commands. A recognized pair of shell commands must use the same launcher. Review any entries the installer reports as `manual`, and remove separately added capture commands to avoid duplicate capture.

After an installation, the report's last next action names the search tool the hook records, such as `mcp__SERVER__falcon_search_ngsiem` for `claude-code`. If the client's tool names spell the server another way, as a server provided by a plugin or connector can, install again with that spelling as `--server`. The entries under the earlier name stay until you remove them: the report names them, with the command to run.

When an installation leaves the capture hook in place for a client whose settings it writes, it notes that beside the inventory state in `state.json.captures/hooks.json`, as `{"client": CLIENT, "server": SERVER, "hooks": ["capture", "guard"]}` with the hooks it left and the path of the settings. The note describes the latest installation, and lists those of other clients, profiles and servers for the same inventory under `others`. An installation that leaves no capture hook, with `--hooks none` or `--hooks guard`, takes only its own registration out of the note, and the note goes with the last one. The report also calls out cases where the installer cannot confirm the installed hooks. `--dry-run` writes no note. The note is advisory: a hook removed by hand leaves it behind, and a hook added by hand is not in it. `capture.hooks_configured` in `status --json` follows the note, so `false` there means only that no installation is confirmed: a hook added by hand, or one the installer could not confirm, can still run. Hooks installed for the default inventory keep their note at the default location, also while another inventory is chosen as the default.

The registered command names the absolute path of the inventory state, given or default, so the hook records into the same inventory whatever directory and environment the client starts it with. If you [choose another inventory](#rebuild-a-map-beside-the-default-inventory) in place of that state later, the hook follows the choice when the program it starts is this release or a later one. For `claude-code` and `codex`, a shell wrapper suppresses output from failed invocations and lets the client continue. Check the [guard status](SETUP.md#check-for-missing-guard-decisions) separately for each client. On Windows the `claude-code` entries also set `"shell": "powershell"`, so the hooks run the same way with or without Git Bash. The three Copilot clients read the same file and share one entry.

| `--client` | Hook event and where it is registered | `SERVER` | `--install` |
| --- | --- | --- | --- |
| `claude-code` | `PostToolUse` and `PostToolUseFailure`, and `PreToolUse` for the guard, in `~/.claude/settings.json` | As in tool names, `mcp__SERVER__TOOL` | **Writes**, honors `CLAUDE_CONFIG_DIR` |
| `cline` | A `PostToolUse` script in `~/.cline/hooks/` or `~/Documents/Cline/Hooks/` | As in tool names, `SERVER__TOOL` | Prints script |
| `codex` | `PostToolUse`, and `PreToolUse` for the guard, in `~/.codex/hooks.json`; review and trust the new hooks with `/hooks` before they run | The configured name, or as in tool names, `mcp__SERVER__TOOL`, where Codex writes hyphens as underscores: `cs-mcp` and `cs_mcp` are the same server | **Writes**, honors `CODEX_HOME` |
| `copilot-cli`, `copilot-app`, `copilot-vscode` | `postToolUse` in a `*.json` file under `~/.copilot/hooks/` | As in tool names, `SERVER-TOOL` | **Writes** `cqlmatic-capture.json`, honors `COPILOT_HOME` |
| `cursor` | `afterMCPExecution` in `~/.cursor/hooks.json` | The server's key in `mcp.json` | Prints entry |
| `gemini-cli` | `AfterTool` in `~/.gemini/settings.json` | The server's configured name | Prints entry |
| `kiro` | `PostToolUse` in a `*.json` file under `~/.kiro/hooks/` | As in tool IDs, `mcp_SERVER_TOOL` (lowercase), or `@SERVER/TOOL` in Amazon Q Developer CLI | Prints entry |
| `qwen-code` | `PostToolUse` in `~/.qwen/settings.json` | As in tool names, `mcp__SERVER__TOOL` | Prints entry |
| `generic` | Any other client, plugin or wrapper script: a JSON object on stdin with `tool_name` (`mcp__SERVER__TOOL`), `tool_input` (the tool's arguments) and `tool_response` | As given in `tool_name` | Prints instructions |

For `generic`, `tool_response` may be the result's JSON text or object, a list holding one text block, or the MCP result object with `content`. Where a client moves a large result into a file, the command reads it only from that client's own location: the session's saved tool results for `claude-code`, the temporary directory for the Copilot clients. `qwen-code` hands over a long result in full, followed by a note that names the file it was also saved to; the command leaves the note out. A client whose hook does not pass the tool's result can use the pass-through below.

A search counts as `search-failed` only when the client says that it failed, or hands over a result that is an error or cannot be read:

| `--client` | How a failed search reaches the hook |
| --- | --- |
| `claude-code` | As `PostToolUseFailure`, an event without a result. The installer registers the hook for it |
| `qwen-code` | As `PostToolUseFailure` too. The printed entry covers only `PostToolUse`; put the same entry under `PostToolUseFailure` to count failures |
| `copilot-cli`, `copilot-app`, `copilot-vscode` | As the usual event without result text |
| `cline` | As the usual event with `error`, or with `"success": false` from the editor extension |
| `gemini-cli` | As the usual event with `tool_response.error` |
| `kiro` | As the usual event with `"success": false` |
| `codex`, `cursor`, `generic` | As the usual event, if the client sends one. The result itself must say that the search failed |

A client that runs no hook after a failed call leaves the count at zero, so zero does not show that every search succeeded.

`claude-code`, `codex`, `copilot-cli` and the OpenCode plugin below have been run against their clients. The other formats follow each client's published hook payload and have not been run against it; when one records nothing, `state.json.captures/tally.json` shows whether its searches arrived.

Hook entries differ by client. `qwen-code`, and the capture entries of `claude-code` and `codex`, whose installer puts the command in the wrapper described above. For `claude-code` it writes the entry under `PostToolUseFailure` too. Its own `PostToolUse` entry matches the search tool on every server, so that `tally.json` can show a misspelled server name:

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "mcp__SERVER__.*",
        "hooks": [
          {
            "type": "command",
            "command": "cqlmatic env capture --client CLIENT --server SERVER",
            "async": true
          }
        ]
      }
    ]
  }
}
```

`gemini-cli` uses the same form with the event `AfterTool`, the matcher `mcp_SERVER_.*` and no `async` field.

`copilot-cli`, `copilot-app` and `copilot-vscode`:

```json
{
  "version": 1,
  "hooks": {
    "postToolUse": [
      {
        "type": "command",
        "bash": "cqlmatic env capture --client copilot-cli --server SERVER",
        "powershell": "cqlmatic env capture --client copilot-cli --server SERVER"
      }
    ]
  }
}
```

`cursor`:

```json
{
  "version": 1,
  "hooks": {
    "afterMCPExecution": [
      { "command": "cqlmatic env capture --client cursor --server SERVER" }
    ]
  }
}
```

`kiro`:

```json
{
  "version": "v1",
  "hooks": [
    {
      "name": "cqlmatic-capture",
      "trigger": "PostToolUse",
      "matcher": "@SERVER",
      "action": {
        "type": "command",
        "command": "cqlmatic env capture --client kiro --server SERVER"
      }
    }
  ]
}
```

`cline` runs an executable file named `PostToolUse` and reads a JSON object from its output:

```sh
#!/bin/sh
cqlmatic env capture --client cline --server SERVER
echo '{}'
```

OpenCode has no command hook. Copy the [capture plugin](../examples/capture/opencode-plugin.js) into `~/.config/opencode/plugins/` and set its `SERVER`; it passes each finished search to `cqlmatic env capture --client generic`.

Where no hook can pass a result, run the server through CQLmatic. Register this as the MCP server's command in place of the server's own:

```sh
cqlmatic env pass-through -- COMMAND [ARGUMENTS]
```

`COMMAND` starts the CrowdStrike MCP server over standard input and output; for a hosted server it is a stdio bridge that connects to it. CQLmatic starts the command, passes every message through unchanged in both directions, and records each finished search as a hook would, after the client has its answer. `--state FILE` goes before `--`. The pass-through needs no `--client` or `--server`, works with any client that starts MCP servers as commands, and exits with the server's status. On Windows, name the command file in full, such as `npx.cmd`. It has been run under two clients with a stdio server, and not with a hosted server behind a bridge.

The search is `falcon_search_ngsiem` called directly or through the hosted server's `execute_tool`. The command prints nothing and always exits 0, so it cannot interrupt the agent. Register the hook only for the server that reaches the confirmed target: a search whose `repository` differs from the confirmed view is skipped, and CQLmatic cannot tell two tenants with the same view name apart.

| Search | Effect | Count in `tally.json` |
| --- | --- | --- |
| Completed, and used exactly the tool arguments of the outstanding discovery probe, with nothing passed beside them through `execute_tool` | Settles that probe as its answer. No captured observation is made and no copy is kept | `probe-answered`, or `probe-not-answered` when the result was not accepted |
| Names one confirmed expected source and meets every saved-query rule above | Captured observation, labelled `caller_assertion: "client-hook-capture"`; private copies of the query and complete result are kept in `state.json.captures/`, a folder named after the state file and beside it | `recorded` |
| Names one confirmed expected source but is ineligible because of an unsupported aggregate, join or derived field, a window without explicit RFC 3339 offsets, or 10,000 rows or more. Also a search that names only the type of a source confirmed with a repository, because another repository can hold the same type | No observation. Unverified input fields can remain as hints. | `not-creditable` |
| Is creditable, but later-starting captures of the same source already show every field it returned, with every value shape | None; nothing is written | `already-covered` |
| Is creditable but could not be saved: the capture list is full, the inventory stayed busy, or a file could not be written | None | `not-recorded` |
| Names only a repository represented by confirmed types and returns an eligible projection or grouping key | Repository-scoped observation. The optional quiet-source type census remains ineligible. | `recorded` or `already-covered` |
| Returned a value that is neither empty nor zero, and names one source that is not a confirmed expected source | Pending inventory work for the source. Input fields remain separate unverified hints. | `new-source-lead`, `nothing-new` when already queued, or `not-recorded` when the state refused the change |
| Has a query CQLmatic cannot parse | None | `query-not-read` |
| Returned such a value, and names separate types under one repository using supported literal alternatives | One source lead per new type. Patterns alone do not identify a source. | `new-source-lead` or `nothing-new` |
| Has no identifiable source or combines unrelated sources | None | `no-single-source` |
| Completed without rows, or named one new source and returned only empty values and zeros, such as a count that found nothing | None | `no-rows` |
| Failed, was cut off, or its result could not be read | None | `search-failed` |
| Used another repository | None | `other-view` |

The hook also counts its own failures in `tally.json`, still printing nothing and exiting 0. They are counted only when the state file exists.

| Failure | Count in `tally.json` |
| --- | --- |
| The hook's input could not be read as JSON | `hook-input-unreadable` |
| A call of the search tool, or of a gateway running it, under a tool name that places it on a server other than `--server`, unless `hooks.json` notes a hook for that server, client and profile | `hook-server-not-matched` |
| A search the hook could not record, for example because the inventory state could not be read | `hook-not-saved` |

Captured observations are listed in full status as `captured_observations` and counted in compact status. They differ from imported query observations in four ways:

- **Lighter evidence.** They support `generate`/`check --require-observed` for their exact positive fields, source and target under the same ordering rules as an import, with the basis `captured search observation` and `CQL_CAPTURED_OBSERVATION`. This diagnostic is informational in ordinary checks and a warning when observed evidence is required. They are not inventory evidence: recording one does not change the reconciliation fingerprint, update the active pack, complete discovery or confirm a pending source.
- **Any window length.** A search without `end`, or whose `end` is still ahead when its result arrives, is recorded with the capture time as its end, and the window may be longer than the seven days an import allows. Captured observation windows with explicit RFC 3339 offsets are stored in UTC with `Z`.
- **Replacement.** When a capture is recorded, an earlier capture of the same source and event family (including an unknown family) is dropped once captures with the same or a later window start show every field it showed, each with every value shape it showed. A capture that alone shows a value shape, such as an address with a port on a field later captures show only as a bare address, is kept. The list holds at most 1000 captures, separately from the import ledger.
- **Tidying.** After a capture is recorded, copies in that folder and audit records of this state's captures are removed once they are ten minutes old and no saved observation's audit record names them. Other states in the same directory are untouched. This also clears what an interrupted capture left behind.

Inspect `status --json` under `capture` for the tally path, counting period, recorded, unchanged, ineligible and failed counts, active writes and the last committed snapshot. Unavailable telemetry does not imply zero captures. While a matching capture is underway, `check` waits briefly for it to commit. If the wait expires, repeat the check after capture finishes. A hook that has yet to start cannot be detected.

Sample feedback tracks inputs read from a source. For example, in `groupBy([host], function=count(as=n))`, `host` is a source candidate and `n` is a query output. Renaming or overwriting a key can prevent a returned column from proving anything about the original input. Check the scope before reusing samples. A query can suggest an unverified field without establishing a new source.

After an accepted warning, look for `CQL_CAPTURE_FIELD_SAMPLE` on the next matching check or inspect `capture.accepted_field_outcomes`. A field may be populated, empty in the sample, or indeterminate. Without a matching check record, the field is labelled a query candidate. A missing column, a count or an empty sample cannot prove absence across the source.

Sample counts apply only to original fields that survive the query unchanged. For example, after `table([user, host]) | drop("user*")`, feedback marks `user` as indeterminate and can still count populated `host` values. Renaming a field or supplying a default also makes its original value indeterminate.

Captured observations are as unverified as imported ones: the payload is taken as the client supplied it. `state.json.captures/tally.json` holds the counts by outcome.

See [setup](SETUP.md), [MCP relay details](MCP-COMPANION.md), [application flow](FLOW.md), and [troubleshooting](TROUBLESHOOTING.md).

Recognized final answers from the hosted search tool end a format-3 MCP attempt as `timed-out`, `not-started` or `failed-after-start`; a completed list that cannot supply the required measurement ends it as `completed-unusable`. Exact terminal bytes and their hash are retained separately from accepted evidence. The run pauses, the attempt stays charged, and an explicit resume is required before another dispatch. Resume emits the same unaccepted probe. A cutoff does not prove the remote job stopped: at most one leftover job per cut-off attempt may overlap later searches. A missing answer or client wait without a tool answer keeps the attempt unresolved and blocks further dispatch. An unrecognized error shape or wording, malformed or incomplete response leaves it in `cleanup-pending`. Do not run the search again for the same reservation. Submit its original result if it can still be had. If the error shows that the search never started, such as an expired sign-in or a rate limit, correct the cause and submit a bound `not-started` report. Otherwise submit another exact bound host report. Then resume; the search is ready again and counts as a new attempt. Under the retained-run rules, a format-3 MCP checkpoint from 0.1.6 or 0.1.7 with exhausted active time and one distinct final answer can stop blocking other inventory searches, while lifecycle actions require its producing release. See [hosted search outcomes](MCP-COMPANION.md).
