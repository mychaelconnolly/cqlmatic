# Environment packs and discovery

Basic `generate` and `check` work offline without a pack. Use [setup](SETUP.md) for the authorized search host, then [inventory and status](INVENTORY.md) when the task needs source evidence. Parser inventory adds possible mappings and transformation context to observed schema; the assistant reviews those semantics. The sections below cover lower-level pack import and discovery. Use the [documentation index](README.md) to choose a guide, [contracts](CONTRACTS.md) for JSON shapes and [troubleshooting](TROUBLESHOOTING.md) for diagnostic recovery. Every product install starts without tenant references.

See [hosted search outcomes](MCP-COMPANION.md#how-to-tell-whether-a-hosted-search-finished) for completion and error shapes, retry guidance and the positive control required for zero results. A recognized final answer from the hosted search tool ends a format-3 MCP discovery attempt and pauses the run if it has active time left. Resolve an unrecognized error on the same attempt before another search.

Generation does not need Falcon credentials. A pack is optional grounding evidence. `generate`, `check` and `assess` reuse a matching confirmed local inventory's active pack in Full or Quick mode. `--inventory-state FILE` selects another protected inventory, and `--pack FILE` keeps an explicit snapshot primary. Full and Quick can fill otherwise unspecified target context; explicit request and pack identities still take precedence. Foreign inventory is skipped before opening its active snapshot. A broken matching snapshot blocks use even in ordinary mode, while a missing default inventory leaves basic commands available without creating storage. Scouting before target confirmation supplies no evidence or target context to these commands.

Use `--require-observed` when referenced deployment fields must have qualifying evidence. A validated saved-query ledger from the selected inventory can supply caller-attested positive fields for its exact source, target and window, including without a pack. Other unobserved fields still block. Later or unordered contradictory pack measurements and strict record-kind safeguards remain applicable. Assessment uses pack rates without deriving rates from the ledger. Strict acceptance does not independently prove that a saved response came from the claimed query or certify source availability: a source-only count has no deployment field to ground.

Grounding qualifies source dependencies, including an incoming target value that a nullable assignment or transform may retain. It does not promise presence on every event. An explicit projection or drop can establish that a target was absent; CQLmatic never inserts those operations. Ordinary mode exposes conditional lineage without blocking generation. Strict mode also requires evidence for a retained incoming target. Default input fields and independent or external sources keep their own context.

Here, current means observed in the selected snapshot rather than marked historical. There is no wall-clock expiry policy. Generation/checking do not choose an execution window. Inspect observation windows and original provenance dates before deciding whether evidence is recent enough for the intended search.

## Use the inventory for reasoning

An environment pack is a local JSON snapshot that analysts and agents can inspect independently of `generate` or `check`. It can supply context for choosing datasets, finding candidate correlation fields, or reviewing coverage gaps throughout an investigation.

The agent needs the pack's location and permission to run the CLI or read the file. Start with `cqlmatic status --json --summary` to find the active path and relevant gaps. Without a pack path, `env inspect` reads the active pack of the saved inventory, or of the inventory named by `--state`. For a user's own pack, replace `PACK_PATH` below with its path and `SOURCE_ID` with a source ID from the overview:

```sh
cqlmatic env inspect --summary
cqlmatic env inspect --state PATH_TO_PRIVATE_STATE/state.json --summary
cqlmatic env inspect PACK_PATH --summary
cqlmatic env inspect PACK_PATH --source SOURCE_ID
cqlmatic env inspect PACK_PATH --full
```

`--summary` returns source selectors/counts and snapshot metadata without field/value rows. It is an overview and cannot be combined with `--full`, `--source` or `--field`. Request focused source/field records separately and reserve `--full` for tasks that need the entire snapshot. Existing inspection calls keep their default shape. Source or field filters return matching field records, population evidence, and stored value samples, and give each returned field its [`value_shapes`](#value-shapes), `[]` when none are known. `--full` returns the entire stored pack, including provenance and annotations. When the stored value samples, or the saved search observations of the inventory being read, add a value shape the stored field records lack, `--full` returns an inspection view instead: the same layout with those hints added to the field records, `enriched: true`, `source_pack_digest` naming the stored snapshot, and no `content_digest`. The pack file remains the importable snapshot; an inspection view is never written back. A pack `FILE` is read alone; without one, the hints of the saved inventory's or `--state` inventory's saved observations are included. These are offline reads; inspection does not refresh the snapshot or run a search.

Discovery does not automatically populate the model's context or create persistent agent memory. The agent must retrieve relevant records when needed. Automatic inventory reuse and explicit `--pack` selection supply evidence to CQLmatic's checks; they do not pass the whole inventory to the agent. An integration that exposes only generation and checking must separately allow inspection or file access for this reasoning workflow.

Packs remain scoped, sampled evidence. Parser declarations, documented standard fields, and observed fields are distinct. Inspect observation windows and provenance before relying on them; neither inspection nor `--require-observed` establishes live source availability, complete results, or successful execution. Keep packs containing sensitive field names and sampled values in protected local storage.

## Bind an account

Environment identity consists of `cloud`, `tenant`, and `view`. Supported clouds are `us1`, `us2`, and `eu1`. `view` is the explicit searchable API target. Supply a confirmed 32-digit hexadecimal CID in either case, with or without its two-digit hexadecimal checksum suffix (`-XX`). CQLmatic matches CIDs in lowercase and discards the suffix without verifying the checksum. You can also derive an API-client fingerprint locally:

```sh
./target/release/cqlmatic env identity --cloud us2 --view CONFIRMED_VIEW --credentials-file PATH_TO_PROTECTED_CREDENTIALS
```

This command reads credentials and prints only an `EnvironmentId`; it makes no network request. The `api-client:<SHA-256>` binding identifies the credential account configuration, not a provider-verified CID. Changing the client ID, member CID, or cloud changes the binding. Secret rotation with the same client ID preserves it. A CID supplied by an operator remains an operator assertion when OAuth exposes no CID.

Store the output in a protected local JSON file and copy the identity into your discovery request. Do not use the all-zero illustrative identity in `examples` for execution.

## Credentials

Use a regular, non-symlink credential file. On Unix, its mode must be `0600` or stricter; newly created pack and receipt files use `0600`, and their newly created storage directories use `0700`. On Windows, protect external credential files and lower-level import/discovery outputs with operator-managed ACLs. The setup and inventory workflows keep their state as described in [the security policy](../SECURITY.md). Apart from the credential file's mode, CQLmatic does not check who else can access a path. Accepted credential formats are JSON, `key=value`, or a label followed by its value on the next nonempty line. Recognized labels are `client_id`, `client_secret`, optional `base_url`, and optional `member_cid`.

An approved HTTPS Falcon cloud root is the only accepted `base_url`. It must match the explicit environment. The client does not accept an arbitrary authenticated endpoint. With no file, the explicit variables are `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET`, optional `FALCON_BASE_URL`, and optional `FALCON_MEMBER_CID`.

Never pass secrets as CLI arguments. Keep credential files and query receipts outside tracked source. The query-job lifecycle needs NGSIEM READ and WRITE: `StartSearchV1` uses POST with WRITE, `GetSearchStatusV1` uses GET with READ, and `StopSearchV1` uses DELETE with WRITE. READ alone cannot run this lifecycle. See the [CrowdStrike NGSIEM API reference](https://developer.crowdstrike.com/api-reference/collections/ngsiem/). Parser catalog and definition reads require the separate NGSIEM Parsers: READ scope. A 403 leaves that evidence unavailable; record the gap and continue only with supported contract or observation paths.

## Plan, then execute explicitly

Make a local copy of [the synthetic example request](../examples/discover.request.json), set the confirmed account/view, and choose an authorized absolute UTC window. `environment.view` selects the searchable target; source `repo`, `type`, or both select data within that target. Never replace a confirmed target with `search-all` merely because an example uses it. Select sources explicitly, or set `census=true` to discover repositories/types observed within that window.

```sh
./target/release/cqlmatic env discover --request .local/discover.json
./target/release/cqlmatic env discover --request .local/discover.json --execute --pack .local/pack.json --credentials-file PATH_TO_PROTECTED_CREDENTIALS --receipt .local/discovery-001.json
```

The default command only prints initial probes, deferred stages, and budgets. Execution requires `--execute`, an output pack, and a new receipt path. Discovery uses search jobs; it does not ingest events or modify parsers, rules, dashboards, lookups, or tenant configuration.

### Discovery request reference

The strict version-1 request rejects unknown properties. Inspect `cqlmatic --schema discovery` and the [contract reference](CONTRACTS.md) before constructing one.

| Property | Default and constraint |
| --- | --- |
| `schema_version` | Required; `1`. |
| `environment` | Required `cloud`, `tenant`, `view` binding; must match an existing destination pack. |
| `start`, `end` | Required increasing RFC 3339 timestamps with explicit offsets and a window of at most seven days. Discovery emits the window in UTC with `Z`. |
| `census` | `false`; adds repositories/types observed in the full window to explicit sources. |
| `depth` | Omitted or `full`: the normal field measurement graph. `sources-only`: volume checks only; field/value/contract options must be empty. |
| `sources` | `[]`; select at least one source unless `census: true`. Each scope requires nonempty `repo` or `type` (or both), and forbids `event`. Duplicate selectors fail. At most 100 sources after census. |
| `kind_fields` | `[]`; additional validated discriminator fields, supplementing automatic candidates. |
| `value_fields` | `[]`; unique validated fields for up to 25 sampled values per field/source in its measurement window (normally the recent sample; the whole request for a sparse-source fallback). These are samples, not exhaustive enums. |
| `max_population_fields_per_source` | Omitted or `null`: population selection from the sampled fieldset. Integer `1..4000`: enables stratified discovery and caps selected population fields. |
| `population_fields` | `[]`; source-bound explicit population batches, described below. |
| `contracts` | `[]`; `{source, contract}` parser declarations. Each source must exactly match an explicit `sources` entry; census alone cannot bind a declaration. |
| `max_queries` | `200`; integer `1..1000`, shared by all sources and stages. |
| `max_seconds` | `900`; integer `1..3600`, shared wall-clock budget. |

A `fieldset()` measurement may contain at most 4000 distinct fields. A population cap does not bypass that fieldset limit, source limit or overall job/time budget. Dry-run output contains `schema_version`, `environment`, `initial_probes`, `deferred_stages`, budgets, `is_live: false` and `executes_searches: false`; dependent probes require earlier results and are not all available initially. API execution reports `status`, `active_pack_updated`, `captures` (probe, retrieval time and job receipt) and `diagnostics`; see [contracts](CONTRACTS.md) for the distinction from MCP step output.

At the default `full` depth, a run measures source volume and dataset facets, samples `fieldset()`, counts the known tag candidates in one tag batch, counts field population in chunks with matching denominators, reads one small event sample for [value shapes](#value-shapes), and optionally samples requested values. Every selected source's volume is measured first, in request order; a source with zero events gets no further search. At `full` depth, every source with events is then listed (dataset facet, recent `fieldset()` and any whole-window fallback listing) before any source's tag, kind, population or value measurements. Each source's tag batch then comes before its kind facets and population. With `census: true` the census runs first and alone; requested sources' volumes follow it. Source volume, dataset facets and record-kind facets use the full requested window; source evidence and its provenance retain that window. A full-window census is an observed inventory within that window. It cannot identify quiet or inaccessible sources or certify the entire tenant.

Each run permits at most seven days of search time, 1–1000 query jobs, 1–3600 seconds, 100 sources, and 4000 fields per fieldset measurement. Initial field sampling uses the final 15 minutes of the requested window, or the entire window if shorter. New standalone API runs and newly initialized resumable runs handle a sparse source with positive whole-window volume and an empty recent fieldset by issuing exactly one distinct, source-bound `fieldset()` over the unchanged whole request window. Population, tag and requested value probes for that source then use the whole window, with their own matching counts and provenance. Other sources retain their normal windows. The extra probe consumes the existing job/time budgets; it does not expand the confirmed target or request bounds. A source with zero volume costs only its volume search: the run measures and activates the sources that have events and leaves the quiet source out of the candidate pack, and when every source has zero volume it fails without activating anything. An empty whole-window fieldset, or an empty recent fieldset over a window of at most 15 minutes, for a source with events fails the run safely during the listing stage. Broader or capped results need an explicitly narrowed request; no automatic shard aggregation is performed.

The fallback fieldset supplies schema hints, not populated-field observations or zero rates. Names without qualifying population/tag/kind measurements retain null observed coverage and rate, with the actual whole-window fieldset provenance. Accepted recent and whole-window captures remain separate and replay locally without another remote call. Older format-3 checkpoints retain their original internally bound measurement policy when the fallback policy is absent or false; format-2 checkpoints also retain the legacy graph. Neither completed activation nor terminal failure is reopened by this correction.

Field `coverage.rate` is a fraction from 0 to 1: populated-field count divided by its matching population-query count in the same source scope and window. The denominator comes from that population query, rather than a separate volume or kind-facet count. The pack stores the fraction, not the actual denominator; retain the protected discovery receipt when the counts matter.

The tag batch counts `#event_simpleName`, `#event.dataset`, `#event.module`, `#event.outcome`, `#ecs.version`, `#Cps.version`, `#Vendor`, `#type` and `#event.kind`, then any further tagged kind candidate, with the population query shape: `stats([count(as=total), count(field="#event_simpleName", as=c0), …])`. The probe has `kind: "tag-batch"` and lists its columns in alias order in `fields`. One search holds at most 20 columns; more candidates take another search whose aliases again start at `c0`. The batch covers the final 15 minutes, or the whole window after a fallback listing. An answer must have exactly one row, a positive integer `total` and every alias as an integer from 0 to that total; anything else is refused when it is submitted and when accepted answers are replayed. Its counts decide which kind facets run and which requested kinds count as observed. A selected population field whose exact name and window the batch already counted reuses that count. The remaining selected fields are grouped by their actual window before chunking, so a request window of 15 minutes or less puts recent and whole-window fields in one search. Tag columns that population selection did not choose stay auxiliary observations with a null rate; they take no place under a population cap and are not listed in `measured_fields`. A selected field that needs a whole-window count keeps that whole-window population measurement even when the recent batch found it absent, and within one run a recent zero never hides presence that a whole-window population count or dataset or kind facet saw. Within one window, a later facet that agrees keeps the earlier count and its proof; a later facet that disagrees replaces it without a rate.

### Bounded stratified discovery

Set the optional version-1 request property `max_population_fields_per_source` to an integer from 1 to 4000 to enable bounded stratified discovery through either API execution or the MCP relay. For example, `"max_population_fields_per_source": 128`, `"max_queries": 40`, and `"max_seconds": 3600` bound a single-source run. Omission or `null` retains uncapped population selection; new requests need no property to use the sparse-source fallback described above.

Bounded discovery finishes the tag batch and full-window kind facets before selecting population fields. It chooses the first nontruncated discriminator with more than one value: observed requested `kind_fields` in request order, then `#event_simpleName`, `#type`, `#event.kind`, `event.kind`, `#event.module`, and `#event.dataset`. The full-window dataset facet supplies the last candidate without another query. A 50-row record-kind facet is marked truncated and cannot supply strata.

For that discriminator, discovery selects at most ten values with positive counts of at most 50,000 events, ordered by ascending count and then value. Each selected value gets a full-window, literal-filtered `fieldset()` probe. The renderer escapes literal values, including `*`; no raw filter fragment is accepted. Fields found by these probes join the recent sampled fields as candidates.

Population selection puts observed requested kind and value fields first, then fields found only in full-window listings, then fields in the recent sample. When candidates exceed the cap (20 in Quick mode), each listing group prioritizes normalized analyst fields, other data fields, metadata and tags that need counts, then tags already counted for that window. A cap too small for the observed requested fields fails the run. Direct tag/kind evidence may add metadata fields without population rates. Fields only listed by `fieldset()` are documented namespaces, with no current populated-field proof and a null rate; separate declarations and actual tag/kind/population measurements retain their own evidence. A capped refresh preserves previous records and dates outside the fields actually measured. A new listing does not replace an earlier positive or negative measurement. Explicit parser declarations retain their separate declaration evidence.

Existing sampled fields normally keep source-wide population measurements over the final 15 minutes. Newly discovered selected fields and selected sparse-fallback fields get source-wide population measurements over the full request window. Those queries contain no kind filter: a kind's fraction of source volume is never used as field coverage. Each field and its provenance retain the corresponding population window. Population probes measure at most 20 fields each; splitting recent and full-window fields requires at most eight population probes for a 128-field cap. With the standard candidates, three initial base probes, an optional sparse-source fallback, one tag batch, up to five kind facets, ten rare-kind fieldsets and one value sample fit the 40-query single-source budget. Additional requested discriminators or value facets consume that same budget.

Malformed dataset or kind facets, invalid counts, unrepresentable discriminator strings, timeouts, incomplete results and exhausted budgets fail closed. Dataset rows must carry a string `#event.dataset` and an explicit nonnegative integer `events`; rows are never silently discarded. No automatic sharding or partial replacement follows a failure.

`value_fields` opts into bounded value facets. Values are stored as samples, with their field identity and provenance. A requested field absent from one selected source may return an empty facet without aborting other source measurements; malformed nonempty results still fail. A top-value facet does not certify an exhaustive enum or a globally exact ranking. Packs and receipts can contain sensitive field names and values, so keep them protected.

Discovery automatically probes generic record-kind candidates (`#type`, `#event.module`, `#event.kind`, `event.kind`, `#event_simpleName`) when present. A source whose type selector is literal text needs no `#type` facet search: its facet is that type with the source volume, and the volume search over the full window is the proof that `#type` is present. A type containing `*` is matched by an anchored regular expression and keeps its facet search. In Full mode, an `#event.dataset` facet requested in `kind_fields` comes from the source's dataset listing when that listing has fewer than 50 rows, ordered by descending count and then value, while the source's `datasets` keep the listing order; with 50 rows or more it takes its own facet search. Source relationships retain sampled `record_kinds` facets; these do not prove an exhaustive type inventory. If a source uses another discriminator, add it to the request's `kind_fields` array and refresh the pack. `kind_fields` supplements the generic candidates without changing query semantics. Ordinary queries spanning multiple or incompletely sampled kinds continue with informational `CQL_RECORD_KIND_NOTICE`. With `--require-observed`, unresolved kinds produce `CQL_RECORD_KIND_AMBIGUOUS` and require context: select one exact kind, use the applicable event selector, or group by kind before field-changing/aggregating steps. Explicitly accepted strict mixing retains a warning via `--accept-mixed-record-kinds` or `context.accept_mixed_record_kinds`.

### Explicit population batches and targeted refresh

Use `population_fields` when particular fields need population measurements rather than automatic selection. For example, this request fragment targets one explicitly selected synthetic source:

```json
{
  "sources": [{"repo": "synthetic_repo", "type": "a"}],
  "population_fields": [
    {"source": {"repo": "synthetic_repo", "type": "a"}, "fields": ["user", "#type"]}
  ]
}
```

This is a fragment, not a complete request. Each selection must match an entry in `sources` exactly, including `type`. Census-discovered sources alone are insufficient. Select each source at most once; its nonempty field list must contain unique valid field names, at most 4000 and no more than the configured population cap. `#field` and `field` are separate namespaces.

With no stratification cap, this list replaces that source's automatic population selection. With a cap, the tag batch, kind facets and rare-kind fieldsets still run; the explicit list replaces tier-based selection and must include every directly observed requested `kind_fields`/`value_fields` field. Fields found in the recent sampled fieldset use the final 15 minutes (or shorter request window); selected fields not found there use the full request window, even if discovered by a rare-kind fieldset. All population counts remain source-wide with a matching denominator, never the discriminator-filtered count. Population queries contain at most 20 fields each. The tag batch and value samples keep their recent windows; kind facets, source volume and dataset facets retain the full window.

Source `evidence.measured_fields` records the exact population batch measured by a run. Existing fields outside that batch retain their records and original evidence dates unless a separate qualifying auxiliary measurement updates that exact field. A field actually measured as zero remains current negative evidence, including auxiliary measurements with a null population rate. Newly listed fieldset namespaces can be retained without a population rate or observation claim. A general source refresh without a measured-field batch can mark previously known fields absent from its candidate as historical. Inspect field provenance and observation windows separately from source-wide evidence.

### Value shapes

At `full` depth, a source with events whose selected population fields include an eligible data field takes one more search, `kind: "value-sample"`: `head(10) | select([...])` over the same source selector, projected onto at most 20 of those fields and listing them in `fields`. Eligible fields are data fields, not `#` tags, other than `@rawstring` and names containing `*` or `[]`. An explicit `population_fields` list keeps its own order. Otherwise fields whose last name component is `destination`, `source`, `ip`, `address`, `user`, `username`, `name`, `timestamp`, `time`, `url`, `hostname` or `path` come first, then other names starting with a lowercase letter or `_`, other names, and `@` metadata, each in name order; so `destination.ip` and `Vendor.destination` both come before an unrelated `status`. A field left out of a capped selection is not sampled. The search covers the final 15 minutes of the window, or the whole window after a sparse-source fallback. Sources-only runs, quiet sources and sources without an eligible selected field take no sample.

An answer may hold up to 10 event objects with the projected fields and the host metadata `@timestamp`, `@timestamp.nanos`, `@id`, `@ingesttimestamp`, `@timezone`, `#repo` and `#type`; a returned `#repo` or `#type` must equal the source's selector. Any other column, a row that is not an object, or more than 10 rows is refused like any unusable answer, and nothing is activated. Missing projected columns and empty answers are accepted and add nothing.

CQLmatic gives each nonempty sampled value one structural tag and stores only the tags, as the field's `value_shapes`: a sorted list of at most eight. If more than eight are seen, the alphabetically first eight are kept, whatever order the values arrive in. Rows of a requested `value_fields` facet with a positive count add their tags too. Sampled values never enter the pack: `data.values` holds only the values requested by `value_fields`. As for every search, the protected receipt or checkpoint keeps the raw answer. A field without hints has no `value_shapes` property.

| Tag | Written form |
| --- | --- |
| `bare_ip` | An IPv4 or IPv6 address, such as `192.0.2.10` or `2001:db8::1` |
| `ip_with_port` | An IPv4 address with a port, or a bracketed IPv6 address with a port, such as `192.0.2.10:53` or `[2001:db8::1]:443` |
| `cidr` | An address with a prefix length, such as `192.0.2.0/24` or `2001:db8::/32` |
| `domain_user` | A domain-qualified account, such as `SYNTH\analyst` |
| `email` | An address such as `analyst@corp.example` |
| `url` | An absolute `http` or `https` address with a host |
| `hostname` | A dotted name ending in an alphabetic label, such as `auth.example.com`; a name ending in a common file suffix such as `.exe` or `.txt` is `text` |
| `windows_path` | `C:\…`, `\\server\share`, `\…`, `.\…` or `..\…` |
| `posix_path` | `/…`, `./…`, `../…` or `~/…` |
| `iso8601` | An RFC 3339 timestamp with seconds and an explicit offset |
| `epoch_s`, `epoch_ms` | A 10-digit or 13-digit whole number between 2001-09-09 and 2099-12-31 in seconds or milliseconds |
| `integer`, `decimal`, `boolean` | A number or `true`/`false`, as a JSON value or a string |
| `uuid`, `mac_address`, `hex_hash` | A canonical UUID, six hex octets separated by `:` or `-`, or a hex digest of 32, 40, 64, 96 or 128 digits with at least one letter |
| `array`, `object` | A nonempty JSON array or object |
| `text` | Any other nonempty string |

Read the hints before choosing a grouping or join key. For example, a synthetic source has `destination.ip` with `["bare_ip"]` and `Vendor.destination` with `["ip_with_port"]`: `groupBy([destination.ip])` counts by address, while grouping by `Vendor.destination` splits one address across its ports. A field with `["bare_ip", "ip_with_port"]` holds both forms. `domain_user` includes a domain qualifier; `text` does not show that a value is a bare account name. Ten rows can miss a form, so a missing tag says nothing about other events, and a field from an older pack or an unsampled field has none. The hints are offline structural clues: they set no data type, coverage or array shape, change no grounding decision, and do not predict parser types, field prevalence or query correctness.

## MCP discovery

If an authorized agent has the read-only `falcon_search_ngsiem` MCP tool, it can relay discovery probes without supplying Falcon API credentials to CQLmatic. Keep the request, resumable state, pack, receipt and **raw** MCP responses in protected, untracked storage. Start with an explicitly bound request, authorized absolute UTC window, selected sources or census and finite budgets:

Discovery inventories whole repository, type-only or repository/type sources; it does not accept event-scoped sources (a single `#event_simpleName` inside a repository). Very large multi-event repositories can list thousands of fields in the sample window, requiring many population probes in uncapped mode. Use bounded stratified discovery to select a finite population sample, narrow by type, or consult the bundled standard field catalog (`cqlmatic catalog --standard cps|ecs`; predictions, not tenant observations).

Answer files are parsed fail-closed: error, timeout and completeness indicators (including inside `metaData`/`metadata`), unknown top-level keys, non-object rows, duplicate JSON keys and results of 10,000 rows or more cannot become accepted evidence. In format 3, unrecognized rejected results retain their exact bytes, hashes and diagnostics in `cleanup-pending`, because rejection does not prove remote termination. The working pack stays unchanged. Format-2 runs retain their legacy terminal `failed` behavior.

```sh
cqlmatic env discover --mcp --request .local/discovery.json --state .local/state.json --pack .local/pack.json --receipt .local/receipt.json
cqlmatic env discover --mcp --state .local/state.json --dispatch PROBE_ID
cqlmatic env discover --mcp --state .local/state.json --answer PROBE_ID=.local/probe-result.json
```

The first call initializes the loop. For each `needs-probes` response, retain its exact arguments and reserve one probe with `--dispatch` before the host invokes it. Settle that attempt before dispatching another. Invoke only the returned `falcon_search_ngsiem` arguments and **save the result exactly as received before `--answer`**, without edits. If the server requires tool discovery first, follow its contract. Repeat until `complete` activates the pack (exit `0`), pending work requires attention (exit `3`), or `failed` reports an error (exit `2`). Do not reinterpret a timeout as an empty result. Provenance uses `mcp-observation` with `observed-only` coverage; CQLmatic did not start or stop these MCP jobs and cannot attest result completeness. The [MCP companion guide](MCP-COMPANION.md) covers the agent's construction, execution and post-execution handoff. The authenticated API path above remains available.

## Cancel and resume discovery

New MCP runs use checkpoint format 3. Native API execution opts into the same durable lifecycle by supplying a new `--state` at initialization:

```sh
cqlmatic env discover --execute --request .local/discovery.json --state .local/native-state.json --pack .local/pack.json --receipt .local/receipt.json --credentials-file PATH_TO_PROTECTED_CREDENTIALS
cqlmatic env discover --execute --state .local/native-state.json --resume --credentials-file PATH_TO_PROTECTED_CREDENTIALS
```

The checkpoint binds the original request, cloud/account/view, sources, UTC window, output paths and starting pack. It saves each dispatch charge before a search, each known native job ID before polling, and accepted captures before another probe. Resuming reuses accepted captures locally and retries only unresolved work after safe cleanup. Retries consume additional attempts; local replay does not. Active host/tool/model time counts toward the original per-run budget, while safely paused time does not. Neither pause nor resume renews the limits of at most 1,000 attempts and 3,600 active seconds. A pause never activates a partial pack.

For a running native process, press Ctrl-C in its owning terminal. The handler requests cancellation; the current bounded HTTP operation may need to settle before CQLmatic stops the exact known job and saves `paused`. An independent command cannot signal that owner: `--execute --state FILE --cancel` returns `PACK_BUSY` while it holds the checkpoint. A lost or unconfirmed job leaves `cleanup-pending`. Native `--execute --state FILE --resume` first attempts cleanup of a saved known job ID; an ambiguous start without a usable ID blocks automatic recovery. `HTTP_START_AMBIGUOUS` includes request-timeout/server/gateway failures after dispatch, as well as unreadable successful responses; `HTTP_START_REJECTED` records a definite rejection. Older generic `HTTP_STATUS` start failures remain unresolved even if they carried a non-start marker. Forced termination can prevent cleanup, so inspect saved state before retrying.

For MCP, the host owns the remote call. Cancel queued work and later resume with:

```sh
cqlmatic env discover --mcp --state .local/state.json --cancel
cqlmatic env discover --mcp --state .local/state.json --resume
```

With no dispatched attempt, cancellation saves `paused` immediately. With an outstanding call it saves `cancel-requested`: **Cancel requested; current search finishing.** CQLmatic cannot stop a hosted search whose job ID or cancellation operation is unavailable. Let that bounded call settle, save its entire response, and submit the original `--answer`; an accepted result is retained and the run becomes paused without dispatching more work. Stopping local waiting is not proof of remote cancellation or cleanup. A lost call or unrecognized rejected result remains unresolved until an acceptable original successful result or bound terminal cleanup evidence exists. A client wait ending without a tool answer or a malformed response does not establish cleanup. Rejected bytes and diagnostics remain retained after settlement; retries consume another attempt.

When the host can attest that the exact attempt was cancelled and cleanup completed, save a protected strict report and import it with `--settle-cancelled PROBE_ID=FILE`. Its fields are `schema_version: 1`, the saved `request_sha256`, `probe_id`, `repository`, `query_sha256`, `start`, `end`, exact `dispatched_at`, `outcome: "cancelled"`, `cleanup: "confirmed"`, and `caller_assertion: "exact-host-attempt-terminal-cleanup"`. These values must bind the original saved attempt; never invent them or edit the checkpoint. CQLmatic retains the report bytes/hash as caller-attested evidence, not independent provider proof. Settlement saves paused state; use `--resume` separately. Native cleanup uses the real API job ID instead of this report.

`paused`, `cancel-requested`, `cleanup-pending`, `needs-probes` and `activation-blocked` return exit `3`; inspect the status and diagnostic before continuing. Exhausted budgets remain failures; an unrecognized rejected hosted result leaves its dispatched attempt unresolved in `cleanup-pending`. Legacy checkpoint formats retain their existing deadline/failure behavior and cannot acquire pause/resume allowances. API execution without `--state` keeps its existing final-receipt workflow.

A valid, complete original MCP response received after the active-time budget expires closes that exact attempt while the run remains failed with `MCP_DEADLINE`. Its bytes are retained for lifecycle evidence; they do not become accepted discovery measurements. Once every attempt is safely terminal, an explicit new bounded run may be prepared. Error, partial, capped or malformed responses still require cleanup reconciliation.

Native activation can replay a complete set of accepted captures locally after the search budget expires, including after an explicit resume. This performs no new searches and renews no allowance. Missing captures still require the original remaining budget; changed activation artifacts or inventory predecessors remain blocked.

Completed format-2 checkpoints from versions `0.1.0` through `0.1.5` can remain as inventory history after an upgrade when their target, saved captures, activation intent, pack and receipt still validate. Unfinished or incompatible history blocks new inventory searches. Executing or resuming any checkpoint still requires its producing executable version.

## Declarations and observations

An optional `contracts` entry binds a supplied parser contract to an explicitly selected source. It records declared fields, tag conversion, arrays, original retrieval date, and optional source hash. No parser assignment is guessed from a similar name. Available parser metadata can be read explicitly:

```sh
./target/release/cqlmatic env parsers --environment .local/environment.json --credentials-file PATH_TO_PROTECTED_CREDENTIALS --limit 50
./target/release/cqlmatic env parsers --environment .local/environment.json --credentials-file PATH_TO_PROTECTED_CREDENTIALS --id PARSER_ID --template
```

Field namespaces remain distinct. A data field `event_simpleName` does not establish a tag `#event_simpleName`. Discovery uses `unknown` for unmeasured types and `null` for undeclared array shape. A field listed by `fieldset()` can still have zero population in the matched sample. Without a parser declaration, a positive population measurement for `items[]` or a direct member such as `items[0]` can ground a strict array read. It establishes membership in that sample. The element type and presence at other indices remain unknown.

## Import and inspect

```sh
./target/release/cqlmatic env import --from .local/snapshot.json --out .local/pack.json
./target/release/cqlmatic env import --from PATH_TO_LEGACY_CORPUS --environment .local/environment.json --out .local/imported.json
./target/release/cqlmatic env inspect .local/pack.json --field user --source example_repo
```

Native imports validate format, profile, identity, digest, record shapes, and references. Legacy import accepts the pinned NG-SIEM JSONL records from a directory containing `sources.jsonl`, `fields.jsonl`, `provenance.jsonl`, and optional `values.jsonl` / `annotations.jsonl`, or its `environment` child directory. An explicit environment binding is required because legacy files do not carry the native account identity.

Choose an output path separate from the native input, environment file, and every legacy corpus component. Import refuses an output path that resolves to an input or to a reserved legacy component path, including optional components that do not yet exist. Use `--replace` to replace a separate existing output. Imported declared-only or historical records do not become observed evidence.

Source names are display labels and may equal a selected type. The source's `selectors.repo` and `selectors.type` identify its repository/type scope. `env inspect --source` matches an exact source ID, display name, or repository selector; it does not directly match the type selector. Prefer the source ID to avoid ambiguous labels. Field rows show the [value shapes](#value-shapes) of their stored hints and stored values, plus, when the inventory is read, those its saved search observations recorded for the same field of the same repository/type source. The default and summary views also show `inventory_source_id` when the repository/type selector maps directly to inventory. Use it for inventory actions. A filtered view reports matched source and field counts, and compact views count omitted fields and values.

The inventory workflow's `import-pack` action defaults to `append`. It adds compatible history, accepts older disjoint records, and refuses differing records under the same ID. Use `"mode": "update"` to revise matched records. Update can replace the entire selector on a source without discovery measurements. To remove an imported restriction on such a source, convert a minimal JSONL pack with the current source name and selectors without that restriction. The `fields.jsonl` file may be empty. Import the resulting native pack with update mode.

Sources with discovery measurements keep their selectors. When restrictions differ, the update applies only the source name and description. Within the same scope, qualifying observations are ordered by window end, window start, and retrieval time. Prior snapshots remain available. A pack can store one observation for a source or canonical field identity, so losing observations are reported instead of attached to the retained record. Full replies include the complete `not_applied` list, summary replies show the first 20 entries and the total, and brief replies contain counts only. See [inventory imports](INVENTORY.md#imports-and-query-writing).

The persistent inventory supports Full mode by default and an opt-in Quick mode selected through Settings or `set-discovery-mode`. Returning to Full retains existing packs, source/parser records, leads and saved-query observations while reevaluating Full requirements. Quick scouting requires an explicit chosen view or `search-all`, an authorized UTC window, and a one-query host budget of `max_seconds: 1..600`. Its budget is emitted separately from MCP arguments and must be enforced by the host; CQLmatic cannot enforce a relayed scout deadline. Discovery then uses a confirmed selected-source target and finite query/time limits checked by the CLI during relay steps. Sources-only performs volume checks; sources-and-fields uses a 20-field population cap with the existing stratified measurements. Its completion flag is limited to the chosen scope/depth. See [inventory mode and evidence details](INVENTORY.md#full-and-quick-discovery).

Basic accepted queries in confirmed Quick mode can save source/input-field leads without a pack or search. `--inventory-state FILE` chooses a protected Full or Quick state for `generate`, `check` and `assess`; the default is the local inventory. `CQL_QUICK_TARGET` identifies supplied environment context in either mode, and `CQL_QUICK_LEADS` identifies new Quick suggestions. Full mode and assessment never capture leads. Leads remain unverified and do not change observation status or complete discovery.

The separate `import-query-observations` inventory action accepts protected exact query/result files and the caller's explicit query/result/target/window assertion. It records direct positive field counts with hashes and original-file references; it copies no raw bytes into state and does not rewrite the pack. Derived/aliased/aggregate/join results, incomplete responses and empty evidence are rejected; `0` and `false` remain positive values. From a selected confirmed inventory, the validated ledger can support strict grounding without a pack for its exact positive fields, source and target. It cannot supply unrelated fields, override later or unordered contradictory pack measurements, or remove strict record-kind requirements. A negative source or field without a qualifying record window linked to matching measurement provenance requires a query observation whose window starts strictly after the snapshot date. Qualified dated negatives retain their original ordering when repackaged; stale markers still require a window after the snapshot. Both modes can fill missing target context while respecting explicit identities. The caller assertion is not independent proof of execution or provenance. See [saved-query observations and unverified leads](INVENTORY.md#saved-query-observations-and-unverified-leads) for the action and limitations.

### Offline observation example

The three files in [examples/legacy-observation](../examples/legacy-observation) contain one synthetic source, one data field `user`, and one provenance record. The all-zero identity in [examples/environment.json](../examples/environment.json) is illustrative. These commands are an offline import and check demonstration, with no tenant contact:

```sh
./target/release/cqlmatic env import --from examples/legacy-observation --environment examples/environment.json --out .local/example-observation.json
./target/release/cqlmatic env inspect .local/example-observation.json --source env:repo:example_repo --field user
./target/release/cqlmatic check '#repo=example_repo | user=* | count()' --pack .local/example-observation.json --require-observed --json
```

For operational use, create protected local input files with your explicit environment identity and actual source selectors, field namespace, and observation evidence. Preserve original retrieval dates and bounded observation windows. Use `inventory_status: "observed-only"`, source `evidence.observed: true`, field `evidence_kind: "observed"`, and field `coverage.observed: true` only when the underlying evidence supports them. The example's labels and synthetic evidence do not establish anything about a real deployment.

The provenance validator accepts these values:

| Property | Accepted values | Values that can qualify as deployment observation evidence |
| --- | --- | --- |
| `source_type` | `official-docs`, `mcp-observation`, `console-export`, `ngsiem-api`, `manual-curation` | `mcp-observation`, `console-export`, `ngsiem-api` |
| `coverage_status` | `complete`, `partial`, `declared-only`, `observed-only`, `reconciled`, `stale`, `unavailable`, `incomplete`, `error` | `complete`, `observed-only`, `reconciled` |

Strict grounding needs at least one qualifying type/status pair among the provenance references of **both** the selected source and the matched field. A qualifying record may coexist with retained stale or nonqualifying records. Source inventory must be `inventoried`, `observed-only`, or `reconciled`, with no explicit `evidence.observed: false`. The field must be observed, with no explicit `coverage.observed: false`. Historical `not-reobserved` fields and stale sources remain ineligible; source selectors, tag/data namespaces, array shape, and unambiguous field matching still apply.

In strict mode, a single namespace at the query's exact repository and type scope resolves overlapping field namespaces. An exact namespace has no event family and has either no sourcetype or a sourcetype equal to its type. Pack evidence must come from that namespace to ground the field. If no namespace is exact, narrow the query to a listed selector or measure the field at the query's scope. If more than one namespace is exact, select the intended snapshot or update the other. A source with a named event family must match the exact `#event_simpleName` filter and every positive literal `in(#event_simpleName, values=[...])` in scope. Consecutive filters can narrow earlier reads in the same block. Each listed family is a possible match, and `ignoreCase=true` compares ASCII names without regard to case. After a `case` with differently filtered arms, grounding keeps only restrictions inherited by every arm.

There is no age cutoff: retrieval dates are preserved and the operator judges recency. Import validates record structure and references, not whether an observation occurred. Changing labels cannot create evidence or turn a declaration into a deployment observation.

## Refresh and failure behavior

Legacy API execution without `--state` holds the pack writer lock from preflight through measurement and activation. Resumable native execution holds its checkpoint lock while it runs; MCP holds that lock for each CLI invocation. Initialization and activation also lock pack/receipt outputs. A competing writer can report `PACK_BUSY`; readers can continue inspecting the current file. Resumable runs bind the exact starting pack and recheck it under the activation lock. A changed pack blocks further searches and activation, while an original returned capture can still be retained and a known native job can still be cleaned up. Legacy MCP activation retains its existing same-environment merge behavior. Activation bytes are frozen before replacement. Completed selected sources merge into the snapshot. Untargeted records, annotations, parser dates, and historical values remain. When a general source refresh replaces prior source proof, a previously known field absent from the candidate is marked `not-reobserved` if it has no newer qualifying measurement than the omitting refresh, rather than deleted or presented as newly observed. When prior source proof is retained instead, omitted fields preserve their observation and history status; explicit field measurements still follow their own ordering. A bounded `measured_fields` batch preserves existing fields outside its measurements. A field ID cannot be reassigned to another source, path or tag/data namespace. Discovery treats tagged paths with and without a leading `#` as the same field, folds duplicates only when the new measurement supersedes each one, and retains undated negative field evidence with a `FIELD_MEASUREMENT_NOT_APPLIED` warning when a contradictory measurement starts at or before the retained snapshot timestamp. A `sources-only` run records optional `evidence.discovery_depth: "sources-only"` and preserves all earlier fields and values; volume evidence cannot replace field evidence.

Activation still requires a snapshot newer than its predecessor. Source and field updates check their own measurement windows and retrieval dates; contradictory observations require a newer qualifying measurement in either direction. A newer snapshot timestamp cannot promote backdated, tied or unorderable contradictory evidence. Older consistent source measurements preserve prior proof. Source restrictions must stay compatible. A `sourcetype` exactly equal to `type` adds no restriction. Any distinct `sourcetype` or `event_family` must agree between snapshots for a matching repository/type. A matching source keeps its retained record ID and labels. When another retained source holds a generated ID, discovery assigns stable replacement IDs to the new source and its colliding field and value records. Fresh parent references follow the final source IDs. Retained negative or stale source evidence requires a newer qualifying source measurement for recovery. Stale or not-reobserved markers and negatives without an orderable measurement require the new window to start after the retained snapshot date. Null or missing source observations cannot clear retained negative or historical source evidence. Ordering conflicts reject activation without replacing the previous pack; changing metadata alone cannot supply proof.

An empty census, quiet source, missing count, timeout, cancellation, truncation or exhausted budget prevents candidate activation; non-blocking `FIELD_MEASUREMENT_NOT_APPLIED` warnings still complete activation and are recorded in diagnostics and the receipt. A safely cancelled resumable run can retain accepted evidence in paused state as described above. Legacy API failures after search execution begins are recorded in the reserved receipt; its credential/client preflight failures remove the empty reserved receipt. Resumable execution instead checkpoints progress and cleanup before activation. API activation or receipt-write failures require inspecting `active_pack_updated` and diagnostics because replacement may already be visible. Unrecognized format-3 MCP evidence rejection retains the exact result and diagnostic in `cleanup-pending`, with no receipt before activation. Resolve that same remote attempt before resuming; a new state path does not resolve it. Format-2 MCP evidence failures retain terminal `failed` state and accepted answers. Initialization or file I/O errors can occur before state is persisted. A corrected run after terminal failure requires new state and receipt paths and confirmation that earlier remote work is settled; do not edit state or replay the whole batch blindly. See [MCP recovery](MCP-COMPANION.md#relay-a-bounded-discovery-run) and [troubleshooting](TROUBLESHOOTING.md).

Recognized final answers from the hosted search tool end a format-3 MCP attempt as `timed-out`, `not-started` or `failed-after-start`; a completed list that cannot supply the required measurement ends it as `completed-unusable`. Exact terminal bytes and their hash are retained separately from accepted evidence. The run pauses, the attempt stays charged, and an explicit resume is required before another dispatch. Resume emits the same unaccepted probe. A cutoff does not prove the remote job stopped: at most one leftover job per cut-off attempt may overlap later searches. A missing answer or client wait without a tool answer keeps the attempt unresolved and blocks further dispatch. An unrecognized error shape or wording, malformed or incomplete response leaves it in `cleanup-pending`. Resolve that same attempt with an acceptable original successful result or exact bound cancellation report before resuming. Under the retained-run rules, a format-3 MCP checkpoint from 0.1.6 or 0.1.7 with exhausted active time and one distinct final answer can stop blocking other inventory searches, while lifecycle actions require its producing release. See [hosted search outcomes](MCP-COMPANION.md).
