# CQLmatic v0.1.17

You can now use completed native searches to update an inventory, see which fields still need measuring, and review related parser lines together. Query checks explain when a map is incomplete. Search capture can recognize populated grouping keys and show which accepted fields appeared in the results.

## Discovery and inventory

- To credit a completed native run, use `import-pack` in `update` mode with `pack_file` and `native_proof_file`. CQLmatic checks the saved evidence offline. A pack alone still carries no proof of a completed inventory run. Use `prepare-native-residual` for the remaining population measurements.
- A qualifying native search-all census can supply scout evidence through `import-native-scout`. For a census without pack activation, start with `prepare-native-scout`.
- On a wide source, set `partial_listing: true` to bound the listing or use it with `population_fields` to measure specific names directly. Status separates listed-only, measured, observed, measured-zero and declared fields. An omitted name does not prove absence.
- On a sources-only census, `skip_conflicts: true` keeps incompatible sources intact and reports them individually. If all sources conflict, the result is `no-change`. Updates also preserve inherited tag aliases and explain when new evidence cannot replace a retained observation.
- Inspect flagged parser lines and review groups against the same parser snapshot. A declaration alone cannot satisfy an observed-field requirement. Local batches still commit together.

## Query checks and hooks

- Use `check --json --brief` for compact diagnostics. For long field lists, follow the continuation returned by `env inspect` or use `env inspect --source ID --full` to get every matching record.
- An ordinary inventory check can warn about an unlisted field when the source listing is incomplete. Measured negatives retain their evidence window and suggest a targeted refresh. Query-only hints stay separate from confirmed inventory work.
- An unused, valid acceptance is advisory. Invalid directives still block. A named regex capture remains visible when the pattern exceeds the conservative repetition limit.
- A populated, unchanged group key or selected column can inform later checks within its supported scope. A field missing from a sample remains uncertain. Use `status --guard-events FILE` for explicitly recorded hook outcomes. Silent execution alone cannot establish that a guard ran.

## Upgrading and recovering work

Back up the state directory and finish or settle outstanding jobs with their original executable. Version 0.1.17 reads supported 0.1.16 history, including completed native checkpoints. A standalone 0.1.16 receipt lacks the bindings needed for adoption. Use the original version to continue an older checkpoint.

For a saved native start without a job ID, inspect `--cleanup-status` and export a protected lookup with `--write-lookup FILE`. Leave cleanup pending unless you can identify the exact attempt and establish its terminal outcome. The optional `--audit-correlation` flag prefixes new saved native queries with a per-attempt comment for audit lookup. Protected lookups keep the original query digest and separately record tagged query text. On Falcon NG-SIEM, use Audit Query Activity or `audit_view` where available to match the exact attempt, then obtain separate terminal proof. Receipt or zero results alone cannot settle cleanup.

After changing the executable path, reinstall hooks with the original client, server and state settings, then run `env capture --check` for guard installations. See [setup](docs/SETUP.md), [discovery and recovery](docs/ENVIRONMENT.md) and [inventory](docs/INVENTORY.md).
