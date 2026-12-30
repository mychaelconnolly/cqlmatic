# CQLmatic v0.2.0

CQLmatic now stops more queries that would run but answer a different question, such as conditions written as in SQL or another search language. The message often shows the form to write instead. It also accepts many correct queries that it used to refuse.

Maps of your environment show more: more field names, when each source last sent an event, and which values some event fields hold. A mapping run relayed by your agent keeps its answers when its time is up.

Before you upgrade, finish open mapping runs and copy your inventory folder. After you map with this release, earlier releases can no longer open that inventory. Some saved queries that passed now need a fix.

## What is new

- **Borrowed syntax no longer passes as a text search.** `user.name is null`, `status between 400 and 499` and `fillnull value=0` used to be `ready` and searched the event text. They now need a fix, and check shows a CQL form.
- **More filters that cannot work as written are stopped**, such as `user=alice user=bob`, which matches nothing, and `a!=x or a!=y`, which matches everything. A regex that keeps the doubled backslashes of copied JSON text, such as `path=/Temp\\\\tool/`, is stopped too.
- **Error messages show the repair.** For `count() as n`, check said "Unconsumed CQL syntax." Now it says "Write `count(as=n)`." If a step reads a field that an earlier step left out, the message lists the available fields.
- **Correct queries that were refused now pass**, such as `groupBy(account, region, limit=max)`, `error (status=500 or status=503)` and the regex `/[^/]+/`.
- **Checks use more of your map.** After a new discovery run, they warn about a value that the source did not send, such as `event.action=LOGIN` where the source writes `USER_SESSION/LOGIN`. They can also point to a second repository with the same type of source.
- **Maps list more fields.** For a source with at most 50,000 events, discovery lists the fields of the whole window instead of the last 15 minutes. It lists up to 20,000 names per source, up from 4,000.
- **Mapping runs are harder to lose.** A run that your agent relays now pauses at its time limit, and you can give it more time instead of starting again. Discovery also asks about the account when events belong to an unfamiliar one.
- **Generated queries keep more rows.** A typed sort without a limit kept at most 200 rows. It now uses the limit of your platform.
- **Fewer problems in PowerShell.** CQLmatic now reads files that Windows PowerShell saved as UTF-8 with a byte order mark. Letters such as `é` stay intact when PowerShell reads its JSON output.

The [changelog](https://github.com/mychaelconnolly/cqlmatic/blob/v0.2.0/CHANGELOG.md) has the complete list.

## Before you upgrade

- **Finish open discovery runs** with the release that started them. 0.2.0 cannot continue them, and an open search blocks new runs.
- **Copy your inventory folder.** Earlier releases cannot open a map that 0.2.0 wrote, or an inventory after 0.2.0 has, for example, prepared a scout, completed a discovery run or recorded a quiet source.
- **Map your sources again.** Earlier maps still work, but their field lists now count as samples. An unknown field name often gets a warning where it used to stop the query. A new run gives a complete list for sources with at most 50,000 events, and more names where a list was cut at 4,000.
- **Describe each source.** A finished Quick map reports `quick_scope_complete: false` until each source has a [short description](https://docs.cqlmatic.dev/inventory/#describe-each-source). This needs no new run.
- **Update each client.** Install the agent skill and the [search guard](https://docs.cqlmatic.dev/setup/#check-each-search-before-it-runs) again, then run `cqlmatic env capture --client CLIENT --server SERVER --check`. A guard that still starts 0.1.20 works without your map once it cannot open the inventory. Replace any copy of `guard_observer.py`.
- **Check saved queries again.** A `ready` query can be `needs-fix` or `invalid`, with exit code 1. Some `unsupported` answers are now `invalid`. Some warnings have a new code, so an old `// cqlmatic accept CODE` comment may not cover them.
- **Check scripts that read exit codes.** `check query.cql` now exits 2 and asks for `--file`. `env capture` exits 1 if the client's hooks are switched off (`--check`) or cannot be removed (`--hooks none`). A resumed native run that waits for settlement exits 3 instead of 2.

If npm still shows an earlier version, [install from GitHub](https://docs.cqlmatic.dev/setup/#install-from-github).

## Technical details

- **Platforms:** macOS on Apple silicon and Linux x86_64 (glibc 2.34 or newer) through npm, Windows x86_64 as a ZIP. npm needs Node.js 22.23.4, 24.22.1, 26.12.1 or a later patch.
- **Clouds:** discovery adds US-3, SA-1, US-GOV-1 and US-GOV-2.
- **Options:** `check --param`, `env discover --max-seconds` and `--no-audit-correlation`. Saved native runs now tag searches for audit lookup by default.
- **Inventory actions:** `confirm-quiet-source`, `import-quiet-run`, `make-default`, `restore-default`.
