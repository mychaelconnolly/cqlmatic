# Setup and authentication

With a [supported, patched Node.js release](../README.md#try-v0117) on macOS Apple silicon or Linux x86_64, use `npx cqlmatic@0.1.17 setup` from outside a CQLmatic source checkout. Use your source-built executable inside that checkout: npm can select the local package, which has no bundled executable. The npm package runs the native executable on demand without installing a global command. The guides use `cqlmatic` as shorthand for that pinned command or your standalone executable. Linux requires glibc 2.34 or newer and `libgcc_s.so.1`. Windows x64 uses the [release ZIP](#install-on-windows); other architectures use a [source build](DEVELOPMENT.md).

Run `npx` in a foreground terminal. For unattended process supervision, use the native executable directly: npm can add stderr notices, and cancellation directed only at its parent PID may not reach the command. See [input and output rules](../USAGE.md#input-and-output-rules).

Run `cqlmatic setup` in a terminal. Choose an agent and Falcon cloud. The named native adapters preview the exact host configuration action when they can perform it safely and ask for confirmation. Codex, VS Code Local and Claude Code require local executable detection; the shared Copilot configuration adapter does not. The `external` selection tracks a guided path for other capable agents. Rerun to resume. `cqlmatic setup --json` reads saved status without prompting, probing clients, reading client configuration, or creating state. Automation uses `--request FILE --json` and `cqlmatic --schema setup`; see [contracts](CONTRACTS.md) and [setup examples](../examples/setup/README.md).

Invalid selections, unsupported host capabilities, stale confirmations and rejected report files return to the interactive menu after reporting the action error. State protection, state integrity, persistence and terminal I/O failures stop the wizard. A failed native action still requires inspection when its saved phase is `command-pending`.

Native setup covers **Codex CLI**, **VS Code Local**, **Claude Code**, **GitHub Copilot CLI**, **GitHub Copilot app**, and the **VS Code Copilot harness**. [Codex desktop, CLI and IDE share MCP configuration](https://learn.chatgpt.com/docs/extend/mcp?surface=cli) when running in the same environment. Copilot CLI, app and VS Code Copilot share a Copilot user configuration when running in the same environment. The selected host still owns OAuth, consent, tool selection and saved results. CQLmatic does not install an agent or grant Falcon permissions.

## Install on Windows

Download `cqlmatic-v0.1.17-windows-x86_64.zip` and `SHA256SUMS` from the official [v0.1.17 release](https://github.com/mychaelconnolly/cqlmatic/releases/tag/v0.1.17). Use the x64 ZIP only on an x64 Windows system. The prebuilt executable needs neither Rust nor C++ build tools. Source builds require the toolchain described in [development](DEVELOPMENT.md#native-windows).

Before extraction, compare `Get-FileHash -Algorithm SHA256` for the ZIP with the exact filename's entry in `SHA256SUMS`. Stop if the entry is missing, duplicated or different. Extract into a new version-specific directory under your user profile, such as `%LOCALAPPDATA%\Programs\CQLmatic\v0.1.17`; do not overwrite an existing installation. The archive's `cqlmatic-v0.1.17` directory contains `cqlmatic.exe`, guides, examples and licenses.

Run the extracted executable directly:

```powershell
$Cqlmatic = Join-Path $env:LOCALAPPDATA 'Programs/CQLmatic/v0.1.17/cqlmatic-v0.1.17/cqlmatic.exe'
& $Cqlmatic --version
& $Cqlmatic --help
& $Cqlmatic setup
```

An agent installing the release should verify the OS/architecture, exact official release URL, checksum and executable version before continuing. Installation does not need administrator access or a global PATH change. Keep authentication and client configuration in the reviewed setup flow below. The Windows executable is unsigned; use the official release and verify its checksum rather than treating a download warning as proof of authenticity.

## Choose a connection

1. **Claude Code CIMD.** Claude Code can discover its Client ID Metadata Document for CrowdStrike MCP. Confirm that Falcon currently allows the exact `https://claude.ai/oauth/claude-code-client-metadata` identity before choosing this mode. Setup configures the HTTP server without a client ID; Claude handles browser sign-in and consent. Setup does not invoke login or force Claude's OAuth registration choice. If the effective session uses another identity or attempts DCR, leave setup pending and inspect the host.
2. **Manual MCP registration for the other named hosts.** Register the AI application in Falcon for the host's actual callback behavior and supply its nonsecret client ID to setup. The native adapter places that ID in Codex, VS Code Local, or a new Copilot user configuration before connection. For an existing Copilot file, add the exact entry through the host's configuration flow and let setup verify it; setup will not replace a file that Copilot may update concurrently. The `callback_url` selection field records the operator's expected callback; these adapters do not set a callback override. Confirm the redirect used by the installed host/version in Falcon and complete browser consent there. If a confidential client needs a secret, enter it only through the host's protected flow. Do not put it in setup requests, command arguments, or state. An unconfigured ID can trigger unsupported DCR.
3. **Advanced service/API-client connection.** Follow the selected client's supported bearer-token or gateway flow. This branch remains pending when the native adapter cannot perform it safely. API client credentials differ from MCP OAuth application registration. CQLmatic does not install a general MCP bearer-token service for you.

| Falcon cloud | Remote MCP endpoint |
| --- | --- |
| US-1 | `https://mcp.crowdstrike.com/v1` |
| US-2 | `https://mcp.us-2.crowdstrike.com/v1` |
| EU-1 | `https://mcp.eu-1.crowdstrike.com/v1` |

Use the cloud containing your account. MCP endpoints and Falcon API base URLs differ. Reconfirm callback and metadata requirements against current client documentation; they vary by client/version.

## Native hosts and effective configuration

Select a named host with `cimd` for Claude Code or `manual` for a host requiring a registered client ID. Preview and apply the reviewed configuration. CQLmatic checks the local target and known name collisions; the chosen session can still receive managed, plugin, workspace or command-line overrides. **Before connecting**, inspect the effective server and OAuth client ID in that session. After sign-in, record those values in its [saved report](#saved-host-tool-discovery-report). A matching user file alone does not establish the session's identity.

| Host | Native target and effective check |
| --- | --- |
| [Codex](https://learn.chatgpt.com/docs/extend/mcp?surface=cli) | The detected Codex CLI adds the server to its shared `config.toml` (or `CODEX_HOME`), used by desktop, CLI and IDE in the same environment. Setup binds a fresh add to its reviewed registration because `codex mcp list` hides some OAuth fields. Confirm the selected client ID and callback behavior in Codex before sign-in. |
| [VS Code Local harness](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) | The detected `code --add-mcp` command targets the default user profile's `mcp.json` with top-level `servers` and `oauth.clientId`. Portable/custom profiles and remote extension hosts need host review. Select the **Local** harness and check its effective entry. |
| [Claude Code](https://code.claude.com/docs/en/mcp) | The detected `claude mcp add --scope user --transport http` command writes the selected endpoint to `~/.claude.json`, or `CLAUDE_CONFIG_DIR/.claude.json`, without a client ID. Claude discovers its allowlisted CIMD identity. Local scope outranks project, then user; managed servers can outrank all three, and per-session `--mcp-config`/strict flags can change the result. Setup refuses known local/project and on-disk managed shadows, but server-managed policy can still change the session. Check `/mcp` before sign-in. Claude Code v2.1.229 used a `127.0.0.1` callback; v2.1.231 restored `localhost`. Inspect the installed version and actual callback if registration or consent fails. |
| [GitHub Copilot CLI](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference) | When the user file is absent, setup atomically creates a private HTTP entry with `oauthClientId` and only `falcon_search_ngsiem` enabled at `$COPILOT_HOME/mcp-config.json`, or `~/.copilot/mcp-config.json`. If the file exists, setup refuses to replace it: add that entry through Copilot's configuration flow, then preview again to verify it. `copilot mcp add` has no client-ID flag. Copilot precedence is session override, plugin, workspace/repository, then user file. Inspect the effective entry in the actual session before connecting. `copilot` on Windows and other supported systems and [`gh copilot`](https://cli.github.com/manual/gh_copilot) launch the **same CLI**; `gh copilot` may download it if absent. |
| [GitHub Copilot app](https://docs.github.com/en/copilot/how-tos/github-copilot-app/customize-github-copilot-app) | Uses the same Copilot user file when the app runs in that environment; repository and CLI servers are also available. Select the configured server in Customize > MCP and check its effective `oauthClientId` before connecting. A separate app/session source may override the file. |
| [VS Code Copilot harness](https://code.visualstudio.com/docs/agent-customization/mcp-servers) | Uses the same Copilot Global file when VS Code runs in that environment. Select the **Copilot** harness and check the effective entry. Portable workspace `.mcp.json` uses top-level `mcpServers` and can take precedence. This differs from the VS Code **Local** adapter above. |

For another capable agent choose `external` with `registration: {"mode":"host-managed"}` and a short `host_id`. CQLmatic tracks the host and binds its report, but cannot safely write an unknown configuration format. The execution host must run CQLmatic, access protected local files, connect to the authorized MCP endpoint, and save exact MCP results. Remote sessions qualify only when those capabilities exist there. Confirm supported host-managed authentication before importing a report. External reports may omit `effective_oauth_client_id` and `effective_config_source`; include those operator-supplied fields only when known. The next actions include the selected host ID for exact report binding. Keep configuration, tokens and reports private.

### Use a server the client already has

If the CrowdStrike MCP server is already configured in a named client, select the client and the server name as it appears in its tool names. Host-managed setup runs no client commands and leaves the client's configuration as it is. In the wizard, choose `host-managed`. For a structured request, replace `CLIENT`, `CLOUD` and `SERVER` in this example.

```json
{
  "schema_version": 1,
  "action": {
    "type": "select",
    "selection": {
      "client": "CLIENT",
      "cloud": "CLOUD",
      "server_name": "SERVER",
      "registration": {"mode": "host-managed"}
    }
  }
}
```

Sign in through the client if needed. Save the host report with the same `CLIENT` and `SERVER`. Use the canonical URL for `CLOUD` as `ENDPOINT` and set `authenticated` and the tool's `available` to true when the client confirms them.

```json
{
  "schema_version": 1,
  "client": "CLIENT",
  "server_name": "SERVER",
  "endpoint": "ENDPOINT",
  "authenticated": true,
  "tools": [{"name": "falcon_search_ngsiem", "available": true}]
}
```

Import the report through setup. The binding uses the selected client, server name and endpoint. The host report may omit `effective_oauth_client_id` and `effective_config_source`.

The `select` notice lists matching entries from files it can read. It identifies skipped files and names that need inspection because they are disabled, invalid or could be overridden. Check the effective server in the client when the notice gives a reason to inspect it.

| Client | Files the `select` notice reads |
| --- | --- |
| Claude Code (`claude-code`) | `.claude.json` user and local-scope entries, workspace `.mcp.json`. An existing server alias can start with an underscore. See the [example selection](../examples/setup/select-adopt-claude.request.json) and [report](../examples/setup/tool-discovery-adopt-claude.json). |
| Copilot CLI, app, VS Code Copilot harness (`copilot-cli`, `copilot-app`, `copilot-vscode`) | The Copilot user file, workspace `.mcp.json` and `.github/mcp.json`. |
| VS Code Local harness (`vs-code`) | User `mcp.json`. |
| Codex (`codex`) | Listing servers requires a client command, so setup uses the supplied name. If a native preview refuses to reuse an entry because its registration cannot be confirmed, the message advises selecting `host-managed` with the selected server name. |

A native `preview` that would add a server or that refuses a collision can recommend usable servers already at the endpoint. The wizard asks for the registration mode before offering a usable alias from the inspected configuration. If the fallback name `cs-mcp` is already configured and unsuitable for the selection, enter a different name. A Copilot server whose tool allowlist excludes search is listed for inspection.

## Permissions and verification

For user OAuth, assign the appropriate CrowdStrike MCP role (for example `CrowdStrikeMCPUserReadOnly`) and underlying Falcon roles for the tools you need. An MCP role alone does not grant access to all telemetry. Tenant/member scope, consent, network policies, and selected tools also affect visibility. Prefer read-only access.

Setup distinguishes:

- **Configured:** a named native adapter observed its expected local entry, or an imported host-managed report states a connected server. This does not prove that a running session selected that entry.
- **Authenticated:** a bound saved report states that the chosen host authenticated. New Claude/Copilot reports must also state the selected session's effective OAuth client ID and configuration source; both remain caller-supplied evidence. User confirmation alone leaves verification pending.
- **Tool discovery verified:** a bound authenticated report includes exact available `falcon_search_ngsiem`. This is caller-supplied evidence with a recorded hash, not an independent transport, OAuth, permission or telemetry check.

After consent, ask the chosen host to refresh its MCP tools and save its tool-discovery report in the shape of the `host_tool_discovery` property of `cqlmatic --schema setup`; the examples below are synthetic instances. Import that report through setup. A configured server may still need authentication or a client restart. A host-managed report, for `external` or a named client, is accepted without local configuration inspection. For named native hosts, setup checks that the selected entry remains present; Claude and Copilot checks fingerprint that entry rather than unrelated settings in the same file.

Native commands may open a browser. Some Codex versions start OAuth during server registration; review that side effect in the preview. Applying a plan containing an interactive command requires a terminal and non-JSON mode. Applying that plan with `--json`, or without a terminal, returns the global `SETUP_INTERACTIVE_REQUIRED` error and exit 2 before running the command; it does not produce a successful pending setup result. Noninteractive commands can be applied through JSON requests when the adapter emits them.

Unrelated configuration is preserved. Setup reads client MCP files that contain comments or trailing commas. When a native add would have VS Code or Claude Code rewrite such a file, preview refuses with `SETUP_NATIVE_CONFIG` and changes nothing: add the server in the client and preview again, or select `host-managed`. Copilot's existing user file is never rewritten by setup; its selected entry can still be verified after a host-side addition. Creating a new Copilot file stages it in protected setup storage and requires the storage and Copilot user file to be on the same volume for atomic activation. Otherwise create the entry through Copilot and preview again. Name collisions, changed config fingerprints/executables, or stale previews require a fresh preview. Backups and state are local; CQLmatic's setup contract accepts no client secret. The native client stores its OAuth material according to its own security model.

Codex's native list/get output may hide OAuth registration details. An existing matching URL alone is insufficient to reuse a registration: setup requires matching local provenance from its own reviewed registration, or leaves the step pending with guidance. It does not overwrite the existing server. For manual Codex reauthentication, versions without a client-ID option on `mcp login` require the native guided flow; CQLmatic does not assume an ID selected for registration applies to every later login. These checks do not prevent inventory through an already authorized MCP client; to use such a server, select `host-managed`.

## Actions and resumable state

Each strict v1 request contains `schema_version: 1`, optional `id`, and `action.type`. Unknown fields are rejected, including secret and caller-selected executable fields. A setup result contains `state`, `next_actions`, a host-agent `handoff` when a client is selected, source references, and diagnostics. Read the phase and evidence rather than inferring success from the presence of a handoff.

| Action | Inputs and effect |
| --- | --- |
| `status` | No action fields. Reports saved state through the request path. Unlike no-request `setup --json`, a status **request** uses the protected writer path and can create/save state. |
| `detect` | No action fields. Probes Codex CLI, VS Code Local and Claude Code and records executable/capability fingerprints. A failed client probe or fingerprint does not discard other detected clients. Copilot configuration needs no executable probe. Installs nothing and does not demote `external`. |
| `select` | `selection` contains `client` (`codex`, `vs-code`, `claude-code`, `copilot-cli`, `copilot-app`, `copilot-vscode`, or `external`), `cloud` (`us1`, `us2`, `eu1`), `server_name`, and `registration`. `external` alone requires `host_id` (1–64 ASCII identifier). A changed selection clears the prior plan, configuration assertion, and authentication/discovery evidence. Submitting the current selection again keeps any configuration assertion and saved report evidence and restores the corresponding phase after cancellation. |
| `preview` | Named native adapters only, not `host-managed`. `operation` is `configure`, `authenticate`, or the narrowly scoped `recover` flow below. Inspects the current baseline and derives the command or new Copilot file creation, backup, and confirmation hash without connecting. An existing Copilot file without the selected entry returns `SETUP_EXISTING_CONFIG` for host-side addition. |
| `apply` | Named native adapters only, not `host-managed`. `confirmation_sha256` must match the reviewed preview. Rechecks executable/capabilities where needed and configuration before the command or atomic write. |
| `confirm-authentication` | Named native adapters only, not `host-managed`. Requires configured state; records user confirmation and remains `authentication-required`. |
| `import-discovery` | `file` points to a saved strict host report. Named native adapters recheck the selected entry. All `host-managed` selections bind the report without local configuration inspection. |
| `acknowledge-pending` | `confirmation_sha256` identifies the pending plan inspected by the operator. Rechecks protected success provenance, or preserves eligible uncertain CIMD addition context for a fresh recovery preview. Does not run add or login. |
| `cancel` | No action fields. Saves progress and invalidates an ordinary preview; an unresolved `command-pending` phase remains pending. |

Registration input is one of:

- `cimd`: exact published `metadata_url` and `allowlist_confirmed: true`. Claude Code's accepted identity is `https://claude.ai/oauth/claude-code-client-metadata`; this is an operator confirmation, not a local allowlist probe. Existing Codex/VS Code CIMD selections remain readable and can be used only with separate confirmation of current Falcon allowlisting; manual registration is the supported default for those hosts.
- `manual`: nonsecret `client_id` and expected `callback_url` (HTTPS or HTTP loopback, without credentials/fragments). The callback is recorded and shown in preview, not configured by these adapters. Confirm the host's actual callback and Falcon registration; secrets go only through the host's protected flow. Claude Code's native adapter uses CIMD instead.
- `api-client`: absolute `credentials_file` reference. Setup records the path without reading it; this selection remains `advanced-pending` with native service/plugin guidance.
- `host-managed`: no credential fields. Required for `external`. For a named client it uses the server already configured there: setup runs no client command, changes nothing in its configuration and verifies only the saved report. Native setup actions are unavailable.

`server_name` and external `host_id` are 1–64 character ASCII identifiers using letters, digits, underscores or hyphens, starting with a letter or digit. With Claude Code and `host-managed` registration, `server_name` can also start with an underscore. `external`, the Copilot surfaces and any `host-managed` selection move to `selected` without executable detection, and `detect` does not move a `host-managed` selection to `installation-required`. Otherwise Codex, VS Code Local and Claude Code can enter `installation-required` when their executable is missing. Service mode remains `advanced-pending`. Missing capabilities and unsafe reuse require guided action; they never trigger a setup-managed DCR fallback.

A normal native path is `new` → `selected` → `review-required` → `command-pending` → `authentication-required`, followed by importing a matching report into `authenticated` or `tool-discovery-verified`. Missing installation, service mode, cancellation, and incomplete native work have separate phases. `authenticated` is reached by a matching saved authenticated report lacking the required available search tool; user confirmation alone does not reach it. Setup returns exit 0 only in `tool-discovery-verified`, exit 1 for other ordinary phases, and exit 2 for global input/I/O/action errors. A successful detect, selection, or preview therefore normally exits 1.

The `host-managed` path, for `external` or a named client, is `new` → `selected` → `authenticated` or `tool-discovery-verified` after importing a report. If the host cannot complete supported registration and sign-in, it stays `selected`. A valid report without the search tool remains `authenticated` with exit 1; a malformed or mismatched report is rejected without changing saved state. Existing v1 Codex/VS Code native state remains readable; older binaries may reject new selections, so use a separate `--state` path per host workflow.

## Preview, apply, and interrupted commands

Review the preview's executable/argv when present, Copilot config write hash when present, `interactive` flags, config target and original fingerprint, protected backup path, changes, state revision, and `confirmation_sha256`. The Copilot write hash covers the exact new file bytes, including its trailing newline. The confirmation hash binds the plan, selection, and observed executable capabilities where applicable. Apply reconstructs commands or Copilot file bytes from trusted selection data; editing stored plan fields is not an action interface. A changed executable, capability, revision, or config baseline requires a new preview. Name collisions are refused and unrelated configuration is preserved.

Executable fingerprints stream SHA-256 through a fixed buffer with a 1 GiB byte cap checked before and during reading. Setup requires a regular file with stable metadata and file identity across capability detection and hashing. Preview and apply recheck only the selected executable; a failure identifies that host and blocks its native action.

Configure backs up an existing configuration before a native change. Before a command or file write, setup durably records `command-pending`. A failure, timeout, interruption, or failed postcondition can leave partial changes. Inspect the host and protected backup, then submit `acknowledge-pending` with that pending plan's hash. Preview the inspected current baseline before another apply. Setup does not retry, force an overwrite, restore a backup, or claim rollback. Cancellation does not clear this inspection requirement.

A successful native command or Copilot file write is followed by a configuration postcondition check. It establishes local configured state only; even an authentication command's exit status does not attest authentication. An already matching server can skip an add/write, subject to Codex's registration-provenance check. Its receipt binds a reviewed addition to unchanged local configuration; it does not inspect hidden OAuth identity.

## Recover a partially completed Codex CIMD setup

A native add can create the selected HTTP entry before authentication finishes. If it times out, a matching URL or a later external login does not establish the missing registration provenance. Keep the pending state and inspect the native entry and protected backup first.

Submit `acknowledge-pending` with the pending plan's exact confirmation hash. It performs inspection, not another add or login. An unchanged entry with valid protected success provenance can restore its configuration binding, including when a receipt was saved before a state-save interruption or a later authentication attempt failed. Authentication and tool discovery still require the matching saved host report.

When the acknowledged original plan was an eligible Codex CIMD addition to an absent entry, setup retains that uncertain context. Preview `operation: "recover"`, review the freshly detected executable, exact existing entry and configuration hash, then apply the new confirmation in an interactive terminal. Recovery invokes an explicit native CIMD login; it does not overwrite or duplicate the server. A changed configuration or executable requires a new preview. An arbitrary preexisting entry or manual-registration state cannot use this path.

Successful recovery records completed native CIMD login provenance, rather than claiming the old addition completed or independently attesting OAuth identity. Its postcondition requires unchanged configuration. Setup then waits for the saved host discovery report. Failed or interrupted recovery preserves the original uncertain context and requires inspection and another reviewed preview. Never manufacture a receipt or edit saved state to advance a phase.

## Saved host tool-discovery report

After host sign-in/consent, ask the selected agent to discover available tools and save a report matching the [Codex/VS Code](../examples/setup/tool-discovery.json), [Claude](../examples/setup/tool-discovery-claude.json), [Copilot](../examples/setup/tool-discovery-copilot.json), or [external](../examples/setup/tool-discovery-host.json) synthetic shape. Its schema is the `host_tool_discovery` property of `cqlmatic --schema setup`. It contains `schema_version`, `client`, `server_name`, canonical `endpoint`, `authenticated`, and `tools` with exact `name` and `available` values. New Claude/Copilot reports for native registration also require `effective_oauth_client_id` matching the selected identity and a nonempty `effective_config_source` observed in the selected host session; `host-managed` reports may omit both. Codex/VS Code legacy reports may omit those fields, but a supplied effective client ID must not contradict the selection. `external` requires the selected `host_id`; named hosts omit it. The report must match the selected client/host ID/server/cloud endpoint and contain no duplicate tool names. Exact available `falcon_search_ngsiem` reaches `tool-discovery-verified`.

Import records the saved bytes' SHA-256 and `saved-host-tool-discovery` authentication evidence. A valid authenticated report without the exact available tool reaches `authenticated` and exits 1. For a `host-managed` selection, import also marks `configured: true` with no local configuration fingerprint; this means only that the report asserts a connected server. All reports, including their effective-identity fields, are caller-supplied evidence rather than independent proof of transport, OAuth, permission, telemetry or completeness. Keep actual reports private; never import bundled synthetic reports as real evidence. Use the handoff to continue into [inventory](INVENTORY.md).

Additional available tools produce an advisory to review host permissions and restrict unneeded tools. Their names do not establish read or write behavior, and their presence does not change whether the exact search tool satisfies setup discovery.

The handoff asks you to choose persistent **Quick** or **Full** discovery in inventory **Settings**. Quick limits coverage to selected sources, a window and a chosen depth. Full remains the default and adds broader field and parser review, which can consume substantial time and model tokens.

For Quick, choose the searchable target and depth before starting:

| Choice | Impact |
| --- | --- |
| Chosen view or explicit `search-all` | The chosen view keeps its visibility boundary; `search-all` widens the visible-source census and needs separate authorization. |
| Sources only | Checks source presence without field inventory. |
| Sources + field samples | Adds bounded field observations; other fields and parser reviews remain pending. |

Confirm the cloud/CID, source IDs, exact target/view, absolute UTC window, finite query/time budgets and authorization before any search. `search-all` is an explicit choice, never automatic authorization. Full scouting emits that target regardless of the saved environment view; without permission for it, use an authorized Quick or selected-source workflow and leave full-map coverage pending. Later query execution must retain its confirmed target and view.

Settings can switch to Full later without discarding saved evidence. Quick evidence alone does not establish Full completion. See [inventory modes and completion](INVENTORY.md#full-and-quick-discovery).

## Install the agent skill

The agent skill tells your assistant how to work with CQLmatic: which commands to run, how to hand search results back, and what the saved evidence does and does not show. Install it once per client after setup:

```sh
cqlmatic skill install --client CLIENT
```

| `--client` | Skill directory |
| --- | --- |
| `claude-code` | `$CLAUDE_CONFIG_DIR/skills` when that variable is set, otherwise `~/.claude/skills` |
| `codex`, `vs-code` | `~/.agents/skills` |
| `copilot-cli`, `copilot-app`, `copilot-vscode` | `$COPILOT_HOME/skills` when that variable is set, otherwise `~/.agents/skills` |

For another host, pass its user-level skill directory with `cqlmatic skill install --dir DIR`. A verified setup names the command for the selected client in its next actions.

The command writes `cqlmatic-companion/SKILL.md` and, under `cqlmatic-companion/references/`, every guide the skill links to. Links to other documentation point at this release in the public repository. After an upgrade, run the command again: it replaces those files with the current release's copies and leaves other files in the folder alone. It refuses to write over a link or anything that is not a regular file.

Installing the skill makes no network call, changes no client configuration and grants no search authorization. Start a new agent session, or use the client's skill reload command, so the client reads it.

## Check each search before it runs

In Claude Code and Codex, CQLmatic can check every NG-SIEM search the agent makes before the client runs it, whether or not the agent used CQLmatic for the query. Close the client, then install the hooks for the CrowdStrike MCP server:

```sh
cqlmatic env capture --client claude-code --server SERVER --install
```

Use `--client codex` for Codex, and spell `SERVER` as in the [capture hook table](INVENTORY.md#scrappy-mode-capture-the-agents-searches). A verified setup for Claude Code, Codex or a Copilot client names this command, with the selected server name, in its next actions. The command writes two entries into the client's settings that run the same command: the capture hook after each search, and the guard before it. Codex asks you to review and trust the new hooks with `/hooks`.

The guard checks the call's `query_string` and tells the agent what check found. It stops a search only when check's outcome is `needs-fix`, a [blocking warning](QUERY-REFERENCE.md#blocking-warnings) the query neither fixed nor accepted. It never stops the outstanding probe of a running discovery, even when the active map lacks the source or field the probe measures. Its other answers make no permission decision, so the client goes on with the call as it would without the hook, including its own approval of it.

| Check finds | The agent sees |
| --- | --- |
| The query is `needs-fix` | The call is denied, with a reason that begins `CQLmatic check blocked this search:` and lists each unanswered blocking warning. Fix the query and search again, or, only when it is right as written, add `// cqlmatic accept CODE: why the query is right` |
| The query is `invalid` | A note that begins `CQLmatic check expects the search platform to reject this query, but did not block the search.` and lists check's errors, then its warnings |
| Any other error or warning, such as a part of the query that check does not cover, a `groupBy` without `limit`, or an informational `sort` or `table` without `limit` | A note that begins `CQLmatic check found the issues below and did not block this search. Wait for the tool result.` |
| Only blocking warnings that the query accepted | A note that begins `CQLmatic check allowed this search with accepted blocking warnings. Wait for the tool result.` |
| Only other informational notes, or nothing | Nothing |

Each diagnostic is one line, `- CODE at line L, column C: MESSAGE`, or `- CODE: MESSAGE` when check gives no position, without the query. Errors come first, then warnings, then the informational silent-cap notes (`CQL_GROUPBY_LIMIT` for a `groupBy` without `limit`, whose documented default is 20,000 groups, and `CQL_DEFAULT_ROW_LIMIT` for an informational `sort` or `table` without `limit`). When the query accepted blocking warnings with `// cqlmatic accept CODE: why the query is right`, the first line after the heading is `- Accepted blocking warnings in this query: CODE, CODE. Verify each override is intentional.`, naming each accepted code once and leaving out the reasons. A note or a denial reason is kept within 200 lines and 8,000 characters. A longer note leaves out lines from the end, warnings before any error, keeps the accepted-codes line, and ends with `- and N more. Run cqlmatic check on the query to see all.`

The guard uses the inventory's map only when the call's `repository` is the map's confirmed view, with `search-all` for a call that names none. Otherwise, or when the inventory cannot be read, it checks the query without a map, so map warnings drop out. It saves no query leads and writes no file.

A redundant valid accept is advisory. A malformed or duplicate directive blocks the search. Explain the choice in at least eight non-space characters.

To see whether the installed guard runs, check it with the `--client`, `--server` and `--state` you installed it with:

```sh
cqlmatic env capture --client CLIENT --server SERVER --check
```

The check finds the guard entry that the installer recognizes in the client's settings and runs its registered command the way the client starts it: with `/bin/sh -c` on macOS and Linux, and with PowerShell on Windows. It gives the command a synthetic search, `#repo=synthetic | sort(_count) | head(10)`, waits up to the handler's configured timeout (at most 5 seconds), then stops the command and, on macOS and Linux, every program it started, and expects a denial that names `CQL_SORT_HEAD`. It prints one line that starts with `ok:` or `failed:` and ends with `map=ready`, `map=none` or `map=unreadable`. The map status is reported separately: `map=unreadable` means the inventory cannot be read, so the guard checks queries without its map. With `--json` it prints one JSON object with the fields `healthy`, `guard`, `map`, `client`, `command`, `settings_path` and `state_path`. It exits `0` when the guard blocked the search and `1` when it did not. The check itself writes no CQLmatic file; a launcher such as `npx` may update its own cache. A `failed:` line gives the reason and says when to install again: a missing entry, an entry that cannot block a search (asynchronous, not a `command` handler, or set to a shell other than the one the installer chose), a timeout, or a command that printed nothing because its program is missing or older than the guard.

The check shows that the registered command answers in this shell and environment. It cannot show that the running client loaded or trusted the entry, as Codex asks you to with `/hooks`, or that the client starts the command with the same `PATH`. It runs only a command the installer recognizes. For a custom entry it reports that the settings have no CQLmatic guard; to test that entry, pipe a `PreToolUse` payload into its command in the client's shell.

The registered command ends with exit status 0 and prints nothing when CQLmatic cannot answer: when the program is missing, when an older copy at that path rejects the arguments, or when the shell cannot parse a `--program` prefix. On macOS and Linux it also prints nothing when a `--program` prefix prints a line and then fails to start its program, and a login shell that exits at the first failing command, such as zsh with `setopt ERR_EXIT` or bash with `set -e`, does not change the exit status. The client then goes on with the call as if no hook were registered. Claude Code's guard entry also sets `"onFailure": "continue"`, so a guard that fails or runs past its 5-second `timeout` lets the call go ahead there. A `--program` prefix must print nothing to standard output when it succeeds, or the client drops the guard's note; for an npm script, use `npm --silent run NAME --`.

The standard executable uses a direct invocation in the shell's fail-open handler. A custom `--program` prefix keeps the additional parsing step. Installation recognizes earlier managed wrappers so you can update an existing command.

Choose the hooks with `--hooks`: `capture,guard` (the default for `claude-code` and `codex`), `capture` to switch the guard off, `guard`, or `none` to remove both. The installer recognizes the exact generated commands for the chosen client, server and state. When the launcher changes, it can also recognize literal CQLmatic executables, `npx cqlmatic` with an optional version, and `node` running `cqlmatic.cjs`. Use the same `--program` value to manage a hook installed with a custom launcher such as an npm script. If the installer detects a related command it cannot confirm, it leaves it in place and reports `manual`. Remove any separately added capture commands, including commands you retyped in a pipeline, to avoid capturing each search twice.

The installer retains distinct custom matchers and keeps one recognized entry per matcher for this client, server and state. It preserves the settings for each retained handler, such as its timeout. `--hooks none` removes recognized entries, including when you use a directory alias for the same state file. The report gives each hook's result as `present`, `added`, `removed`, `absent`, or `manual`. Its last next action names the search tool the hook records. If the client spells the server differently, install again with that spelling.

```sh
cqlmatic env capture --client claude-code --server SERVER --install --hooks capture
```

Close the client before you install, switch or remove the hooks: a settings change the client saves during the installation can be lost. Upgrading CQLmatic changes no settings, so run the install command again after an upgrade. It replaces the entries an earlier copy wrote for the same client, server and state, from any folder, and the capture entry that 0.1.10 wrote for the same program, server and state, and adds the guard. Before you go back to an earlier release, remove both hooks with this release's `--hooks none`, then install with the earlier one.

The client keeps one settings file. Each installation adds hooks for its server name there, so the hooks of two environments with the same server name all run on every search. To keep several environments apart on one machine, give each its own client profile, through `CLAUDE_CONFIG_DIR` for Claude Code or `CODEX_HOME` for Codex, and install into each profile with that environment's `--state`.

### Check for missing guard decisions

Use a separate event log when the host can report executed calls and hook outcomes. The guard does not write this log. A successful `--check` alone cannot tell you which past searches got a verdict.

```sh
cqlmatic status --json --guard-events events.jsonl --guard-client claude-code --guard-server example
cqlmatic env capture --client codex --server example --guard-events events.jsonl --json
```

Supply an explicit `cqlmatic-guard-events-v1` export from the host. CQLmatic does not scan client history. The following JSONL example records a search that ran after an explicit guard timeout.

```jsonl
{"record":"header","format":"cqlmatic-guard-events-v1","schema_version":1,"client":"claude-code","hook_scope":"paired-hooks","rotated":false,"incomplete":false}
{"event":"tool_call","session_id":"example","call_id":"1","timestamp":"2026-01-01T01:00:00Z","tool_name":"mcp__example__falcon_search_ngsiem","arguments":{"query_string":"count()","repository":"search-all","start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z"},"executed":true}
{"event":"guard_outcome","session_id":"example","call_id":"1","timestamp":"2026-01-01T01:00:00Z","tool_name":"mcp__example__falcon_search_ngsiem","arguments":{"query_string":"count()","repository":"search-all","start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z"},"outcome":"timeout","duration_ms":5000}
```

Use the matching client and server in each command. Keep this file private. The reader uses client, session, call ID and argument consistency to reconcile events. It reports aggregate counts, the observed period and incomplete coverage. A silent pass can leave no event, so a missing verdict remains unknown. `guard-only` has no capture outcomes. `paired-hooks` can include `capture_outcome` records. Pass-through alone runs no guard. The reader limits files to 16 MiB, lines to 256 KiB, records to 50,000 and tracked calls to 25,000.

### Observe paired hooks on the host

If the client does not export outcomes, the source distribution and npm package include an optional Python 3 host wrapper at `integrations/guard_observer.py`. It runs separately from the read-only guard. Use it with paired Claude Code or Codex hooks and a private directory. Create a fresh log for each client. On a POSIX host with paths that contain no spaces, preview the hook commands with these steps.

```sh
observer='python3 /opt/cqlmatic/guard_observer.py /private-dir/events.jsonl /opt/cqlmatic/cqlmatic'
python3 /opt/cqlmatic/guard_observer.py --init /private-dir/events.jsonl claude-code
cqlmatic env capture --client claude-code --server example --hooks capture,guard --install --dry-run \
  --program "$observer"
```

Use the actual paths to the script and native executable. The hook shell interprets the command prefix verbatim. Review quoting and the state path before removing `--dry-run`. Close the client before changing its settings.

The built-in `--check` skips custom launchers. To test this prefix offline, pipe a synthetic payload into it. Use the server name from the installation in both the tool name and `--server`. For Codex, also change the client name in the initialization, installation and test commands.

```sh
printf '%s\n' '{"hook_event_name":"PreToolUse","session_id":"cqlmatic-guard-health-check","tool_use_id":"cqlmatic-guard-health-check","tool_name":"mcp__example__falcon_search_ngsiem","tool_input":{"repository":"cqlmatic-guard-health-check","query_string":"#repo=synthetic | sort(_count) | head(10)"}}' | \
  python3 /opt/cqlmatic/guard_observer.py /private-dir/events.jsonl /opt/cqlmatic/cqlmatic \
  env capture --client claude-code --server example
```

Expect a denial naming `CQL_SORT_HEAD`. The observer excludes this synthetic call from the event log. After using the client, inspect `cqlmatic status --guard-events /private-dir/events.jsonl --guard-client claude-code --guard-server example`. To switch back to direct hooks, remove the custom entries with the original prefix first. Repeat any explicit `--state` on both commands.

```sh
cqlmatic env capture --client claude-code --server example --install --hooks none --program "$observer"
cqlmatic env capture --client claude-code --server example --install --hooks capture,guard
```

The wrapper allows four seconds for the guard subprocess inside the host's five-second limit. It forwards the guard output unchanged. It counts a subprocess timeout or launch failure against an executed search only when a matching `PostToolUse` arrives. It ignores the synthetic health probe and records a silent guard result as unknown. The log contains the tool name, timestamps, outcome and digests of the session, call and arguments. It omits query and result text. Treat digests as sensitive. The wrapper stops appending at 16 MiB. Create a new file and update the prefix before reaching that limit.

The wrapper always marks coverage incomplete. It cannot observe a host that never starts it, a kill before it records an event, or every client-side failure. An unavailable log or missing call ID can also prevent a match. Pass-through alone has no pre-search guard.

## Parser inventory is a separate connection

CQLmatic's MCP search workflow does not retrieve the parser catalog. Create a Falcon API client with **NGSIEM Parsers: READ** for catalog and definition/template reads. Parser write permissions are unnecessary. This client supplements MCP scouting and field measurement.

Inventory reads catalog pages and exact-ID definitions. For an individual native YAML template, the lower-level `cqlmatic env parsers --environment PATH_TO_PRIVATE_STATE/environment.json --credentials-file PATH_TO_PROTECTED_CREDENTIALS.json --id PARSER_ID --template` command is also available. Keep its output private. Template retrieval alone does not establish a source binding or measured field presence.

Store credentials in a protected local file outside repositories and shared/synced delivery folders. CQLmatic accepts JSON or supported labeled text:

```json
{
  "client_id": "YOUR_API_CLIENT_ID",
  "client_secret": "YOUR_API_CLIENT_SECRET",
  "base_url": "https://api.crowdstrike.com"
}
```

API base URLs: `https://api.crowdstrike.com` (US-1), `https://api.us-2.crowdstrike.com` (US-2), or `https://api.eu-1.crowdstrike.com` (EU-1). Use mode `0600` on Unix and a private user ACL on Windows. Put only the credential **file path** in inventory requests. Lower-level API commands also support environment variables; see [environment details](ENVIRONMENT.md). Keep secrets out of chat, logs, saved requests, and committed config.

MCP user identity and parser API identity must describe the same tenant/cloud/view. `cqlmatic env identity --cloud us1 --view search-all --credentials-file PATH_TO_PROTECTED_CREDENTIALS.json` derives a local API-client fingerprint without authenticating. Do not substitute that fingerprint for a real CID in an existing MCP target. Multi-tenant use requires an explicitly matching member CID; confirm it with your administrator.

Offline writing, checking, catalog lookup, and status need no Falcon key. MCP discovery uses the client's OAuth. Full-map completion additionally requires parser inventory/review and catalog reconciliation. Native sources can receive an explicit supported native-parser classification. Your assistant uses its own model account; CQLmatic needs no model API key.

## Local state and recovery

Windows defaults are `%LOCALAPPDATA%\cqlmatic\setup\state.json` and `%LOCALAPPDATA%\cqlmatic\inventory\state.json`. Linux setup uses `$XDG_STATE_HOME/cqlmatic/setup/state.json` or `~/.local/state/cqlmatic/setup/state.json`; inventory uses `$XDG_DATA_HOME/cqlmatic/inventory/state.json` or `~/.local/share/cqlmatic/inventory/state.json`. On macOS, setup uses the same `$XDG_STATE_HOME`/`~/.local/state` rule; inventory defaults to `~/Library/Application Support/cqlmatic/inventory/state.json` when neither `LOCALAPPDATA` nor `XDG_DATA_HOME` is set. An empty or relative value of any of these variables counts as not set. Use `--state PATH_TO_PRIVATE_STATE/state.json` for separate environments. The default locations are inside your user profile and rely on its access rules. On macOS and Linux, directories that CQLmatic creates are owner-only (`0700`, files `0600`); on Windows, a new directory takes the access rules of the directory it is created in. An existing directory is used as it is, whoever else can read or change it and whether or not its path passes through a symbolic link or junction, so choose a `--state` location that only accounts you trust can read. A state file itself must be a regular file, not a link. Packs, evidence, and receipts can contain tenant information: keep them private too.

When a storage location cannot be created, read or locked for writing, the error names it. If a sandbox or device policy blocks that location, allow it there or pass another `--state`.

For expired authentication, use native login, refresh the host tool-discovery report, and import it again. Saved status does not perform authentication renewal. For 401, confirm cloud, authentication, and renewal. For 403, check Falcon roles, API scopes, tenant/member binding, consent, and egress allowlists. OAuth success alone does not grant parser-read or search permission. Narrow an inconclusive search before retrying. See [troubleshooting](TROUBLESHOOTING.md) for recovery by diagnostic.

References: [CrowdStrike NGSIEM API](https://developer.crowdstrike.com/api-reference/collections/ngsiem/), [Claude Code MCP](https://code.claude.com/docs/en/mcp), [GitHub Copilot CLI MCP](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference), [VS Code MCP configuration](https://code.visualstudio.com/docs/agent-customization/mcp-servers), and installed client `mcp --help`.
