# Setup and authentication

## Install with an agent

If the user shares the GitHub, website or npm link and says “install this,” install the CLI and skill for the client they are using. No Falcon account or API key is needed.

1. Check the user's OS, CPU and client. Ask which client only if unclear. Run on the user's machine. If you only have a remote chat, explain that limit and give the matching local steps.
2. On macOS Apple silicon or Linux x86_64, check [Node and Linux requirements](../README.md#try-cqlmatic). Run these commands **outside the source checkout**. Replace `CLIENT` with `codex`, `claude-code`, `vs-code`, `copilot-cli`, `copilot-app` or `copilot-vscode`. For another client, [use its skill directory](#install-the-agent-skill).

   ```sh
   npx cqlmatic@0.2.1 --version
   npx cqlmatic@0.2.1 skill install --client CLIENT
   ```

   If npm cannot find this version, [install from GitHub](#install-from-github) and use the local command for the rest of setup.

   The pinned `npx` command runs the CLI on demand. The skill stays installed. On Windows x86_64, [verify and extract the ZIP](#install-on-windows) and use `& $Cqlmatic` in place of the `npx` command. For other systems, check [source build requirements](DEVELOPMENT.md).
3. Check the version and the installer result. Read `SKILL.md` in the reported folder and verify the eight guides under `references/`. Reload skills or start a new session for automatic use. Report which client and version you installed.
4. Run `cqlmatic status --connections`. If the user has already chosen a task, continue with it. Otherwise ask **What next?** Use the client's picker or a numbered list and wait.

   - **Write a query** — Works offline.
   - **Connect to CrowdStrike's MCP server** — Search data for Quick or Full discovery.
   - **Set up the CrowdStrike API** — [Read parsers for Full discovery](#parser-inventory-is-a-separate-connection). You can use saved files instead.
   - **Done**

Show ✅ on each completed connection for this client, cloud and inventory. Keep it visible as status and skip its setup prompt. Once MCP is ready, offer **Map my environment** with [Quick or Full](#saved-host-tool-discovery-report). Skip API prompts during Quick. Either connection can come first. Ask before changing accounts, installing hooks or making live requests.

The checks use saved evidence. MCP needs a host report with the search tool available. The API needs a successful parser read. Saving a key or importing files alone earns no API check. If the latest read failed or was incomplete, the check clears. The command never opens a key file, signs in or tests a connection. When setup uses `--state FILE`, the handoff includes that file in `status --connections --setup-state FILE`. The status command reports a missing file when you give it an explicit setup path. Add `--state INVENTORY_FILE` if your inventory is also separate. On Windows, use PowerShell if the path in the handoff command contains a dollar sign or backtick.

`setup --json` only reads saved MCP setup. Exit code `1` means setup is incomplete. You can still work offline.

## Connect to CrowdStrike's MCP server

The MCP server handles searches. Connecting runs no search. It needs no parser API key.

CQLmatic can discover through the native Falcon API in US-1, US-2, US-3, EU-1, SA-1, US-GOV-1, and US-GOV-2. CrowdStrike's hosted MCP server is available in US-1, US-2, and EU-1. In the other clouds, use the [native API](ENVIRONMENT.md#plan-then-execute-explicitly) or [relay discovery through an MCP server you run](ENVIRONMENT.md#mcp-discovery). You can write and check queries without a map in any cloud. Support for US-3, SA-1, US-GOV-1, and US-GOV-2 is new, so please report anything that fails there.

With a [supported, patched Node.js release](../README.md#try-cqlmatic) on macOS Apple silicon or Linux x86_64, use `npx cqlmatic@0.2.1 setup` from outside a CQLmatic source checkout. Use your source-built executable inside that checkout: npm can select the local package, which has no bundled executable. The npm package runs the native executable on demand without installing a global command. The guides use `cqlmatic` as shorthand for that pinned command or your standalone executable. Linux requires glibc 2.34 or newer and `libgcc_s.so.1`. Windows x64 uses the [release ZIP](#install-on-windows); other architectures use a [source build](DEVELOPMENT.md).

Run `npx` in a foreground terminal. For unattended process supervision, use the native executable directly: npm can add stderr notices, and cancellation directed only at its parent PID may not reach the command. See [input and output rules](../USAGE.md#input-and-output-rules).

Run `cqlmatic setup` in a terminal. Choose **2** to connect your agent and select a Falcon cloud. Press **k** for the optional parser key in your default inventory, **?** for help, **a** for all actions or **h** for the full agent handoff. Press **q** to quit and resume later.

The named native adapters preview the exact host configuration action when they can perform it safely and ask for confirmation. Codex, VS Code Local and Claude Code require local executable detection; the shared Copilot configuration adapter does not. The `external` selection tracks a guided path for other capable agents. Rerun to resume. `cqlmatic setup --json` reads saved status without prompting, probing clients, reading client configuration, or creating state. Automation uses `--request FILE --json` and `cqlmatic --schema setup`; see [contracts](CONTRACTS.md) and [setup examples](../examples/setup/README.md).

Invalid selections, unsupported host capabilities, stale confirmations and rejected report files return to the interactive menu after reporting the action error. State protection, state integrity, persistence and terminal I/O failures stop the wizard. A failed native action still requires inspection when its saved phase is `command-pending`.

Native setup covers **Codex CLI**, **VS Code Local**, **Claude Code**, **GitHub Copilot CLI**, **GitHub Copilot app**, and the **VS Code Copilot harness**. [Codex desktop, CLI and IDE share MCP configuration](https://learn.chatgpt.com/docs/extend/mcp?surface=cli) when running in the same environment. Copilot CLI, app and VS Code Copilot share a Copilot user configuration when running in the same environment. The selected host still owns OAuth, consent, tool selection and saved results. CQLmatic does not install an agent or grant Falcon permissions.

## Install from GitHub

On macOS Apple silicon or Linux x86_64, you can install the same package before it reaches npm. Use a supported [Node.js version](../README.md#try-cqlmatic).

1. Download `cqlmatic-0.2.1.tgz` and `SHA256SUMS` from [GitHub Releases](https://github.com/mychaelconnolly/cqlmatic/releases/tag/v0.2.1) into a new folder you plan to keep.
2. In that folder, run `shasum -a 256 cqlmatic-0.2.1.tgz` on macOS or `sha256sum cqlmatic-0.2.1.tgz` on Linux. Stop unless the hash matches the package entry in `SHA256SUMS`.
3. Replace `CLIENT` with [your client name](#install-the-agent-skill) and run the following commands.

   ```sh
   npm install --offline --ignore-scripts --no-audit --no-fund --prefix ./cli ./cqlmatic-0.2.1.tgz
   ./cli/node_modules/.bin/cqlmatic --version
   ./cli/node_modules/.bin/cqlmatic skill install --client CLIENT
   ```

Use the full path to `cli/node_modules/.bin/cqlmatic` in place of `npx cqlmatic@0.2.1` or `npx cqlmatic@latest` in other commands.

## Install on Windows

Download `cqlmatic-v0.2.1-windows-x86_64.zip` and `SHA256SUMS` from the official [v0.2.1 release](https://github.com/mychaelconnolly/cqlmatic/releases/tag/v0.2.1). Use the x64 ZIP only on an x64 Windows system. The prebuilt executable needs neither Rust nor C++ build tools. Source builds require the toolchain described in [development](DEVELOPMENT.md#native-windows).

Before extraction, compare `Get-FileHash -Algorithm SHA256` for the ZIP with the exact filename's entry in `SHA256SUMS`. Stop if the entry is missing, duplicated or different. Extract into a new version-specific directory under your user profile, such as `%LOCALAPPDATA%\Programs\CQLmatic\v0.2.1`; do not overwrite an existing installation. The archive's `cqlmatic-v0.2.1` directory contains `cqlmatic.exe`, guides, examples and licenses.

Replace `CLIENT` with the [client name](#install-the-agent-skill). Run the extracted executable directly. To connect to CrowdStrike's MCP server later, run `& $Cqlmatic setup`.

```powershell
$Cqlmatic = Join-Path $env:LOCALAPPDATA 'Programs/CQLmatic/v0.2.1/cqlmatic-v0.2.1/cqlmatic.exe'
& $Cqlmatic --version
& $Cqlmatic --help
& $Cqlmatic skill install --client CLIENT
```

An agent installing the release should verify the OS/architecture, exact official release URL, checksum and executable version before continuing. Installation does not need administrator access or a global PATH change. Keep authentication and client configuration in the reviewed setup flow below. The Windows executable is unsigned; use the official release and verify its checksum rather than treating a download warning as proof of authenticity.

## Choose a connection

The [hosted MCP endpoints](https://github.com/CrowdStrike/falcon-mcp#moving-to-crowdstrike-mcp) below are for US-1, US-2, and EU-1. For US-3, SA-1, US-GOV-1, or US-GOV-2, use an API client with [native discovery](ENVIRONMENT.md#plan-then-execute-explicitly), or connect to your own MCP server in your client and follow [MCP discovery](ENVIRONMENT.md#mcp-discovery).

**Already signed in?** Use [host-managed registration](#use-a-server-the-client-already-has) with the actual client and existing server. For a new connection, choose CIMD when your client supports it and check the [required roles](#permissions-and-verification). If the wizard cannot use your installed client, install or update it before gathering registration details.

1. **CIMD (recommended for Claude Code, Codex and VS Code Local).** CrowdStrike decides which applications may do this. Claude Code, Codex and VS Code sign in this way today. Choose `cimd` to use the app's Client ID Metadata Document without registering a client in Falcon. Claude Code and VS Code supply their own identities. For Codex, enter the exact `client_id` if you already have a sign-in request. Otherwise, press Enter at the metadata prompt and run the `codex mcp add` command it shows for your cloud and server name. For example, for a server named `cs-mcp` in US-1, run `codex mcp add cs-mcp --url https://mcp.crowdstrike.com/v1 --oauth-client-registration cimd`. Complete consent in Codex, then return to setup and choose `host-managed` with that same cloud and server name. Keep the sign-in request private. Use a version with CIMD support and choose the intended CID when you sign in. If the session uses another identity or attempts DCR, leave setup pending and inspect the host.
2. **Manual MCP registration.** Use this for hosts that need a registered client ID or when your organization requires one. Register the application in Falcon for the host's actual callback and supply its nonsecret client ID. The native adapter sets that ID in Codex, VS Code Local, or a new Copilot user configuration. For an existing Copilot file, add the exact entry through the host's configuration flow and let setup verify it. For an existing manual registration in Claude Code, configure the server in Claude Code first and select `host-managed` here. The `callback_url` selection field records the expected callback without changing it. Confirm the installed client's redirect in Falcon and complete browser consent. Enter any client secret only through the host's protected flow. Keep it out of requests, command arguments and setup state. An unconfigured ID can trigger unsupported DCR.
3. **Advanced MCP service connection (`api-client`).** Follow the selected client's supported bearer-token or gateway flow and use a role or scope that may start searches. CQLmatic records a file reference and leaves setup pending. After configuring the service and signing in through the host, choose the same client, cloud and server with `host-managed`, then import its report. For a key that only reads the parser catalog, use [parser API setup](#parser-inventory-is-a-separate-connection).

**Need the callback or metadata URL?** Check the installed client's version, its MCP sign-in settings and the [host-specific documentation](#native-hosts-and-effective-configuration). For an existing manual registration, check the matching application in Falcon MCP Client Management. If your approved client exposes the OAuth authorization request, read the decoded `redirect_uri` locally and compare it with the registered callback, including scheme, host, port and path. For CIMD, read `client_id` for the metadata URL. Keep the request, state, code and token private. If the client does not expose these values, ask its administrator for the supported registration for that version. Do not guess a port or reuse another client's callback.

| Falcon cloud | Remote MCP endpoint |
| --- | --- |
| US-1 | `https://mcp.crowdstrike.com/v1` |
| US-2 | `https://mcp.us-2.crowdstrike.com/v1` |
| EU-1 | `https://mcp.eu-1.crowdstrike.com/v1` |

Use the cloud containing your account. MCP endpoints and Falcon API base URLs differ. Reconfirm callback and metadata requirements against current client documentation; they vary by client/version.

## Native hosts and effective configuration

Select `cimd` for Claude Code, Codex or VS Code Local, or `manual` for a native adapter that takes a registered client ID. Preview and apply the reviewed configuration. CQLmatic checks the local target and known name collisions; the chosen session can still receive managed, plugin, workspace or command-line overrides. **Before connecting**, inspect the effective server and OAuth client ID in that session. After sign-in, record those values in its [saved report](#saved-host-tool-discovery-report). A matching user file alone does not establish the session's identity.

| Host | Native target and effective check |
| --- | --- |
| [Codex](https://learn.chatgpt.com/docs/extend/mcp?surface=cli) | The detected Codex CLI adds the server to its shared `config.toml` (or `CODEX_HOME`), used by desktop, CLI and IDE in the same environment. Setup binds a fresh add to its reviewed registration because `codex mcp list` hides some OAuth fields. Confirm the selected client ID and callback behavior in Codex before sign-in. |
| [VS Code Local harness](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) | The detected `code --add-mcp` command targets the default user profile's `mcp.json` with top-level `servers`. Manual registration sets `oauth.clientId`. Portable/custom profiles and remote extension hosts need host review. Select the **Local** harness and check its effective entry. |
| [Claude Code](https://code.claude.com/docs/en/mcp) | The detected `claude mcp add --scope user --transport http` command writes the selected endpoint to `~/.claude.json`, or `CLAUDE_CONFIG_DIR/.claude.json`, without a client ID. Claude discovers its CIMD identity and handles browser sign-in. Local scope outranks project, then user; managed servers can outrank all three, and per-session `--mcp-config`/strict flags can change the result. Setup refuses known local/project and on-disk managed shadows, but server-managed policy can still change the session. Check `/mcp` before sign-in. Claude Code v2.1.229 used a `127.0.0.1` callback; v2.1.231 restored `localhost`. Inspect the installed version and actual callback if registration or consent fails. |
| [GitHub Copilot CLI](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference) | When the user file is absent, setup atomically creates a private HTTP entry with `oauthClientId` at `$COPILOT_HOME/mcp-config.json`, or `~/.copilot/mcp-config.json`, with these three tools enabled (`falcon_search_ngsiem`, `search_tools`, `execute_tool`). `execute_tool` can run any tool that your Falcon role permits. Prefer a read-only role. If the file exists, setup does not change it and shows the entry to add. Add it through Copilot's configuration flow, then preview again. Setup checks the type, address, client ID and headers, and that the `tools` list, if there is one, allows search. A wider list such as `["*"]` is accepted. `copilot mcp add` has no client-ID flag. Copilot precedence is session override, plugin, workspace/repository, then user file. Inspect the effective entry in the actual session before connecting. `copilot` on Windows and other supported systems and [`gh copilot`](https://cli.github.com/manual/gh_copilot) launch the **same CLI**. `gh copilot` may download it if absent. |
| [GitHub Copilot app](https://docs.github.com/en/copilot/how-tos/github-copilot-app/customize-github-copilot-app) | Uses the same Copilot user file when the app runs in that environment; repository and CLI servers are also available. Select the configured server in Customize > MCP and check its effective `oauthClientId` before connecting. A separate app/session source may override the file. |
| [VS Code Copilot harness](https://code.visualstudio.com/docs/agent-customization/mcp-servers) | Uses the same Copilot Global file when VS Code runs in that environment. Select the **Copilot** harness and check the effective entry. Portable workspace `.mcp.json` uses top-level `mcpServers` and can take precedence. This differs from the VS Code **Local** adapter above. |

Setup uses the default configuration location if `CLAUDE_CONFIG_DIR` or `COPILOT_HOME` is empty.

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

Import the report through setup. The binding uses the selected client, server name and endpoint. If the client shows `execute_tool` and not `falcon_search_ngsiem`, see [how to check for search](#check-for-search-behind-execute_tool). The host report may omit `effective_oauth_client_id` and `effective_config_source`.

The `select` notice lists matching entries from files it can read. It identifies skipped files and names that need inspection because they are disabled, invalid or could be overridden. Check the effective server in the client when the notice gives a reason to inspect it.

| Client | Files the `select` notice reads |
| --- | --- |
| Claude Code (`claude-code`) | `.claude.json` user and local-scope entries, workspace `.mcp.json`. An existing server alias can start with an underscore. See the [example selection](../examples/setup/select-adopt-claude.request.json) and [report](../examples/setup/tool-discovery-adopt-claude.json). |
| Copilot CLI, app, VS Code Copilot harness (`copilot-cli`, `copilot-app`, `copilot-vscode`) | The Copilot user file, workspace `.mcp.json` and `.github/mcp.json`. |
| VS Code Local harness (`vs-code`) | The nearest workspace `.vscode/mcp.json` takes precedence over user `mcp.json`. Matching servers in farther ancestor folders are listed with their paths for inspection. |
| Codex (`codex`) | Listing servers requires a client command, so setup uses the supplied name. If a native preview refuses to reuse an entry because its registration cannot be confirmed, the message advises selecting `host-managed` with the selected server name. |

A native `preview` that would add a server or that refuses a collision can recommend usable servers already at the endpoint. The wizard asks for the registration mode before offering a usable alias from the inspected configuration. If the fallback name `cs-mcp` is already configured and unsuitable for the selection, enter a different name. A Copilot server whose tool allowlist excludes search is listed for inspection.

## Permissions and verification

For user sign-in, choose the CID you intend to map. In that CID, you need a role that allows access to CrowdStrike MCP (prefer read-only) and a Falcon role that allows you to search events. Consent, network policies and enabled tools also affect what you can search.

A Falcon user sign-in is tied to one CID and lasts about 12 hours. When signing in again, select the same CID before resuming your map. If you choose a different CID, you can record another customer's search results in the original customer's map. A view of a parent account can include member accounts.

Setup distinguishes:

- **Configured:** a named native adapter observed its expected local entry, or an imported host-managed report states a connected server. This does not prove that a running session selected that entry.
- **Authenticated:** a bound saved report states that the chosen host authenticated. Native Claude/Copilot registrations require the selected session’s effective OAuth client ID and configuration source. Both fields are optional for host-managed reports. User confirmation alone leaves verification pending.
- **Tool discovery verified:** a bound authenticated report includes exact available `falcon_search_ngsiem`. This is caller-supplied evidence with a recorded hash, not an independent transport, OAuth, permission or telemetry check.

After consent, ask the chosen host to refresh its MCP tools and save its tool-discovery report in the shape of the `host_tool_discovery` property of `cqlmatic --schema setup`; the examples below are synthetic instances. Import that report through setup. A configured server may still need authentication or a client restart. A host-managed report, for `external` or a named client, is accepted without local configuration inspection. For native registration, setup checks that the selected server is still in the client's settings, with the selected address and OAuth client ID. Other settings in the same file can change, and so can the client's version.

If the client executable moved, run the `detect` setup action or choose **1** in the terminal wizard before importing the report again.

Native commands may open a browser. Some Codex versions start OAuth during server registration; review that side effect in the preview. Applying a plan containing an interactive command requires a terminal and non-JSON mode. Applying that plan with `--json`, or without a terminal, returns the global `SETUP_INTERACTIVE_REQUIRED` error and exit 2 before running the command; it does not produce a successful pending setup result. Noninteractive commands can be applied through JSON requests when the adapter emits them.

Unrelated configuration is preserved. Setup reads client MCP files that contain comments or trailing commas. When a native add would have VS Code or Claude Code rewrite such a file, preview refuses with `SETUP_NATIVE_CONFIG` and changes nothing: add the server in the client and preview again, or select `host-managed`. Copilot's existing user file is never rewritten by setup; its selected entry can still be verified after a host-side addition. Creating a new Copilot file stages it in protected setup storage and requires the storage and Copilot user file to be on the same volume for atomic activation. Otherwise create the entry through Copilot and preview again. Name collisions, changed config fingerprints/executables, or stale previews require a fresh preview. Backups and state are local; CQLmatic's setup contract accepts no client secret. The native client stores its OAuth material according to its own security model.

Codex's native list/get output may hide OAuth registration details. An existing matching URL alone is insufficient to reuse a registration: setup requires matching local provenance from its own reviewed registration, or leaves the step pending with guidance. It does not overwrite the existing server. For manual Codex reauthentication, versions without a client-ID option on `mcp login` require the native guided flow; CQLmatic does not assume an ID selected for registration applies to every later login. These checks do not prevent inventory through an already authorized MCP client; to use such a server, select `host-managed`.

## Actions and resumable state

Each strict v1 request contains `schema_version: 1`, optional `id`, and `action.type`. Unknown fields are rejected, including secret and caller-selected executable fields. A setup result contains `state`, `next_actions`, an optional host-agent `handoff` for the current phase, source references, and diagnostics. Read the phase and evidence rather than inferring success from the presence of a handoff.

| Action | Inputs and effect |
| --- | --- |
| `status` | No action fields. Reports saved state through the request path. Unlike no-request `setup --json`, a status **request** uses the protected writer path and can create/save state. |
| `detect` | No action fields. Probes Codex CLI, VS Code Local and Claude Code and records executable/capability fingerprints. A failed client probe or fingerprint does not discard other detected clients. Copilot configuration needs no executable probe. Installs nothing. A missing executable leaves host-managed and advanced service selections in their current phase. |
| `select` | `selection` contains `client` (`codex`, `vs-code`, `claude-code`, `copilot-cli`, `copilot-app`, `copilot-vscode`, or `external`), `cloud` (`us1`, `us2`, `eu1`), `server_name`, and `registration`. `external` alone requires `host_id` (1–64 ASCII identifier). A changed selection clears the prior plan, configuration assertion, and authentication/discovery evidence. Submitting the current selection again keeps any configuration assertion and saved report evidence and restores the corresponding phase after cancellation. |
| `preview` | Named native adapters only, not `host-managed`. `operation` is `configure`, `authenticate`, or the narrowly scoped `recover` flow below. Inspects the current baseline and derives the command or new Copilot file creation, backup, and confirmation hash without connecting. An existing Copilot file without the selected entry returns `SETUP_EXISTING_CONFIG` for host-side addition. |
| `apply` | Named native adapters only, not `host-managed`. `confirmation_sha256` must match the reviewed preview. Rechecks executable/capabilities where needed and configuration before the command or atomic write. |
| `confirm-authentication` | Named native adapters only, not `host-managed`. Requires configured state; records user confirmation and remains `authentication-required`. |
| `import-discovery` | `file` points to a saved strict host report. Named native adapters recheck the selected entry. All `host-managed` selections bind the report without local configuration inspection. |
| `acknowledge-pending` | `confirmation_sha256` identifies the pending plan inspected by the operator. Rechecks protected success provenance, or preserves eligible uncertain CIMD addition context for a fresh recovery preview. Does not run add or login. |
| `cancel` | No action fields. Saves progress and invalidates an ordinary preview; an unresolved `command-pending` phase remains pending. |

Registration input is one of:

- `cimd`: exact `metadata_url`. Use `https://claude.ai/oauth/claude-code-client-metadata` for Claude Code or `https://vscode.dev/oauth/client-metadata.json` for VS Code Local. For Codex, use the `client_id` from the sign-in request. Omit the legacy `allowlist_confirmed` field in new requests.
- `manual`: nonsecret `client_id` and expected `callback_url` (HTTPS or HTTP loopback, without credentials/fragments). The callback is recorded and shown in preview, not configured by these adapters. Confirm the host's actual callback and Falcon registration; secrets go only through the host's protected flow. Claude Code's native adapter uses CIMD instead.
- `api-client`: absolute `credentials_file` reference. Setup records the path without reading it; this selection remains `advanced-pending` with native service/plugin guidance.
- `host-managed`: no credential fields. Required for `external`. For a named client it uses the server already configured there: setup runs no client command, changes nothing in its configuration and verifies only the saved report. Native setup actions are unavailable.

`server_name` and external `host_id` are 1–64 character ASCII identifiers using letters, digits, underscores or hyphens, starting with a letter or digit. With Claude Code and `host-managed` registration, `server_name` can also start with an underscore. `external`, the Copilot surfaces and any `host-managed` selection move to `selected` without executable detection, and `detect` does not move a `host-managed` selection to `installation-required`. Otherwise Codex, VS Code Local and Claude Code can enter `installation-required` when their executable is missing. Service mode remains `advanced-pending`. Missing capabilities and unsafe reuse require guided action; they never trigger a setup-managed DCR fallback.

A normal native path is `new` → `selected` → `review-required` → `command-pending` → `authentication-required`, followed by importing a matching report into `authenticated` or `tool-discovery-verified`. Missing installation, service mode, cancellation, and incomplete native work have separate phases. `authenticated` is reached by a matching saved authenticated report that does not show an available search tool. `search_tool_available` is then `false`, or absent when the report does not tell; user confirmation alone does not reach it. Setup returns exit 0 only in `tool-discovery-verified`, exit 1 for other ordinary phases, and exit 2 for global input/I/O/action errors. A successful detect, selection, or preview therefore normally exits 1.

The `host-managed` path, for `external` or a named client, is `new` → `selected` → `authenticated` or `tool-discovery-verified` after importing a report. If the host cannot complete supported registration and sign-in, it stays `selected`. A valid report without the search tool remains `authenticated` with exit 1; a malformed or mismatched report is rejected without changing saved state. Existing v1 Codex/VS Code native state remains readable; older binaries may reject new selections, so use a separate `--state` path per host workflow.

## Preview, apply, and interrupted commands

Review the preview's executable/argv when present, Copilot config write hash when present, `interactive` flags, config target and original fingerprint, protected backup path, changes, state revision, and `confirmation_sha256`. The Copilot write hash covers the exact new file bytes, including its trailing newline. The confirmation hash binds the plan, selection, and observed executable capabilities where applicable. Apply reconstructs commands or Copilot file bytes from trusted selection data; editing stored plan fields is not an action interface. A changed executable, capability, revision, or config baseline requires a new preview. Name collisions are refused and unrelated configuration is preserved.

After selecting a client that needs an executable, run `detect` to look for it before installing anything. Once setup finds it, preview the configuration. The preview gives the next action and the confirmation hash to apply, or explains that there is no action to apply. A preview that finds the selected server still matches keeps its verification. If the client lost or replaced the server, setup returns to review. After restoring the server or running another native sign-in, import a fresh report. A preview saved by an earlier release may still show `review-required` when there is nothing to apply. Preview again to return to the saved result.

Executable fingerprints stream SHA-256 through a fixed buffer with a 1 GiB byte cap checked before and during reading. Setup requires a regular file with stable metadata and file identity across capability detection and hashing. Preview and apply recheck only the selected executable; a failure identifies that host and blocks its native action.

Configure backs up an existing configuration before a native change. Before a command or file write, setup durably records `command-pending`. A failure, timeout, interruption, or failed postcondition can leave partial changes. Inspect the host and protected backup, then submit `acknowledge-pending` with that pending plan's hash. Preview the inspected current baseline before another apply. Setup does not retry, force an overwrite, restore a backup, or claim rollback. Cancellation does not clear this inspection requirement.

A successful native command or Copilot file write is followed by a configuration postcondition check. It establishes local configured state only; even an authentication command's exit status does not attest authentication. An already matching server can skip an add/write, subject to Codex's registration-provenance check. Its receipt binds a reviewed addition to the selection and to that configuration file. A client ID that Codex saved for the server must still be the selected one. The receipt does not inspect hidden OAuth identity.

## Recover a partially completed Codex CIMD setup

A native add can create the selected HTTP entry before authentication finishes. If it times out, a matching URL or a later external login does not establish the missing registration provenance. Keep the pending state and inspect the native entry and protected backup first.

Submit `acknowledge-pending` with the pending plan's exact confirmation hash. It performs inspection, not another add or login. An unchanged entry with valid protected success provenance can restore its configuration binding, including when a receipt was saved before a state-save interruption or a later authentication attempt failed. Authentication and tool discovery still require the matching saved host report.

When the acknowledged original plan was an eligible Codex CIMD addition to an absent entry, setup retains that uncertain context. Preview `operation: "recover"`, review the freshly detected executable, exact existing entry and configuration hash, then apply the new confirmation in an interactive terminal. Recovery invokes an explicit native CIMD login; it does not overwrite or duplicate the server. A changed configuration or executable requires a new preview. An arbitrary preexisting entry or manual-registration state cannot use this path.

Successful recovery records completed native CIMD login provenance, rather than claiming the old addition completed or independently attesting OAuth identity. Its postcondition requires unchanged configuration. Setup then waits for the saved host discovery report. Failed or interrupted recovery preserves the original uncertain context and requires inspection and another reviewed preview. Never manufacture a receipt or edit saved state to advance a phase.

## Saved host tool-discovery report

After host sign-in/consent, ask the selected agent to discover available tools and save a report matching the [Codex/VS Code](../examples/setup/tool-discovery.json), [Claude](../examples/setup/tool-discovery-claude.json), [Copilot](../examples/setup/tool-discovery-copilot.json), or [external](../examples/setup/tool-discovery-host.json) synthetic shape. Its schema is the `host_tool_discovery` property of `cqlmatic --schema setup`. It contains `schema_version`, `client`, `server_name`, canonical `endpoint`, `authenticated`, and `tools` with exact `name` and `available` values. New Claude/Copilot reports for native registration also require `effective_oauth_client_id` matching the selected identity and a nonempty `effective_config_source` observed in the selected host session; `host-managed` reports may omit both. Codex/VS Code legacy reports may omit those fields, but a supplied effective client ID must not contradict the selection. `external` requires the selected `host_id`; named hosts omit it. The report must match the selected client/host ID/server/cloud endpoint and contain no duplicate tool names. Exact available `falcon_search_ngsiem` reaches `tool-discovery-verified`.

### Check for search behind `execute_tool`

A hosted server can list `search_tools` and `execute_tool` and not `falcon_search_ngsiem`. A report with only those names does not tell whether you can search. Setup then says that search was not checked.

1. Ask the agent to call the server's `search_tools` for `falcon_search_ngsiem`. This lists tools and runs no query.
2. When the listing returns `falcon_search_ngsiem`, add `{"name": "falcon_search_ngsiem", "available": true}` to the report.
3. When it does not, add the same entry with `"available": false`. Then check your Falcon roles, the enabled tools and consent.
4. Import the report again.

Write tool names without the prefix that the client adds, such as `mcp__SERVER__`.

`execute_tool` can run every tool that your Falcon role permits. Prefer a read-only role.

Import records the saved bytes' SHA-256 and `saved-host-tool-discovery` authentication evidence. A valid authenticated report without the exact available tool reaches `authenticated` and exits 1. For a `host-managed` selection, import also marks `configured: true` with no local configuration fingerprint; this means only that the report asserts a connected server. All reports, including their effective-identity fields, are caller-supplied evidence rather than independent proof of transport, OAuth, permission, telemetry or completeness. Keep actual reports private; never import bundled synthetic reports as real evidence. Use the handoff to continue into [inventory](INVENTORY.md).

Additional available tools produce an advisory to review host permissions and restrict unneeded tools. Their names do not establish read or write behavior, and their presence does not change whether the exact search tool satisfies setup discovery.

After verification, install and reload the [agent skill](#install-the-agent-skill) before pasting the inventory handoff. If you want optional hooks, [review their effects](#check-each-search-before-it-runs) and install them with the client closed before restarting it. For a new map, the handoff and skill tell the agent to ask **What should I check?** Your agent may show buttons or a numbered list in chat. Installing the skill alone opens no prompt.

- **Quick** checks the sources you pick. You can include fields. No API key is needed.
- **Full** checks all sources and their parsers. It takes longer and needs `search-all` permission. If you have no parser key, ask for setup help, use saved files, switch to Quick or decide later.

The agent saves your choice. You can also use **Change mode** in the terminal. Full is the default. Choosing a mode does not approve a search.

For Quick, choose the searchable target and depth before starting:

| Choice | Impact |
| --- | --- |
| Chosen view or explicit `search-all` | The chosen view keeps its visibility boundary; `search-all` widens the visible-source census and needs separate authorization. |
| Sources only | See which sources have data. |
| Sources and fields | Also see a sample of fields from each source. |

Confirm the cloud/CID, source IDs, exact target/view, absolute UTC window and authorization before any search. What the user's request names is confirmed. Set finite query/time budgets. `search-all` is an explicit choice, never automatic authorization. Full scouting emits that target regardless of the saved environment view; without permission for it, use an authorized Quick or selected-source workflow and leave full-map coverage pending. Later query execution must retain its confirmed target and view.

**Change mode → Full** lets you switch later without discarding saved evidence. Quick evidence alone does not establish Full completion. See [inventory modes and completion](INVENTORY.md#full-and-quick-discovery).

## Install the agent skill

The agent skill tells your assistant how to work with CQLmatic: which commands to run, how to hand search results back, and what the saved evidence does and does not show. Install it once per client. You can do this before connecting Falcon.

```sh
cqlmatic skill install --client CLIENT
```

| `--client` | Skill directory |
| --- | --- |
| `claude-code` | `$CLAUDE_CONFIG_DIR/skills` when that variable has a value, otherwise `~/.claude/skills` |
| `codex`, `vs-code` | `~/.agents/skills` |
| `copilot-cli`, `copilot-app`, `copilot-vscode` | `$COPILOT_HOME/skills` when that variable has a value, otherwise `~/.agents/skills` |

For another host, pass its user-level skill directory with `cqlmatic skill install --dir DIR`. To update, you can also pass the `cqlmatic-companion` folder printed by the previous install. A verified setup names the command for the selected client in its next actions.

The command writes `cqlmatic-companion/SKILL.md` and eight guides in `cqlmatic-companion/references/`, including setup and inventory. If local guidance is incomplete, the skill directs the agent to [public documentation](https://docs.cqlmatic.dev/) when available. Check online guidance against the installed version and keep private details out of documentation requests. Links to other documentation point at this release in the public repository. After an upgrade, run the command again: it replaces those files with the current release's copies and leaves other files in the folder alone. It refuses to write over a link or anything that is not a regular file.

Installing the skill makes no network call, changes no client configuration and grants no search authorization. Start a new agent session, or use the client's skill reload command, so the client reads it.

On Windows, installation retries briefly when a file is in use. If an update still stops, close the program holding the file or restore write access, then run the same command again. The message tells you which file failed and whether any files already changed.

## Check each search before it runs

In Claude Code and Codex, CQLmatic can check every NG-SIEM search the agent makes before the client runs it, whether or not the agent used CQLmatic for the query. **The default installs both capture and a guard that can deny a search.** For results alone, append `--hooks capture`. Preview with `--dry-run`. The hooks are optional and the assistant can relay saved results without them.

**Using npx?** For persistent hooks, run the install command from a stable installation, such as an extracted native release. For a user-local npm install on a supported platform, use the following from outside the source checkout. Keep this directory in place. The on-demand npx cache can disappear, so the installer refuses to register its executable unless you supply a trusted stable `--program` command instead.

```sh
npm install --prefix "$HOME/.local/share/cqlmatic-tools" cqlmatic@0.2.1
"$HOME/.local/share/cqlmatic-tools/node_modules/.bin/cqlmatic" --version
```

Use that same full command path in place of `cqlmatic` below. Close the client, then install the hooks for the CrowdStrike MCP server:

```sh
cqlmatic env capture --client claude-code --server SERVER --install
```

Use `--client codex` for Codex, and spell `SERVER` as in the [capture hook table](INVENTORY.md#scrappy-mode-capture-the-agents-searches). A verified setup for Claude Code, Codex or a Copilot client names this command, with the selected server name, in its next actions. The command writes both hooks into the client's settings, and both run the same command: the capture hook after each search, and the guard before it. For `claude-code` the capture hook has a second entry, `PostToolUseFailure`, because that client reports a failed call as an event of its own. Install again after an upgrade from a release that wrote only one. Codex asks you to review and trust the new hooks with `/hooks`.

The guard checks the call's `query_string` and tells the agent what check found. It stops a search only when check's outcome is `needs-fix`, a [blocking warning](QUERY-REFERENCE.md#blocking-warnings) the query neither fixed nor accepted. It never stops the outstanding probe of a running discovery, even when the active map lacks the source or field the probe measures. Its other answers make no permission decision, so the client goes on with the call as it would without the hook, including its own approval of it.

| Check finds | The agent sees |
| --- | --- |
| The query is `needs-fix` | The call is denied, with a reason that begins `CQLmatic check blocked this search:` and lists each unanswered blocking warning. Fix the query and search again, or, only when it is right as written, add `// cqlmatic accept CODE: why the query is right` |
| The query violates a known platform rule, such as an argument outside its allowed range | A note that begins `CQLmatic check expects the search platform to reject this query, but did not block the search.` and lists check's errors, then its warnings |
| An argument or a function is missing from the bundled reference | A note with the reference version and date, known arguments or a command to list known functions, and a spelling suggestion when available. The search proceeds. |
| Any other error or warning, including a recent version requirement, a `groupBy` without `limit=max`, or an informational `sort` or `table` without `limit` | A note that begins `CQLmatic check found the issues below and did not block this search. Wait for the tool result.` |
| Only blocking warnings that the query accepted | A note that begins `CQLmatic check allowed this search with accepted blocking warnings. Wait for the tool result.` |
| Only other informational notes, or nothing | Nothing |

Each diagnostic is one line, `- CODE at line L, column C: MESSAGE`, or `- CODE: MESSAGE` when check gives no position, without the query. Errors come first, then warnings, then the informational silent-cap notes (`CQL_GROUPBY_LIMIT` for a `groupBy` without `limit`, whose documented default is 20,000 groups, or with a number as its limit, and `CQL_DEFAULT_ROW_LIMIT` for an informational `sort` or `table` without `limit`). When the query accepted blocking warnings with `// cqlmatic accept CODE: why the query is right`, the first line after the heading is `- Accepted blocking warnings in this query: CODE, CODE. Verify each override is intentional.`, naming each accepted code once and leaving out the reasons. A note or a denial reason is kept within 200 lines and 8,000 characters. In a longer note the longest messages are cut short and end in `...`, so that every line keeps its code. Only when there are too many lines are some left out, from the end, warnings before any error, and the note ends with `- and N more. Run cqlmatic check on the query to see all.` The full accepted-codes line stays, including when other lines are shortened.

The guard uses the inventory's map only when the call's `repository` is the map's confirmed view, with `search-all` for a call that names none. When no state file exists, no map is built yet, or the call targets another view, it runs static checks without a map and stays quiet on clean queries. When a configured inventory cannot be read, or its bound active map for that view cannot be loaded, it still runs static checks—including blocking static `needs-fix` warnings—and adds a redacted notice to the denial, diagnostic note, or clean-query `additionalContext` stating that only static checks ran and source/field grounding was skipped, with the `cqlmatic status` command that gives the reason (matched discovery probes stay exempt and quiet). It saves no query leads and writes no file.

An accept for a warning that does not block, an unknown code, or a blocking warning absent from the query yields an advisory. A malformed or duplicate directive blocks the search. Explain the choice in at least eight non-space characters.

When a captured search of the selected target returns rows despite a static refusal, `cqlmatic status` counts the first checker error by diagnostic code. It includes the function name only for cataloged functions and recognized legacy names. The counts are stored separately from the capture outcomes and leave later checker verdicts unchanged.

To see whether the installed guard runs, check it with the `--client`, `--server` and `--state` you installed it with:

```sh
cqlmatic env capture --client CLIENT --server SERVER --check
```

The check validates the hook settings and handler fields first—matcher, single non-duplicate handler, `type: "command"`, synchronous execution, client/platform `shell`, Claude Code `"onFailure": "continue"` (absent on Codex), integer `timeout` from 1 to 600 seconds, and a current fail-open wrapper—before running a recognized guard command in the client's shell (`/bin/sh -c` on macOS and Linux, or PowerShell on Windows). Recognized commands include literal CQLmatic executables, `node .../cqlmatic.cjs`, `npx cqlmatic` with an optional version, and supported `guard_observer.py` prefixes wrapping one of those launchers. It sends the synthetic search `#repo=synthetic | sort(_count) | head(10)` and expects a denial naming `CQL_SORT_HEAD`, within the configured timeout. The search and version check share one deadline capped at five seconds. Once that probe passes, it runs `--version` on the recognized CQLmatic launcher (for an observer prefix, the wrapped CQLmatic launcher) and compares it with `expected_version`. Run this for each client after an upgrade, since they may point to different programs. Review an `outdated`, `unusable`, or `unverifiable` registration before relying on it.

The text report starts with `ok:` or `failed:`. With `--json`, check `healthy`, `guard`, `reason`, `installed_version`, `expected_version`, `needs_upgrade` and `map`. The report also identifies `invocation`, `command`, `client`, `timeout_seconds`, `elapsed_ms`, `settings_path` and `state_path`. `guard` is `ok` only when the synthetic probe passes and `installed_version` matches `expected_version`; an older version reports `outdated` (`needs_upgrade: true`), while a newer or unprobed version reports `unverifiable` (`needs_upgrade` is `false` when `installed_version` is newer than `expected_version`, and `true` when the version is missing or older). `needs_upgrade` is also `true` for `wrong-matcher`, `unusable`, `no-answer`, `invalid-answer` and `wrong-answer`, and `false` for `ok`, `no-settings`, `unreadable-settings`, `not-installed`, `disabled`, `launch-failed`, `check-failed` and `timeout`. A `disabled` result means the guard is installed and answers, but the client's own switch in the same settings file, `"disableAllHooks": true` for `claude-code`, keeps every hook from running. Remove the switch or set it to `false`. `--install` names it too. A `check-failed` result means the guard or its observer reported that the search could not be checked. Reinstalling consolidates CQLmatic’s own duplicate or misplaced pre-search handlers under the selected server’s matcher and preserves unrelated handlers. Map status is independent: a guard can pass the static probe even when `map=unreadable` prevents field checks. `map_reason`, which is present only then, says why. The check leaves CQLmatic files alone (and the observer excludes the synthetic probe from its event log). A launcher such as `npx` can update its own cache.

The check shows that the registered command answers in this shell and environment. It cannot show that the running client loaded or trusted the entry, as Codex asks you to with `/hooks`, or that the client starts the command with the same `PATH`. It reads only the settings file that holds the hooks, so it cannot see a switch elsewhere: for `codex` [`hooks = false` under `[features]` in `config.toml`](https://developers.openai.com/codex/hooks), and for `claude-code` [`disableAllHooks`](https://code.claude.com/docs/en/hooks) in a project's or an administrator's settings. It runs only recognized CQLmatic or `guard_observer.py` launchers. For an unrecognized custom launcher that targets this client, server and state, `--check` refuses to run it and reports `unverifiable`; when no handler targets them at all, it reports `not-installed` (no CQLmatic guard). To test an unrecognized custom entry, pipe a `PreToolUse` payload into its command in the client's shell.

If CQLmatic recognizes the search but cannot complete the check, the guard returns a fixed, redacted failure notice (`additionalContext` with no permission decision) to the agent. The notice names the check command above; take its `--client`, `--server` and `--state` values from the hook's command in the client's hook settings. If a configured inventory or its bound active map for that view is unreadable, static checks still run and the denial or `additionalContext` note reports that map grounding was skipped. A notice does not block the search. The client may still continue silently if it never starts CQLmatic, the launcher fails (the managed wrapper buffers output and exits 0 silently on failure), or the client stops the hook. A quiet hook does not prove that the query was checked. Claude Code's managed guard uses `"onFailure": "continue"` (and `"shell": "powershell"` on Windows). Keep a custom `--program` prefix quiet on standard output when it succeeds. For an npm script use `npm --silent run NAME --`.

The standard executable uses a direct invocation in the shell's fail-open handler. A custom `--program` prefix keeps the additional parsing step. Installation recognizes earlier managed wrappers so you can update an existing command.

Choose the hooks with `--hooks`: `capture,guard` (the default for `claude-code` and `codex`), `capture` to switch the guard off, `guard`, or `none` to remove both. When `none` leaves an entry for you to remove, for example because the settings are read-only or have comments, the hook's result is `manual`, the next actions say what to delete, and the command exits 1. When another install holds the lock, or the settings are larger than 8 MiB, it reports an error and exits 2. The installer recognizes the exact generated commands for the chosen client, server and state. When the launcher changes, it can also recognize literal CQLmatic executables, `npx cqlmatic` with an optional version, and `node` running `cqlmatic.cjs`. Use the same `--program` value to manage a hook installed with a custom launcher such as an npm script. If the installer detects a related command it cannot confirm, it leaves it in place and reports `manual`. For `claude-code` it then changes neither capture entry. Remove any separately added capture commands, including commands you retyped in a pipeline, to avoid capturing each search twice.

The installer retains distinct custom matchers and keeps one recognized entry per matcher for this client, server and state. It preserves the settings for each retained handler, such as its timeout. `--hooks none` removes recognized entries, including when you use a directory alias for the same state file. The report gives each hook's result as `present`, `added`, `removed`, `absent`, or `manual`. When hooks are installed, its last next action names the search tool the hook records. If the client spells the server differently, install again with that spelling. Entries for the same client and state under another server name stay, because one inventory can serve two servers. The report names them, with the command that removes them. If they were installed with another `--program`, add it to that command.

```sh
cqlmatic env capture --client claude-code --server SERVER --install --hooks capture
```

Close the client before you install, switch or remove the hooks: a settings change the client saves during the installation can be lost. Upgrading CQLmatic changes no settings, so run the install command again after an upgrade. It replaces the entries an earlier copy wrote for the same client, server and state, from any folder, and the capture entry that 0.1.10 wrote for the same program, server and state, and adds the guard. Before you go back to an earlier release, remove both hooks with this release's `--hooks none`, then install with the earlier one.

The client keeps one settings file. Each installation adds hooks for its server name there, so the hooks of two environments with the same server name all run on every search. To keep several environments apart on one machine, give each its own client profile, through `CLAUDE_CONFIG_DIR` for Claude Code or `CODEX_HOME` for Codex, and install into each profile with that environment's `--state`.

### The guard while you rebuild a map

When you [build a new map beside the default inventory](INVENTORY.md#rebuild-a-map-beside-the-default-inventory), the installed hooks go on serving the present inventory. The guard blocks a search on a source that only the new map has, with `CQL_UNMAPPED_SOURCE`. For a search you write yourself, add `// cqlmatic accept CQL_UNMAPPED_SOURCE: why the query is right`.

The probes of a relay discovery run must be sent unchanged. During such a run for the new inventory, the guard can block its probes, and the capture hook would record their answers in the present inventory. Before the run, remove both hooks for this client, server and state:

```sh
cqlmatic env capture --client CLIENT --server SERVER --install --hooks none
```

An `env pass-through` would record the answers in the present inventory too. For the time of the run, start it with `--state` and the new state file, or connect the client to the server without it.

Give each answer to the new inventory as the run asks. When the run is finished, install the hooks that were there before again and set the pass-through back. A native run sends its own searches and needs none of this.

After `make-default` the installed hooks use the new map without another installation when the program they start is this release or a later one. An older program at a fixed path goes on with the earlier map, so update it first.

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

Use the matching client and server in each command. Events of another client or server are left out and counted under `ignored`, or as `ignored_events` in `status --json --brief`. When they are all there is, a warning says that no search matched, because `--server` must be spelled as in the client's tool names. Keep this file private. The reader uses client, session, call ID and argument consistency to reconcile events. It reports aggregate counts, the observed period and incomplete coverage. A silent pass can leave no event, so a missing verdict remains unknown. `guard-only` has no capture outcomes. `paired-hooks` can include `capture_outcome` records. Pass-through alone runs no guard. The reader limits files to 16 MiB, lines to 256 KiB, records to 50,000 and tracked calls to 25,000.

### Observe paired hooks on the host

If the client does not export outcomes, the source distribution and npm package include an optional Python 3 host wrapper at `integrations/guard_observer.py`. It runs separately from the read-only guard. Use it with paired Claude Code or Codex hooks and a private directory. Create a fresh log for each client. On a POSIX host with paths that contain no spaces, preview the hook commands with these steps.

```sh
observer='python3 /opt/cqlmatic/guard_observer.py /private-dir/events.jsonl /opt/cqlmatic/cqlmatic'
python3 /opt/cqlmatic/guard_observer.py --init /private-dir/events.jsonl claude-code
cqlmatic env capture --client claude-code --server example --hooks capture,guard --install --dry-run \
  --program "$observer"
```

Use the actual paths to the script and native executable. The hook shell interprets the command prefix verbatim. Review quoting and the state path before removing `--dry-run`. Close the client before changing its settings.

After installation, `cqlmatic env capture --client CLIENT --server SERVER --check` recognizes supported `guard_observer.py` prefixes that wrap a recognized CQLmatic launcher (for example `python3` or Windows `py`, optional safe flags such as `-I`/`-u`/`-B`/`-s`/`-S`/`-E`, optional Unix `env VAR=VAL`, `guard_observer.py`, the log path, and a literal `cqlmatic` executable, `node .../cqlmatic.cjs`, or `npx cqlmatic`): it probes the registered observer command without writing to the event log and verifies `--version` on the wrapped CQLmatic launcher. Unrecognized custom wrappers are not executed and report `unverifiable`. You can also test the observer prefix directly before installing (or with an unrecognized launcher) by piping the synthetic payload into it. Use the server name from the installation in both the tool name and `--server`. For Codex, also change the client name in the initialization, installation and test commands.

```sh
printf '%s\n' '{"hook_event_name":"PreToolUse","session_id":"cqlmatic-guard-health-check","tool_use_id":"cqlmatic-guard-health-check","tool_name":"mcp__example__falcon_search_ngsiem","tool_input":{"repository":"cqlmatic-guard-health-check","query_string":"#repo=synthetic | sort(_count) | head(10)"}}' | \
  python3 /opt/cqlmatic/guard_observer.py /private-dir/events.jsonl /opt/cqlmatic/cqlmatic \
  env capture --client claude-code --server example
```

Expect a denial naming `CQL_SORT_HEAD`. The observer excludes this synthetic call from the event log. After using the client, inspect `cqlmatic status --guard-events /private-dir/events.jsonl --guard-client claude-code --guard-server example`. A plain `--install` without `--program` leaves an observer entry untouched as `manual`; to update the wrapped CQLmatic binary while keeping the same script and log path, rerun `--install --program` with the updated prefix. To switch back to direct hooks, remove the observer entries with the original prefix first, then install direct hooks. Repeat any explicit `--state` on both commands.

```sh
cqlmatic env capture --client claude-code --server example --install --hooks none --program "$observer"
cqlmatic env capture --client claude-code --server example --install --hooks capture,guard
```

For a recognized `PreToolUse` search call, the observer allows three seconds on Windows and four seconds elsewhere for the guard inside the host's five-second limit and terminates the child process tree on timeout or stdout over 64 KiB. It forwards child stdout only when the child exits 0 and emits either empty/whitespace output (forwarded as empty and logged as `unknown`) or strict UTF-8 JSON (no duplicate keys or non-standard constants) within 64 KiB whose only top-level key is `hookSpecificOutput` with `hookEventName: "PreToolUse"` and either a non-blank `deny` (`permissionDecision` + `permissionDecisionReason`, logged as `denied`) or a non-blank `additionalContext` (logged as `hook_failed` if it begins like the guard's fixed failure notice, otherwise `advisory`). Validated answers—including denials—are forwarded even if the log file is missing, unreadable, wrong-client, a symlink, or cannot be appended. On launch failure, timeout, non-zero exit (even with a denial on stdout), oversized stdout, or malformed/unexpected JSON, the observer discards child stdout, emits one fixed redacted `additionalContext` failure notice with no permission decision, and logs `launch_failed`, `timeout`, or `hook_failed`. On `PostToolUse` and `PostToolUseFailure`, it records `tool_call` (`executed: true`) for recognized searches before running capture with a 30-second timeout, and never forwards stdout or emits a `PreToolUse` notice. Unrecognized tools, servers, phases, or stdin over 16 MiB stay silent and log nothing. The observer forwards the synthetic health probe's validated answer while excluding it from the event log. Logging is opt-in to an initialized regular file matching the client header (refusing symlinks on POSIX), contains tool name, timestamps, outcome, and SHA-256 digests of session, call ID, and arguments (omitting query and result text; treat digests as sensitive), and stops appending at 16 MiB. Create a new file and update the prefix before reaching that limit.

The wrapper always marks coverage incomplete. It cannot observe a host that never starts it, a kill before it records an event, or every client-side failure. An unavailable log or missing call ID can also prevent a match. Pass-through alone has no pre-search guard.

## Parser inventory is a separate connection

Signing in to the MCP server lets you search. To read parsers for Full discovery, ask your Falcon admin for an API client with **NGSIEM Parsers: READ** in the same account and cloud. If authorized, create it on the page for API clients in the Falcon console. You only need read access.

**Set up a key** in your own terminal. Choose **Parser setup → Set up an API key** or run:

```sh
cqlmatic env inventory --setup-key
```

Use the same `--state FILE` as your inventory when you use a custom location. Run the command as the same local user as your agent. The terminal offers:

- **Save on this device** — Store the key in macOS Keychain, Windows Credential Manager or Linux Secret Service. Replacing a saved key requires confirmation.
- **Use once** — Enter the key for one approved parser read in this terminal, after confirming the target and limits. Only the parser results and run details are saved.
- **Later** — Leave parser setup pending.

Enter the client ID, client secret and API base URL only at the hidden terminal prompts. For the URL, you can also type `us1`, `us2`, `us3`, `eu1`, `sa1`, `usgov1`, or `usgov2` in any case, with or without the usual hyphens (for example, `US-GOV-2`). If your client requires a member CID, skip these prompts. Choose **Parser setup → Use an existing key file** with the matching `member_cid` instead. Press Ctrl+C at the menu or any question to cancel. Never put the ID or secret in chat, a command or a request.

Use the same inventory path each time. The key is tied to the selected account when saved, or on its first approved read if you saved it before choosing an account. Check that the client belongs to that account. A matching cloud alone cannot verify ownership. Saving creates no credential file and changes no persistent environment variables. Existing key files stay in place. If the OS vault is unavailable or locked, setup reports the problem with no silent fallback. Choose **Use once**, unlock the vault or return later.

After saving, tell your agent **Done**. Never send credential values. Saving alone makes no API request and earns no green check. A later read needs separate approval: submit `fetch-parsers-with-saved-key` with `max_pages`, `max_parsers` and `max_seconds` to the same inventory, without a credentials path. For example, after approving these limits:

```json
{"schema_version":1,"action":{"kind":"fetch-parsers-with-saved-key","max_pages":10,"max_parsers":100,"max_seconds":30}}
```

Use `cqlmatic env inventory --request REQUEST_FILE --json` (and the same `--state FILE` when selected). A successful parser read earns the API check. Check that the catalog is complete before binding parsers. If the reply names a limit or parsers that could not be read, repeat the read: it gets the missing parsers first. An incomplete import can reopen previous reviews. Keep original imported files.

Without a client, choose **Change mode → Quick** for selected sources through MCP, or use **Parser setup → Import saved files** with approved saved catalog pages and exact-ID definitions from the same environment. Partial Full work can continue, but full-map completion needs a complete catalog and review. A later parser binding can add fields to measure.

For a definition to import, save the JSON response from `cqlmatic env parsers --environment PATH_TO_PRIVATE_STATE/environment.json --credentials-file PATH_TO_PROTECTED_CREDENTIALS.json --id PARSER_ID`. This detail read returns the matching parser resource with a `script` string. Use `--template` only to retrieve the YAML template for inspection. Keep both outputs private. Retrieval alone does not establish a source binding or measured field presence.

**Can't access a saved key from your agent?** Open a local terminal where you signed in, run `cqlmatic env inventory` with the same inventory path, then choose **Parser setup → Read parsers with saved key**. Review the limits before approving. A [Windows network logon](https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-credreadw) has no credential set. A Linux session needs an available Secret Service.

**Already have a key file?** Keep it outside projects and shared or synced folders. CQLmatic accepts labeled text or JSON in this form.

```json
{
  "client_id": "YOUR_API_CLIENT_ID",
  "client_secret": "YOUR_API_CLIENT_SECRET",
  "base_url": "https://api.crowdstrike.com",
  "member_cid": "OPTIONAL_MATCHING_MEMBER_CID"
}
```

Set `base_url` to the HTTPS address for your explicit cloud.

| Cloud | API base URL |
| --- | --- |
| US-1 | `https://api.crowdstrike.com` |
| US-2 | `https://api.us-2.crowdstrike.com` |
| US-3 | `https://api.us-3.crowdstrike.com` |
| EU-1 | `https://api.eu-1.crowdstrike.com` |
| SA-1 | `https://api.sa-1.crowdstrike.com` |
| US-GOV-1 | `https://api.laggar.gcw.crowdstrike.com` |
| US-GOV-2 | `https://api.us-gov-2.crowdstrike.mil` |

The [FalconPy configuration guide](https://developer.crowdstrike.com/sdks/python/configuration/#base-url) lists the US, EU, and US-GOV API addresses.

Use mode `0600` on Unix and a private user ACL on Windows. Existing files remain supported with `fetch-parsers`: put only the protected `credentials_file` path and explicit `max_pages`, `max_parsers` and `max_seconds` limits in the request. Omit `member_cid` unless needed for your multi-tenant client. Lower-level API commands also support environment variables; see [environment details](ENVIRONMENT.md). Keep secrets out of chat, logs, saved requests, and committed config.

MCP user identity and parser API identity must describe the same tenant/cloud/view. `cqlmatic env identity --cloud us1 --view search-all --credentials-file PATH_TO_PROTECTED_CREDENTIALS.json` derives a local API-client fingerprint without authenticating. Do not substitute that fingerprint for a real CID in an existing MCP target. Multi-tenant use requires an explicitly matching member CID; confirm it with your administrator.

Offline writing, checking, catalog lookup, and status need no Falcon key. MCP discovery uses the client's OAuth. Full-map completion additionally requires parser inventory/review and catalog reconciliation. Native sources can receive an explicit supported native-parser classification. Your assistant uses its own model account; CQLmatic needs no model API key.

## Local state and recovery

Windows defaults are `%LOCALAPPDATA%\cqlmatic\setup\state.json` and `%LOCALAPPDATA%\cqlmatic\inventory\state.json`. Linux setup uses `$XDG_STATE_HOME/cqlmatic/setup/state.json` or `~/.local/state/cqlmatic/setup/state.json`; inventory uses `$XDG_DATA_HOME/cqlmatic/inventory/state.json` or `~/.local/share/cqlmatic/inventory/state.json`. On macOS, setup uses the same `$XDG_STATE_HOME`/`~/.local/state` rule; inventory defaults to `~/Library/Application Support/cqlmatic/inventory/state.json` when neither `LOCALAPPDATA` nor `XDG_DATA_HOME` is set. An empty or relative value of any of these variables counts as not set. Use `--state PATH_TO_PRIVATE_STATE/state.json` for separate environments. The default locations are inside your user profile and rely on its access rules. On macOS and Linux, directories that CQLmatic creates are owner-only (`0700`, files `0600`); on Windows, a new directory takes the access rules of the directory it is created in. An existing directory is used as it is, whoever else can read or change it and whether or not its path passes through a symbolic link or junction, so choose a `--state` location that only accounts you trust can read. A state file itself must be a regular file, not a link. If you [choose another inventory as the default](INVENTORY.md#rebuild-a-map-beside-the-default-inventory), the file `state.json.replaced-by` beside the default inventory state holds that choice. Packs, evidence, and receipts can contain tenant information: keep them private too.

A Windows client that is installed as a package, for example from the Microsoft Store, can keep files that it and the programs it starts create under `%LOCALAPPDATA%` in a [private folder](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-behind-the-scenes). The agent in that client and your own terminal then use different default inventories. Give both the same `--state` path outside `AppData` to share one. `check` and `generate` take that path as `--inventory-state`.

When a storage location cannot be created, read or locked for writing, the error names it. If a sandbox or device policy blocks that location, allow it there or pass another `--state`.

For expired MCP authentication, including a 401 from the MCP host, check the cloud and sign in again in that host. Choose the map's original CID, then import a fresh host tool-discovery report.

For a 401 from the native Falcon API client that persists after its authentication retry, check the API credentials and Falcon cloud.

For a 403, check roles, scopes, CID or member access, consent and the IP allowlist. Where Falcon uses IP groups, ask the administrator which of UI and API access applies to the public IP used by MCP user sign-in. The API key needs API access for its own public IP. Narrow an inconclusive search before retrying. See [troubleshooting](TROUBLESHOOTING.md) for recovery by diagnostic.

References: [CrowdStrike NGSIEM API](https://developer.crowdstrike.com/api-reference/collections/ngsiem/), [Claude Code MCP](https://code.claude.com/docs/en/mcp), [GitHub Copilot CLI MCP](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference), [VS Code MCP configuration](https://code.visualstudio.com/docs/agent-customization/mcp-servers), and installed client `mcp --help`.
