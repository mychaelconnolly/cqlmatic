# CQLmatic v0.1.18

Setup now shows which CrowdStrike connections are ready and what to do next. You can start with a few sources without an API key. For a fuller map, your agent can guide you through parser access, or you can use saved parser files.

## Getting started

If npm still shows an older version, [install from the GitHub release](https://docs.cqlmatic.dev/setup/#install-from-github). The release includes the package and checksums.

- Give your agent the project link and ask it to install CQLmatic. The [installation guide](https://docs.cqlmatic.dev/setup/#install-with-an-agent) covers the CLI and the companion skill. You can write and check queries offline.
- Run `cqlmatic setup` to connect to CrowdStrike's MCP server for searches. If your agent already manages the connection, you can keep it.
- Run `cqlmatic status --connections` to see the two saved checks. MCP gets a check when the agent verifies the search tool. The API gets one after a successful parser read. This command makes no live request.

## Choosing what to check

- **Quick** checks the sources you select. Choose sources only or include a sample of fields from each source.
- **Full** checks all sources and needs permission to search `search-all`. To review parsers, use saved files or a separate API client with **NGSIEM Parsers: READ**.
- In `cqlmatic env inventory`, numbered menus guide you through preparing a search, importing results, confirming sources and setting search limits. You can go back or leave work pending.

## Saving a parser key

Press **k** in setup or run `cqlmatic env inventory --setup-key` in your own terminal. Enter the client ID, secret and base URL at the hidden prompts. Keep them out of chat.

Choose **Save on this device** to use macOS Keychain, Windows Credential Manager or Linux Secret Service. Saving a key does not start a parser read. You can also choose **Use once** for one approved read or **Later** to skip setup. See [parser access](https://docs.cqlmatic.dev/setup/#parser-inventory-is-a-separate-connection) for custom inventories, existing key files and accounts that need a member CID.

## Upgrading from 0.1.17

Back up your inventory and finish outstanding searches with the version that started them. You can inspect supported 0.1.17 checkpoints after upgrading. Keep the original executable to resume or settle earlier work. To import a completed 0.1.17 native run, use its checkpoint. Import a standalone one-shot receipt with the version that created it. Receipts already saved in your inventory remain readable.

Run `cqlmatic skill install --client CLIENT` again with [your client name](https://docs.cqlmatic.dev/setup/#install-the-agent-skill), then reload skills or start a new session. The skill includes eight guides and directs your agent to the documentation site when it needs more help.

If you use [search hooks](https://docs.cqlmatic.dev/setup/#check-each-search-before-it-runs), close the client before reinstalling them. Use a stable executable path. The installer now detects temporary npx cache paths.
