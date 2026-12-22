# Threat Intelligence Exposure Catalogs

Maintained exposure catalogs for recent supply-chain campaigns, built from
public threat-intelligence reporting with
[Perplexity Computer](https://www.perplexity.ai/computer) and updated via
PRs as fresh campaigns are reported.

Pass a catalog to a scan with `--exposure-catalog <path>`. Review
the entries against current advisories before production use.

## Catalogs

| File | Campaign | Source |
|---|---|---|
| [`pymilvus-2026-12-22.json`](pymilvus-2026-12-22.json) | PyPI supply-chain compromise of `pymilvus`, the official Milvus Python SDK, via the project's `sre-ci-robot` account and trusted-publishing release workflow (1 malicious version, 3.0.6, published 2026-12-22; code prepended to `pymilvus/__init__.py` steals cloud, Kubernetes, Git, Vault, and AI-tool credentials on import and posts them over HTTP to a hardcoded IP) | [Socket, 2026-12-22](https://socket.dev/blog/pymilvus-compromise) |
| [`zotero-mcp-server-2026-12-10.json`](zotero-mcp-server-2026-12-10.json) | PyPI supply-chain compromise of `zotero-mcp-server` via the maintainer's GitHub account and trusted-publishing release workflow (1 malicious version, 0.18.1, published 2026-12-10; hidden `_stage_once()` CLI hook downloads and launches native Windows and macOS malware when the MCP server or other CLI commands run) | [Socket, 2026-12-11](https://socket.dev/blog/zotero-mcp-compromise) |
| [`agent-framework-2026-11-17.json`](agent-framework-2026-11-17.json) | Microsoft `agent-framework` PyPI credential-stealer compromise (2 malicious versions, 1.26.1 and 1.26.2, published 2026-11-17; `.pth` startup hook harvests environment, credential-file, Azure managed-identity, and GitHub Actions OIDC secrets and exfiltrates them to webhook.site) | [Socket, 2026-11-17](https://socket.dev/blog/agent-framework-pypi-package-compromised-with-credential-stealer) |
| [`bee-js-2026-11-09.json`](bee-js-2026-11-09.json) | Ethersphere release-pipeline compromise of `@ethersphere/bee-js` (1 malicious npm version, 13.3.0, published 2026-11-09 via the project's trusted-publishing workflow; `postinstall` hook turns `scripts/generate-version.cjs` into a remote-code loader with SleepyDuck / EtherDuck Ethereum-contract C2; trojanized Swarm Desktop 0.56.2 GitHub release noted under `_indicators`) | [Socket, 2026-11-09](https://socket.dev/blog/bee-js-compromise) |
| [`strutil-core-2026-11-06.json`](strutil-core-2026-11-06.json) | testmetest / Miasma (Shai-Hulud descendant) credential-stealing worm in RubyGems `strutil-core` 1.0.1 (native-extension `extconf.rb` runs a Bun payload at install; credential theft, self-propagation, AI tool poisoning, conditional wiper) plus related PyPI `pystr-codec` 0.1.0–0.1.2 on the same collection endpoint (2 packages / 4 versions) | [Socket, 2026-11-06](https://socket.dev/blog/shai-hulud-descendant-malicious-ruby-gem) |
| [`litellm-2026-10-21.json`](litellm-2026-10-21.json) | LiteLLM PyPI supply-chain compromise of `litellm` (1 malicious version, 1.107.0, all seven wheels uploaded 2026-10-21; `cook.pth`/`sitecustomize.py` startup hooks run the `privcollect` cloud, SSH, and AI-tool credential stealer and a remote Python loader at every interpreter start) | [Socket, 2026-10-21](https://socket.dev/blog/litellm-compromise) |
| [`tensorlake-2026-10-08.json`](tensorlake-2026-10-08.json) | ChainDrop / Shai-Hulud npm supply-chain compromise of `tensorlake` (1 malicious version, 0.5.144, published 2026-10-08; `preinstall` hook runs obfuscated `lib/setup.mjs` loader and `lib/Math_Symbol.js` credential-stealing, self-propagating worm payload) | [Socket, 2026-10-08](https://socket.dev/blog/tensorlake-compromise) |
| [`memtensor-2026-09-23.json`](memtensor-2026-09-23.json) | MemTensor npm and PyPI credential-stealer compromise (2 packages / 4 malicious versions) | [Socket, 2026-09-23](https://socket.dev/blog/memtensor-compromise) |
| [`openapi-react-query-codegen-2026-08-28.json`](openapi-react-query-codegen-2026-08-28.json) | Mini Shai-Hulud npm supply-chain compromise of `@7nohe/openapi-react-query-codegen` (10 malicious versions published 2026-08-28 across every maintained release line via a comment-triggered GitHub Actions publishing workflow; obfuscated `binding.gyp`/`preinstall` loader targets cloud, npm, GitHub Actions, and AI agent secrets with self-propagation) | [Socket, 2026-08-28](https://socket.dev/blog/openapi-react-query-codegen-npm-compromise) |
| [`mastra-2026-06-17.json`](mastra-2026-06-17.json) | Mastra npm supply-chain compromise (141 packages / 141 versions across `@mastra/*` plus `create-mastra` and the `easy-day-js@1.11.22` typosquat dependency that delivered a cross-platform infostealer via postinstall) | [Socket, 2026-06-17](https://socket.dev/blog/mastra-npm-packages-compromised) |
| [`mini-shai-hulud-leoplatform-2026-06-24.json`](mini-shai-hulud-leoplatform-2026-06-24.json) | Mini Shai-Hulud / Miasma (Hades variant) LeoPlatform/RStreams wave (compromised `czirker` npm account; 26 npm packages + 1 Go module / 27 versions; "Phantom Gyp" `binding.gyp` install hook, Bun-staged infostealer, "Alright Lets See If This Works" dead-drop marker) | [Socket, 2026-06-24](https://socket.dev/blog/miasma-mini-shai-hulud-hits-leoplatform-npm-packages-go-ecosystem); [OX Security, 2026-06-24](https://www.ox.security/blog/alright-lets-see-if-this-works-shai-hulud-miasma-hades-variant-spreads-on-npm/) |
| [`mini-shai-hulud.json`](mini-shai-hulud.json) | Mini/Shai-Hulud May 2026 npm and PyPI compromise (OX Security affected-package table) | Cross-checked against Fleet, Socket, Snyk, Mistral, TanStack, The Hacker News |
| [`mini-shai-hulud-redhat-cloud-services.json`](mini-shai-hulud-redhat-cloud-services.json) | Mini Shai-Hulud compromise of Red Hat Cloud Services (`@redhat-cloud-services`) npm packages (32 packages / 95 versions; "Miasma: The Spreading Blight" worm marker) | [Socket, 2026-06-01](https://socket.dev/blog/mini-shai-hulud-campaign-hits-red-hat-cloud-services-npm-packages) |
| [`laravel-lang-2026-05-23.json`](laravel-lang-2026-05-23.json) | Laravel Lang Composer/Packagist supply-chain compromise across `laravel-lang/lang`, `laravel-lang/http-statuses`, `laravel-lang/attributes`, and `laravel-lang/actions` | [Socket, 2026-05-23](https://socket.dev/blog/laravel-lang-compromise) |
| [`nx-console-vscode-2026-05-18.json`](nx-console-vscode-2026-05-18.json) | Nx Console VS Code extension (`nrwl.angular-console` 18.95.0) compromise published to the VS Code Marketplace on 2026-05-18 (OpenVSX unaffected; remediated in 18.100.0+) | [StepSecurity, 2026-05-18](https://www.stepsecurity.io/blog/nx-console-vs-code-extension-compromised) |
| [`antv-mini-shai-hulud.json`](antv-mini-shai-hulud.json) | AntV / Mini Shai-Hulud May 2026 npm worm wave (324 packages / 643 versions across npm and PyPI; scoped to artifacts detected on or after 2026-05-13) | [Socket, 2026-05-19](https://socket.dev/blog/antv-packages-compromised) |
| [`node-ipc-credential-stealer.json`](node-ipc-credential-stealer.json) | `node-ipc` npm 2026-05 credential-stealer compromise (7 malicious versions) | [Socket, 2026-05-14](https://socket.dev/blog/node-ipc-package-compromised) |
| [`shopsprint-decimal-typosquat.json`](shopsprint-decimal-typosquat.json) | Go `github.com/shopsprint/decimal` v1.3.3 typosquat with DNS TXT backdoor | [Socket, 2026-05-19](https://socket.dev/blog/popular-go-decimal-library-typosquat-dns-backdoor) |
| [`gemstuffer.json`](gemstuffer.json) | GemStuffer RubyGems exfiltration campaign (123 gems / 155 versions) targeting UK local government | [Socket, 2026-05-13](https://socket.dev/blog/gemstuffer) |
| [`glassworm.json`](glassworm.json) | GlassWorm self-propagating IDE-extension worm on Open VSX / VS Code (invisible-Unicode loader, transitive extensionPack/Dependencies delivery, Solana memo C2, credential/wallet theft); 243 `editor-extension` packages / 381 versions + 2 npm packages / 2 versions (245 entries / 383 versions) | [Socket GlassWorm v2 campaign CSV](https://socket.dev/supply-chain-attacks/glassworm-v2) and [Socket transitive report, 2026-03-13](https://socket.dev/blog/open-vsx-transitive-glassworm-campaign); supplemented by [Koi Security, 2025-10-18](https://www.koi.ai/blog/glassworm-first-self-propagating-worm-using-invisible-code-hits-openvsx-marketplace), [Checkmarx, 2026-03](https://checkmarx.com/zero-post/glassworm-targets-developer-ides-again-hiding-staged-malware-behind-runtime-rebuilt-loaders/), and [Sonatype, 2026-03-17](https://www.sonatype.com/blog/hijacked-npm-packages-deliver-malware-via-solana-linked-to-glassworm) |
| [`trapdoor-crypto-stealer.json`](trapdoor-crypto-stealer.json) | TrapDoor Crypto Stealer cross-ecosystem credential/wallet stealer across npm, PyPI, and Cargo/Crates.io (28 npm/PyPI entries / 378 versions; 6 Cargo packages documented under `_cargo_packages`, not matched until Cargo support lands) | [Socket, 2026-05-24](https://socket.dev/blog/trapdoor-crypto-stealer-npm-pypi-crates) |

## Generating catalogs from OSV

`tools/osvcatalog` converts a local [OSV](https://osv.dev) snapshot into
a catalog offline. Bumblebee never queries osv.dev at scan time. Only
malicious-package records (`MAL-` ids, or records aliased to one) are
emitted, with `severity: "critical"`.

Two input shapes are supported. Pick one based on coverage.

**OSSF malicious-packages repo** (recommended, all ecosystems in one
tree):

```sh
git clone --filter=blob:none --sparse --depth=1 \
  https://github.com/ossf/malicious-packages.git mp
git -C mp sparse-checkout set osv/malicious
go run ./tools/osvcatalog \
  -source "https://github.com/ossf/malicious-packages@$(git -C mp rev-parse HEAD)" \
  -o threat_intel/osv-malicious.json mp/osv/malicious/
```

**OSV per-ecosystem dump** (single ecosystem, zip archive):

```sh
curl -fsSLO https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip
go run ./tools/osvcatalog -o threat_intel/osv-npm-malicious.json npm/all.zip
```

Each input path can be a directory tree, an OSV `all.zip` archive, or a
single `.json` record. Supported OSV ecosystems map to Bumblebee as:
`npm`, `PyPI` → `pypi`, `Go` → `go`, `RubyGems` → `rubygems`,
`Packagist` → `packagist`, `VSCode` → `editor-extension`. Records whose
ranges declare all versions affected (a single `introduced: "0"` event)
are emitted with `"versions": ["*"]`; records with only bounded ranges
and no enumerated `affected[].versions` are skipped. Output is
deterministic, validates against the schema, and should be reviewed
before use. The generated `_comment` records scope, per-ecosystem
counts, skip-reason breakdown, and the optional `-source` provenance
label.
