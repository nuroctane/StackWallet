# StackWallet

Local-first, self-custodial, agentic harness for crypto wallets on every chain.

- Wallets organized in folders and subfolders, each with policies, automations and agent grants.
- Real threshold signatures: your devices and your agent each hold a share; no single place ever
  holds a complete key. The agent cannot move funds without a human co-signature.
- 44 chain families, from EVM, Bitcoin, Solana and Cosmos SDK to Qubic and Canton, behind one
  adapter contract (see `docs/CHAINS.md`).
- Agent console (BYOK cloud models) whose every proposal goes through simulation, policy and
  the approval queue before a signing ceremony starts.
- Market data and charts for every asset you hold, fetched directly by the client.
- No server. The web app is a static bundle; the desktop app is Tauri 2 around the same Rust core.

Read `docs/SPEC.md` for the full specification and `docs/SECURITY.md` for the threat model.

## Develop

```powershell
pnpm install
cargo test                      # core + cli
pnpm check                      # typecheck every package
pnpm test                       # vitest across packages
pnpm dev                        # web shell at http://127.0.0.1:1420
pnpm desktop                    # Tauri dev window (needs Rust + WebView2)
```

Build the browser core with `pnpm --filter @stackwallet/web build:wasm`. Rustup reads the
toolchain and WASM target from `rust-toolchain.toml`. Install wasm-pack 0.15.0 and make Clang
available for the Bitcoin library's public-key validation code. On Windows, add the LLVM `bin`
directory to the trimmed path used for pnpm lifecycle commands, and set
`$env:AR_wasm32_unknown_unknown` to the full path of `llvm-ar.exe` before a WASM build.

Workspace elements include **workspace activity** (local events, with mouse/touch terrain
navigation), **balance history** (local totals and readable snapshots), and **transaction history**
(local core signing records plus paginated public EVM/Bitcoin/Solana/Cosmos reads).
Narrow panes retain full details through wrapping, stacked tables and expandable rows.
See [history coverage](docs/CHAINS.md#read-only-transaction-history) for endpoint requirements
and decoding limits.

## Verify a web release

The production workflow builds the static bundle on Ubuntu 24.04 with Clang 18 and the pinned
Rust, Node, pnpm and wasm-pack versions. Before deploying, it rebuilds from a separate checkout
and Cargo home and compares the output byte for byte. The workflow publishes `SHA256SUMS` with
the site and uploads the same bundle as the `stackwallet-web-release` Actions artifact.

For a release from `main`, download the artifact from the deployment run, replace
`RELEASE_COMMIT_SHA` with the full commit SHA shown on that run, and run these commands from the
extracted directory.

```bash
gh attestation verify SHA256SUMS --repo nuroctane/StackWallet \
  --signer-workflow nuroctane/StackWallet/.github/workflows/deploy.yml \
  --source-ref refs/heads/main --source-digest RELEASE_COMMIT_SHA
sha256sum --strict --check SHA256SUMS
```
