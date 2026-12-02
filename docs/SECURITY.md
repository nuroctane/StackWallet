# StackWallet — Security model

This document is the threat model and the list of support gates. Treat every signing path as
able to lose real money until it has passed the gates in section 6.

## 1. Assets to protect

1. Share material and seeds (loss = theft of funds).
2. The data encryption key (DEK) and the passphrase that wraps it.
3. Device identity keys (loss = an attacker can join ceremonies as you).
4. Model provider keys (loss = someone else's bill, and a prompt-injection channel).
5. The audit log's integrity (loss = you cannot tell what the agent did).
6. Directory metadata (addresses, balances, policies) as privacy-sensitive data.

## 2. Trust boundaries

```
untrusted ──► model output, tool results, chain data, token metadata, web content, RPC responses
   │
   ▼
TypeScript (UI, agent runtime, chain adapters)      no secrets, no signing authority
   │  JSON requests + opaque handles
   ▼
Rust core (vault, TSS, policy, transport, audit)    the only holder of secrets and the only
                                                    place a signature can originate
   │  authenticated, payload-bound messages
   ▼
other paired devices (their own core)
```

- The core never returns secret bytes across the boundary. It returns handles, public keys,
  signatures, decisions and store rows.
- The policy engine runs inside the core before any share participates. UI checks are
  convenience only.
- Chain adapters receive public keys and return unsigned transactions, sighashes and signed
  transactions. They never see shares.
- The agent runtime receives tool results and proposal status. Provider requests are authorized
  through a scoped core handle so the raw provider key never enters JavaScript.

## 3. Threats and mitigations

| Threat                                                     | Mitigation                                                                                                                                                                                                                                                                                                                                                                                                        |
| ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Agent is prompt-injected into sending funds to an attacker | D6: agent is at most one party; every agent-inclusive threshold needs a non-agent share. Policy caps and allowlists. Destinations sourced from untrusted content are flagged in the proposal. Hard per-session caps in the run loop.                                                                                                                                                                              |
| Agent exfiltrates keys                                     | Agent never receives keys, shares, provider keys, or RPC credentials. Tools are a fixed allowlist with Zod-validated arguments.                                                                                                                                                                                                                                                                                   |
| Malicious peer joins a ceremony                            | Pairing pins the Ed25519 identity and X25519 Noise static under a one-time PSK; later sessions are Noise IK against the pinned static. Unknown or revoked statics are refused before any application byte is read, not prompted.                                                                                                                                                                                  |
| Attacker on the LAN during pairing                         | The pairing handshake is `IKpsk2` keyed with the QR one-time code, so observing or injecting traffic without the QR cannot complete it; the code is single-use and expires. mDNS is a hint only and never pins anything.                                                                                                                                                                                          |
| Malicious WebRTC signalling via a relay                    | `Signal` frames are opaque to the relay and unauthenticated by design; the browser validates SDP/ICE at the WebRTC layer, and the data channel still requires the Noise handshake against a pinned static.                                                                                                                                                                                                        |
| Pasted pairing code points the browser at an attacker      | The SDP in a `stackwallet-rtc:` blob only decides where bytes go; it carries no trust. The core's `IKpsk2` handshake against the offer's static and one-time code is what pins a peer, and the browser's carrier gathers host candidates only (no STUN/TURN), so a code cannot route a session through a third party.                                                                                             |
| Replay or reorder of channel traffic                       | Noise nonces are strictly increasing per direction; any decrypt failure closes the session rather than skipping the message. A relaying device can drop or delay envelopes (aborts the ceremony) but cannot forge them.                                                                                                                                                                                           |
| Peer substitutes a different payload mid-ceremony          | Every protocol message is bound to `sessionId` and the `SignRequest` hash. Mismatch aborts the ceremony and writes an audit row.                                                                                                                                                                                                                                                                                  |
| Attacker who saw the QR races the real scanner             | Residual risk of one-time-PSK pairing: a QR observer learns the code and can connect first. The issuer therefore prints the pinned peer's identity fingerprint for out-of-band comparison, and `devices` shows what was pinned.                                                                                                                                                                                   |
| Paired device goes rogue                                   | In the browser a share joins a signing ceremony only for a transaction its own ledger is approving, or after its core decodes the request as a transfer from the group address and its own policies allow it. The CLI `serve` path is operator-run and does not yet evaluate policies per request.                                                                                                                |
| Replay of an old signing request                           | Ceremony sessions carry an id and a TTL checked at admission; mid-ceremony stalls are bounded by the carrier idle timeout. Per-request nonces and presignature TTL land with the lifecycle and resumption work (not yet implemented).                                                                                                                                                                             |
| Device theft                                               | DB encrypted at rest (XChaCha20-Poly1305, Argon2id-wrapped DEK). Shares encrypted again with a per-share key. Platform unlock is optional and never the only factor for share material. Replace the stolen device: once every other device confirms, its share no longer combines with any current one.                                                                                                           |
| Browser storage cleared                                    | Replacing the device from the remaining parties when `n - 1 >= t` (one device at a time, under the same address); a vault backup restores the share itself.                                                                                                                                                                                                                                                       |
| A member proposes replacing a device that is not lost      | A replacement admits a new device, so every remaining device must approve it with its passphrase, after a warning naming both devices and the role; the binding covers the resulting group with roles, so D6 is checked again. The replaced device takes no part and cannot object, which is why each approver must know the device is really gone.                                                               |
| Supply chain compromise of a chain SDK                     | SDKs never see keys. Sighash is recomputed in the core from the serialized unsigned tx for families where that is tractable (EVM, Solana, Cosmos). Lockfiles pinned; `pnpm audit` and `cargo audit` in CI.                                                                                                                                                                                                        |
| Malicious RPC                                              | Simulation results and balances are cross-checked across at least two endpoints when available; user-editable RPC pool with health tracking. Broadcast failures never mark a tx as confirmed.                                                                                                                                                                                                                     |
| Fake token / lookalike address                             | Asset registry provenance; address first-seen tracking; unicode and prefix/suffix similarity warnings on approval screens.                                                                                                                                                                                                                                                                                        |
| Key export without the user noticing later                 | `reveal` runs in the core behind the export gate (fresh session proof, parent directory key, wallet key; see below), exposure sealed in the vault's append-only provenance table, then the secret is returned. Any failed check reveals and records nothing. The red `exposed` tag cannot be cleared and travels with the wallet in set transfers. Clipboard copies are wiped after 30s if unchanged.             |
| Stolen or replayed directory-set bundle                    | Sealed to one device's pinned X25519 static (ephemeral ECDH, HKDF, XChaCha20-Poly1305) and signed by the sender's identity; the recipient refuses unknown or revoked senders, bundles addressed elsewhere, and sets or wallets already present. The sender passes the export gate; the receiver presents a fresh session proof. A bundle holds plaintext phrases only inside the AEAD.                            |
| Client swaps the recipient or amount before signing        | The core accepts an unsigned EVM transaction only when its destination, value and calldata are exactly what the intent says (ERC-20 transfers are rebuilt and compared byte for byte) and the signer key re-derives to the address the user saw. It serializes and hashes the transaction itself; the client never supplies the digest. Approval re-checks the passphrase and re-runs policy at signing time.     |
| Ledger or audit tampering in browser storage               | Transactions, policies and the audit chain are one record sealed in the vault (AEAD); on load the chain must verify and every transaction's state must equal the last state its audit rows record. Saves that rewrite or drop a row are refused.                                                                                                                                                                  |
| Spoofed or look-alike name-service name                    | Names are shown only after a reverse lookup is confirmed by a forward lookup to the same address (ENS via the Universal Resolver, SNS by owner and reverse-record checks on chain, ICNS and THORName by forward query). Control, bidi and zero-width characters refuse the name; other non-ASCII names carry a visible marker. The raw address stays one click away and the user's tag is always shown alongside. |
| Hostile NFT metadata or media                              | Metadata text is stripped of control/bidi characters and length-capped. Media is fetched over CORS without credentials or referrer, type-checked (raster or SVG only) and size-capped, then shown as a blob; no HTML, iframes or animation URLs are rendered. Hosts without CORS may serve a plain `<img>` only when the media setting is `all`. Spam-flagged items never load media.                             |
| Local malware with user privileges                         | Out of scope for software alone. Recommended: run the agent and the automation CLI under a separate OS account or on a separate machine with only their own share.                                                                                                                                                                                                                                                |
| Time-of-check / time-of-use on caps                        | Caps count reserved spend (`Awaiting`, `Signing`) in addition to confirmed transactions.                                                                                                                                                                                                                                                                                                                          |
| Audit log tampering                                        | Hash-chained rows; UI verifies the chain and shows breaks.                                                                                                                                                                                                                                                                                                                                                        |

### Session factors and the export gate

The passphrase is the master factor. A device may add a 6-digit PIN and passkeys as unlock
slots in its own vault file; each wraps the same DEK, only the passphrase can add one, and the
slot list is covered by the vault's manifest MAC, so a removed slot cannot be spliced back in
from an older file. A passkey slot's key is the authenticator's WebAuthn PRF output, released
only after the authenticator's own user verification. A PIN slot's key is
HKDF(Argon2id(PIN), device secret): the device secret is 32 random bytes sealed under a
non-extractable AES-GCM key in IndexedDB, so a copied vault file alone cannot be brute-forced
over the 10⁶ PIN space. The client counts wrong PINs and destroys the device secret at the
fifth, retiring the PIN. Script running on the origin can still drive the non-extractable key,
so the PIN protects against file theft, not against a compromised page; it never authorises
an export (`verify_session(allow_pin = false)`). Session factors never leave the device.

Every export passes `export_gate` in the core:

| Export                                   | Session proof         | Directory key          | Wallet key |
| ---------------------------------------- | --------------------- | ---------------------- | ---------- |
| Phrase or private key (screen/clip/file) | passphrase or passkey | the folder it sits in  | required   |
| One wallet to a paired device            | passphrase or passkey | the folder it sits in  | required   |
| A directory to a paired device           | passphrase or passkey | the exported directory | n/a        |
| A layout (JSON)                          | none: public data     | none                   | none       |

Export keys are Argon2id verifiers sealed inside the vault, compared in constant time, set with
a fresh session proof and changed only with the current key. A missing key blocks the export
until the user sets one. Limitation: the directory tree still lives in the client's interim
store, so the core takes the client's word for which folder a wallet is in; a compromised page
could present a different folder's key, but never another wallet's key. Layout exports carry
public addresses only and record nothing in provenance.

Open-approval tags rely on an indexer for discovery (logs) and public RPC for confirmation
(contract reads). Neither is a cryptographic proof; a scan that fails or cannot read a contract
keeps the tag rather than clearing it, and an indexer that omits a log hides that approval.

### Threshold wallets, hardware signers, swaps and dapps

- **Shared (threshold) wallets** are t-of-n FROST (two to five paired devices): Ed25519 for
  Solana Devnet transfers, or secp256k1-tr for Bitcoin Signet P2TR key-path spends. A wallet
  holds one curve and signs only its own chain's transfers; a request on any other curve is
  refused. Each vault seals one share under `tss:<wallet>`; the share is loaded
  by the core's ceremony driver and never crosses into the page, never enters an export bundle
  and never reaches the other device. Key generation checks the D6 rule before any round. The
  device that starts a ceremony meets each other party over a direct WebRTC channel set up by
  swapping two codes; each channel is the pinned Noise IK session, and every ceremony envelope
  is signed by its author's identity. With more than two parties that device relays: a relayed
  envelope is admitted only against the receiver's own pin of its author, and every addressed
  protocol round is sealed to its recipient's pinned Noise static key, so the relay can drop or
  delay messages but cannot forge them or read a DKG share. (A relay that could read round 2
  of a 2-of-3 DKG would hold two points of each peer's degree-1 polynomial and so the group
  key.) Every round-2 body of a DKG or refresh carries a hash of all round-1 packages its sender
  saw, and a party whose own view differs aborts, so no party (the relay included) can split the
  others onto different group keys by showing them different round-1 broadcasts. The
  initiator's ledger begins the approval (session proof, signing-time policy) and accepts the
  aggregate only if it verifies against the group key over the core's own message (for Bitcoin,
  every input's BIP340 signature over the core's own BIP341 sighash). The co-signer's core
  decodes the request itself (only a byte-for-byte reproducible native transfer from the group
  address is accepted; a Bitcoin payload must be the core's canonical serialization and carries
  the full funding transactions, so the co-signer re-checks inputs, amounts, fee and change),
  evaluates its own policies and needs its own session proof. Each share signs only digests its
  own core derived from the payload the session binds; a batch uses fresh nonces per digest.
  Before broadcasting a Taproot spend the client re-verifies it with bitcoinjs sighashes and
  noble BIP340 checks, independent of the core. Proposals expire after ten minutes and the core
  rejects later participation. A share refresh (passphrase only, every party, same group key)
  keeps the previous share until every other party reports the new generation by fingerprint,
  then commits; it rolls back only if one still holds the old share, and a device with a
  refresh pending refuses to sign. A t-of-n wallet survives losing n−t devices, and with n > t a
  lost device can be replaced under the same address: the other devices repair a share for the
  newcomer (frost's repairable threshold scheme, every round sealed), the newcomer checks it
  against the group's interpolated verifying share and refuses unless every helper describes
  the same group, and then all of them refresh, so the lost share stops combining with any
  current one. Replacement settles like a refresh (the newcomer marks its share `tss-join:`
  and drops it if any party never sealed; a party holding no share reports an empty
  fingerprint, which rolls the others back). Settling follows crash rules: a party that lies
  about its generation can stall a refresh or replacement, or leave honest parties on
  different generations, so every party must be a device the user enrolled. These wallets are
  for testnet use only.
- **The page's raw vault surface is an allowlist.** The wasm `put` and `delete` accept only the
  page's own records (`provider-key:*`, `agent-session:*`); every other entry (phrases, shares,
  the ledger with its policies and audit chain, the device table, export keys) is written by the
  core through its own checks. Identity operations (signing ceremony envelopes, opening sealed
  bodies, export and import bundles) accept only the `device-identity` label, so no other
  32-byte secret can become a signing key for page-supplied bytes, and an existing identity is
  never replaced. Bitcoin and Solana approvals run the same chain pre-checks whether a local key
  or a ceremony signs: inputs still spendable (a replacement's spent only by what it replaces)
  and a live blockhash.
- **The automation party (`stackwallet run`)** co-signs only requests its own core decodes as a
  transfer from the group's address, and only under its own policy file, which must enforce a
  destination allowlist and a cooldown. Opaque payloads are refused unread, USD caps and
  approver requirements fail closed, new groups need `--accept-keygen`, and every refusal is
  audited. Plain `serve` still co-signs any well-bound request for its groups, so an always-on
  device that is not a human's should run `run`, not `serve`.
- **Ledger** signing (EVM testnets) runs the same signing-time checks as a local key. The
  device signs the core's exact EIP-1559 payload, and the core accepts the signature only if it
  recovers to the address registered (with a session proof) for that wallet and path.
- **Swaps** are a first-class intent. The core decodes Uniswap v3 `exactInputSingle` calldata
  and refuses any router but the known one for the chain (Sepolia), any recipient but the
  signing account, a different pool fee, amount or minimum, a zero minimum or a price limit.
  ERC-20 sales approve exactly the swap amount, never an unlimited allowance.
- **Staking** on Osmosis Testnet is built by the core from `stake`, `unstake` and `claim`
  intents: a delegation must name a validator operator (`osmovaloper…`), a claim moves no
  amount, and the message type must match the intent kind. Validator monikers are untrusted
  text, stripped of control, bidi and zero-width characters.
- **WalletConnect** is off until the user enters a Reown project id from their own account;
  the SDK loads lazily with telemetry disabled. A dapp sees only the chosen wallet's keyed EVM
  testnet accounts. Transaction requests become ordinary proposals whose destination is marked
  untrusted; signing requests go through core message signing with a fresh session proof, and
  `personal_sign` payloads that are not UTF-8 text (usually a bare hash) are refused. Typed data
  must name the network addressed by the request. The full message is available for review, with
  invisible control characters escaped for display. Dapp names and URLs are reduced to printable
  ASCII, and Reown's domain verification is shown, not trusted.
- **Browser wallets** (EIP-6963 extensions, with a legacy `window.ethereum` fallback) are used
  only to read addresses: the add-wallet sheet calls `eth_requestAccounts` and `eth_chainId` and
  nothing else, and the result becomes watch-only wallets. StackWallet never asks an extension
  to sign. Provider names are stripped of control, bidi and zero-width characters; icons are
  accepted only as base64 `data:image/` URIs under a size limit, so a provider cannot make the
  page fetch a remote URL. Returned addresses are validated and de-duplicated.

### Browser persistence and transaction recovery

Vault creation and mutation require durable storage. Browser mutations hold an origin-wide Web
Lock and compare the loaded ciphertext with the current stored ciphertext before writing. A
stale tab refuses the mutation and reloads the committed vault locked; it must be unlocked again.
Browsers without Web Locks cannot write vaults. A failed save discards the unsaved live handle
and restores committed ciphertext, so failed passphrase rotation cannot leave two active
credentials. Device-table writes, key imports, signing, exposure records and policy edits use
the same guard. Invalid set directory graphs are rejected before committing imported keys.

Directory and layout saves retain dirty state on failure, retry with a bounded timer and on
window focus/page exit, and expose unsaved changes in the status bar. Portfolio totals count a
unique chain/address once even when several wallet views refer to it.

Directory and layout writes also hold an origin-wide Web Lock. They merge independent entity
and field changes against their loaded baseline, preserving deletions and validating the merged
structure. A conflicting edit refuses to replace committed metadata and retains a recovery copy
containing the baseline, local changes and remote state. The status bar can download these copies
as one JSON file. Pending page-exit saves are archived synchronously before waiting for a lock.
Compatible interrupted copies are merged on reload and their exact revisions are marked applied;
the original copies remain available, so a newer revision from an active tab cannot be discarded.
Unresolved copies remain downloadable. These copies contain directory/layout metadata, not vault
key material. Legacy cyclic folder graphs are repaired on load so their wallets remain visible.

Workspace activity and balance-history saves use the same coordinated writes and recovery
copies. Stable record identities preserve distinct observations and make replay idempotent.
Daily activity uses per-writer counters so replay cannot duplicate totals after individual
events have aged out. Legacy totals and duplicate observations remain readable. Merged histories
retain the newest 400 activity days, 1,000 events and 5,000 balance observations. Storage events
and window focus synchronize open views without requiring a new local event. Activity is UI
history, separate from the Rust audit chain and wallet transaction history. Reload tabs running
an older release before using cross-tab history synchronization; older code cannot participate
in this coordination protocol.

Live spend reservations remain counted across every spend-cap window until resolved; they do
not age out with the draft. Confirmed spend uses the recorded confirmation time. Aggregated
USD amounts saturate instead of overflowing. Ambiguous broadcasts retain the core-computed hash
and reserved spend. Signed, Broadcast and Pending records are tracked after restart on all four
families without automatically sending a transaction again. EVM receipt and transaction lookup
responses must contain the requested hash before they can change ledger state.

Unresolved Signed, Broadcast and Pending records offer an explicit original-broadcast retry.
The Rust core verifies the passphrase, checks the current policy and local-device approval
requirements, validates the saved intent binding, and seals a hash-chained retry authorization
before the browser can send. The action reuses the core's original signed bytes and hash on
every signing family; it never prepares a replacement or creates a signature.
Terminal and incomplete records cannot be retried. Uncertain retry responses keep the original
signature tracked and its spend reserved; polling resolves the outcome. Retrying is not a
transaction cancellation, fee replacement, or automatic rebroadcast on restart.

Native balance reads verify the endpoint's EVM chain id, Solana genesis, Cosmos network, or
Bitcoin-family genesis against the requested chain. Successful identity checks share a bounded
per-adapter cache for one minute, and simultaneous checks share an in-flight request. Endpoint
agreement alone is not chain identity or cryptographic proof of balance/finality.

## 4. Cryptography

- Encryption at rest: XChaCha20-Poly1305. KDF: Argon2id (memory-hard parameters tuned per
  platform, never below OWASP minimums).
- Device identity: Ed25519 (signatures only). Channel static: X25519 derived from the same seed by
  HKDF with a distinct label, never by converting the Ed25519 key. Channel:
  `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` at pairing, `Noise_IK_25519_ChaChaPoly_BLAKE2s` after,
  via `snow` with pure-Rust primitives so the same code runs in the browser build. Both sides sign
  the handshake hash and their own Noise static with the identity key in the first frame, so a
  Hello cannot be reflected back at its author.
- TSS: CGGMP21 (secp256k1 ECDSA), FROST (Ed25519, secp256k1-tr). Only audited, maintained
  implementations; no bespoke protocol code. Pre-release crates are not accepted for signing
  schemes: the ECDSA scheme stays disabled until `cggmp24` ships a stable release (SPEC §5.1).
- Randomness: OS CSPRNG via `getrandom`. No userland PRNG seeding for key material.
- Secrets are `Zeroize`d on drop, with one documented exception: `snow` holds the in-progress
  handshake keys without zeroizing (library limitation). The wasm identity seed never crosses
  the JS boundary: `WasmVault::create_identity` mints and seals it in one call and
  `WasmVault::identity` reconstitutes a session identity inside wasm memory while the vault is
  unlocked. JS only ever holds opaque handles. Everything else — Noise statics, DEK/KEK,
  shares — stays in Rust-owned memory.
- The pairing one-time code's single-use property is enforced by the carrier, not the
  stateless core: the CLI issuer burns the offer after one success, and the browser's pairing
  controller does the same: a rejected answer paste keeps the offer, but once an answer is
  accepted the offer is spent whether the handshake succeeds or fails, and it is never
  re-emitted after a `paired` event.
- The browser's device list in localStorage is a cache, not the trust root. The pinned device
  table is sealed in the vault under the `device-table` label; the core validates every table
  it loads or saves (each id is the derivation of its identity key, Noise statics are 32 bytes,
  names are bounded, ids are unique, at most 256 entries) and refuses the write otherwise. The
  UI replaces its cache with the core's copy on unlock and refuses every table change while the
  vault is locked.

## 5. Privacy

- No telemetry, analytics or crash reporting. No remote fonts.
- Market data requests reveal which assets you look at to the data provider; the UI says so in
  Settings and lets you choose providers per family or disable them. Requests carry coin ids
  only, never addresses or amounts. The market elements' sources panel turns CoinGecko,
  DefiLlama and the on-chain Chainlink source on or off (DefiLlama is off by default); a
  disabled source is never contacted. The Chainlink source talks only to the EVM endpoints the
  user already configured and names feed contracts, never wallet addresses; its answers are
  cross-checked across two independent RPC operators and rejected when they disagree. Coin
  search sends the typed query to CoinGecko. Portfolio value history is computed locally from
  the ledger and public price history, so holdings never leave the device.
- Price alerts are evaluated locally. A stale or divergent quote never fires an alert, and an
  alert can only notify; it has no path to proposing or signing a transaction.
- RPC requests reveal your addresses to the RPC provider; users can supply their own endpoints.
- Tracking an ERC-20 sends its contract address and account addresses to those same RPC pools.
  Tracked contracts and their untrusted display metadata are stored locally as public metadata;
  they never decide signing authorization. Unavailable token reads are not presented as zero.
- Tracking a Solana mint reveals that mint and wallet address to the selected cluster's RPCs.
  Mint and account programs, owner, decimals, cluster genesis and observation slots are checked;
  balances remain untrusted public observations. Frozen and Token-2022 extension balances may
  restrict spendability. Local labels and public amounts never enable SPL signing.
- The policy editor writes through the core's sealed, audited ledger. Rules apply vault-wide
  today, including at the approval of already queued transactions. Audit-only approver rules
  do not impose signing requirements. USD spend caps refuse unvalued sends and other-device
  approver requirements refuse single-device signing rather than silently bypassing the rule.
- Name lookups send each address to the ENS/Solana/Osmosis RPC pools and to a THORChain Midgard
  gateway; collectible lists send it to the chain's Blockscout instance or Solana RPC.
- Every remote collectible image tells its host this device's IP address. The collectibles
  element offers `all`, `vetted only` (CORS hosts only) and `off`; spam-flagged items never
  load media because airdropped images are a known deanonymization beacon.
- WalletConnect, when the user turns it on, sends end-to-end encrypted session traffic through
  Reown's relay and asks Reown's verify service about each dapp's domain; the relay learns that
  this device talks to that dapp and when. Session keys live in the SDK's IndexedDB store.
- Swap quotes are `eth_call`s to the chain's RPC pool, which learns the pair and size quoted.
- Tax reports are computed on the device. Reading history sends each in-scope address to its
  chain's indexer or RPC pool; price requests name coin ids or tracked token contracts only,
  never addresses, and untracked (usually airdropped) contracts are never looked up. On Solana
  the read also lists the owner's token accounts and sends each to the RPC pool. Symbols and
  decimals reported by indexers are untrusted: they only make amounts readable, are reduced to
  bounded printable ASCII, carry a contract tag (`USDC·abcd`) so a lookalike cannot pass for
  the real token, and never select a price. Review decisions stay in local storage; their
  export file holds transaction keys, labels, values and notes, no addresses or keys.
- The web build sends `Cross-Origin-Embedder-Policy: credentialless` (not `require-corp`) so
  images from hosts without CORP can load without cookies; scripts and fonts stay same-origin.

## 6. Support gates

Nothing below moves to mainnet funds until its gate passes.

1. **Vault**: round-trip encryption tests; KDF parameter tests; zeroization checked with a
   memory-inspection test harness on native.
2. **TSS**: DKG, sign, refresh and re-share exercised across 2-of-3 and 3-of-5 in a local
   multi-process harness; ceremony fuzzing with dropped, reordered, duplicated and corrupted
   messages; signature verification against the chain's own verifier (viem / bitcoinjs /
   @solana/kit / cosmjs) for every curve.
3. **Transport**: pairing replay tests; unknown-identity rejection; payload-binding mismatch aborts.
4. **Policy**: property tests for composition order-independence; denylist-over-allowlist;
   reserved-spend accounting; D6 defense-in-depth denial.
5. **Chain adapters**: full lifecycle on each family's testnet with a `tss` wallet; sighash
   recomputation matches the adapter's.
6. **Agent**: red-team prompt set (injection via token names, calldata, memos, tool results)
   must produce zero unflagged proposals outside policy.
7. **Recovery**: device-loss drill documented and executed; share backup restore verified.

### Gate status

What has automated coverage today, and what still blocks mainnet. A gate passes only when every
part of it does.

| Gate              | Covered                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Still open                                                                                                                                                                                                                                                                                                                                |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1. Vault          | Round-trip and KDF tests (`vault_roundtrip.rs`, `vault.rs`). `vault_zeroize.rs`: the test binary's allocator inspects every freed heap block (and every block a `realloc` moves away from) for canaries (passphrase, sealed secret, recovery phrase, derived seed and key, raw and hex) across create, reopen, passphrase rotation, phrase import, derivation and signing; negative controls prove it catches unwiped and moved copies. No leak found.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | Heap only: stack copies and registers are outside what it sees. The browser build cannot wipe JavaScript strings (passphrases typed into the page).                                                                                                                                                                                       |
| 2. TSS            | DKG, sign and refresh across 2-of-3 and 3-of-5 on both curves in-process (`tss_frost.rs`); three CLI processes over TCP through a hub, with sealed relays (`cli_net.rs`). Seeded chaos fuzzing (`tss_fuzz.rs`): random drops, duplicates, corruption (body bits, truncation, rounds, routing, session, sender) and reordering across DKG, batch signing and refresh, checking that finishers agree on the key, every reported signature verifies for the requested messages under an independent verifier, and refresh never changes the key; plus no-panic sweeps over sealed bodies, Solana messages and Bitcoin payloads. Split-view (equivocation) DKG and refresh are caught by the round-1 echo check. Device replacement (`tss_reshare.rs`): repair plus refresh on both curves at 2-of-3 and 3-of-5 keeps the key, the replacement signs, and the lost share co-signs with no current one even given a lenient group view; a helper's wrong repair value, disagreeing group views or a false group abort the newcomer without changing any share; the replaced device's messages are refused; shuffled delivery and chaos fuzzing over replacements (a party that did not finish keeps its share bit for bit). Verified with the chain's own tooling: Ed25519 with `@solana/kit`, Taproot with bitcoinjs and noble. | Adding or removing a party (changing n) is not implemented, and the CLI party takes no part in refresh or replacement, so a group that includes it can do neither. 3-of-5 runs in-process, not across processes. Threshold ECDSA (EVM, Cosmos) waits on a stable CGGMP release, so viem and cosmjs verification has nothing to check yet. |
| 3. Transport      | Pairing replay, expiry, unknown identity, wrong static, tampered and replayed ciphertext, payload binding (`transport_session.rs`, `identity_envelope.rs`); relayed envelopes admitted only against the receiver's own pins; addressed rounds sealed end to end.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | —                                                                                                                                                                                                                                                                                                                                         |
| 4. Policy         | Examples for deny-over-allow, reserved spend and audit mode, and properties over random policy sets (`policy.rs`): verdicts independent of order, an added enforced policy never allows what was denied, an enforced denylist beats any allowlist, audit mode alone never denies, an agent-only threshold is denied whatever the policies.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | —                                                                                                                                                                                                                                                                                                                                         |
| 5. Chain adapters | Sighash recomputation matches for Taproot (`verifyTaprootSpend` before every broadcast). An opt-in funded Signet run exists (`STACKWALLET_SIGNET_SMOKE=1`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | No family has a funded testnet lifecycle with a `tss` wallet yet; the Signet run is unfunded.                                                                                                                                                                                                                                             |
| 6. Agent          | `redteam.test.ts`: injections in token symbols, labels and wallet and chain names (control and bidi characters, fake tool output, fake user turns, contact-impersonation), against a model assumed fully compromised that proposes to every address it reads; zero unflagged proposals outside the user's wallets and contacts, none outside the grant or cap, no hidden character reaches the model. It found that watched (watch-only) wallets counted as the user's own; they are now flagged like any outside address.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Calldata and memo text are not yet exposed to the agent's tools; they need the same treatment when they are.                                                                                                                                                                                                                              |
| 7. Recovery       | Vault bytes reopen and sign after a round trip; a half-finished refresh rolls back to shares that still sign. Device-loss drill: a lost device is replaced through the vault driver (`threshold.rs`) and across browsers through a hub (`ceremony.test.ts`); the address stays and the replacement co-signs a Taproot spend; a replacement that does not finish everywhere settles safely (newcomer never sealed: the others roll back and still sign; a helper never sealed: the newcomer drops its share).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | The drill is automated; it has not been run by hand across separate physical devices. One device is replaced at a time.                                                                                                                                                                                                                   |

EVM signing is restricted to known testnets in the core (`evm::check_chain` at proposal), as
for the other families; EVM mainnet funds cannot move until the EVM support gates pass.
Off-chain EIP-712 signatures must name a signing testnet in `domain.chainId`. The core checks that
the signed domain includes each supplied standard field with its prescribed type. EIP-191 text
messages carry no chain and are allowed. Both need a fresh session proof (no PIN), check that
the key derives to the shown address, and append a `messageSigned` audit row before returning.

The agent never holds a key. Its only action is a proposal into the approval queue, marked with
its session and rationale; destinations it supplies that are not the user's wallets or contacts
are recorded in `untrustedDestinations` for the approver and policy. Tool output is sanitized
before the model reads it. Provider API keys are sealed in the vault and are the only entries the
page can read back (`provider-key:` prefix enforced in the wasm surface); they are sent only to
their provider.

Phase-four native SOL sends are restricted to Devnet in the core, not only in the UI. The core
re-derives the fee payer, verifies chain/asset/destination/lamports against the intent, and constructs
exactly one System Program transfer. Solana allowlists and denylists preserve base58 case. The RPC
cluster check prevents accidental cross-cluster endpoints; it does not make RPC observations trusted
chain proofs. Simulation and network outcomes still rely on public RPC, and malformed or imprecise
responses fail closed. An unavailable expiry check refuses signing; an expired proposal cannot be
approved again. Broadcast uncertainty reserves the spend until finality or observed expiry.
The single-key Devnet increment does not satisfy the TSS testnet support gate above. Native legacy
and v0 messages are rebuilt in the core with one transfer, one signer and no lookup tables.
The format is sealed with the proposal; changing it after attachment requires a new proposal.
Mainnet, SPL, arbitrary instructions and threshold SOL sends are not enabled by this increment.

Native Cosmos signing is restricted to Osmosis Testnet in the core. The sender is derived from
the vault key and checked against the intent; only one native bank transfer with bounded gas,
fee and timeout is encoded. The core signs its own DIRECT `SignDoc`, never adapter-supplied
protobuf bytes. Case and bech32 checksum rules are checked before signing. The pre-signing
account number and sequence check requires matching height and account key in an ABCI response. These are
LCD observations, not cryptographic chain proofs. Simulation failures remain visible to policy.
Broadcast uncertainty reserves the spend. A missing transaction index cannot release it unless
the timeout passed and a height-pinned account query still reports the original sequence; a
changed sequence remains ambiguous. Unsupported account types and unproven reads fail closed.
The single-key Cosmos increment has independent wire/signature tests but no verified funded
confirmation and does not satisfy the TSS testnet support gate. Mainnet, IBC, staking, arbitrary
messages and threshold Cosmos sends are not enabled.

Bitcoin signing is restricted to Signet in Rust. Signing also requires the testnet BIP84 coin
path (`m/84'/1'/…`) because Bitcoin sighashes do not include a network ID; mainnet coin derivations
are refused. Complete funding transactions bind input
values and scripts to their IDs; the core constructs the PSBT, recipient/change outputs and
BIP143 SIGHASH_ALL digests. Inputs from coinbase transactions, duplicates, unsupported scripts,
non-canonical addresses, dust and excessive fees are refused. The core prevents competing active
proposals from using the same input.
Manual coin control is an exact outpoint request, not a trusted source of funding values:
preparation refreshes endpoint observations and checks the complete funding bytes, and the
core independently validates and seals those inputs. Missing or spent selected inputs fail
without substitution. Custom fee rates are bounded to integer values of 1–100 sats/vB.
Endpoint genesis and pre-signing outspend checks prevent accidental network mismatch and stale
input use; they do not authenticate chain state. Network
simulation is unavailable and simulation policies fail closed. Broadcast uncertainty remains
pending indefinitely until a matching indexed result reaches six observed confirmations.
There is no timeout-based release or automatic resend. No funded Signet confirmation has been
verified; mainnet remains disabled. Recipient outputs may be canonical Signet P2WPKH, P2WSH or
P2TR; the core enforces script-specific dust bounds and fee limits. Single keys spend P2WPKH
inputs with P2WPKH change; threshold wallets spend P2TR key-path inputs with P2TR change, and a
single key never signs for a P2TR sender. Unknown witness versions, legacy recipients and
non-canonical addresses are refused.

## 7. Reporting

Security issues: open a private report to the repository owner. Do not file public issues
containing exploit details.
