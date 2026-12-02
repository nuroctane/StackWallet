import { useState, type ReactNode } from 'react';
import { erc20Of } from '@stackwallet/chains-evm';
import type { TxRecord, TxState } from '@stackwallet/core-client';
import { Badge, Button, EmptyState, Input, LoadingWord, Panel, StatusDot } from '@stackwallet/ui';

import { vault } from '../core/bridge.js';
import { useVaultView } from '../core/vault.js';
import { findChain } from '../lib/chains.js';
import { decodeCalldata, isUnlimitedApproval, type DecodedCall } from '../lib/decode.js';
import { formatUnits, relativeTime } from '../lib/format.js';
import { signingPreview, type PreviewWarning } from '../lib/signingPreview.js';
import { useRegistry } from '../store/RegistryContext.js';
import { approveAndSend, approveWithDevice } from '../store/txs.js';
import { useDirectory } from '../store/persist.js';
import { LedgerEth } from '../hardware/ledger.js';
import { tokenStore, useTokens } from '../store/tokens.js';
import { AddressLabel, useLabeler } from './AddressLabel.js';
import { useShell } from './ShellContext.js';

export function ApprovalRail() {
  const { ledger } = useVaultView(vault);
  const pending = ledger?.txs.filter((t) => t.state === 'awaiting').length ?? 0;
  return (
    <Panel as="aside" title="Approvals" meta={`${pending} pending`} className="sw-enter min-w-0">
      <ApprovalRailBody />
    </Panel>
  );
}

const STATE_TONE: Partial<Record<TxState, string>> = {
  confirmed: 'text-ok',
  failed: 'text-danger',
  denied: 'text-danger',
  rejected: 'text-faint',
  pending: 'text-warm',
  broadcast: 'text-warm',
  signed: 'text-warm',
  awaiting: 'text-warm',
  expired: 'text-faint',
};

export function StateChip({ state }: { state: TxState }) {
  return (
    <span
      className={`inline-flex h-4 items-center rounded-sw-sm border border-edge px-1 text-[10px] lowercase ${STATE_TONE[state] ?? 'text-muted'}`}
    >
      {state}
    </span>
  );
}

/** One-line description of what a transaction does, in assets rather than bytes. */
export function useHeadline(): (tx: TxRecord) => string {
  useTokens();
  const registry = useRegistry();
  const labeler = useLabeler();
  return (tx: TxRecord) => {
    const i = tx.intent;
    const chain = findChain(registry, i.chainId);
    if (tx.unsigned && 'register' in tx.unsigned && 'signer' in tx.unsigned)
      return `Register the ${chain?.name ?? i.chainId} account and claim its pending transfers`;
    if (i.kind === 'transfer') {
      const token = erc20Of(i.asset, i.chainId);
      if (!token) {
        if (!chain) return `Send ${i.amount} base units of ${i.asset}`;
        const sym = chain.nativeAsset.symbol;
        const decimals = chain.nativeAsset.decimals;
        return `Send ${formatUnits(i.amount, decimals, decimals)} ${sym}`;
      }
      const name = labeler(token, i.chainId).label ?? `token ${token.slice(0, 6)}…`;
      const metadata = tokenStore.find(i.asset);
      if (metadata)
        return `Send ${formatUnits(i.amount, metadata.decimals, metadata.decimals)} ${metadata.symbol} · ${token.slice(0, 6)}…`;
      return `Send ${i.amount} base units of ${name}`;
    }
    if (i.kind === 'contractCall') {
      const call = decodeCalldata(i.dataHex);
      return call.kind === 'call' ? `Call ${call.function}` : 'Call an unknown function';
    }
    const amountOf = (asset: string, amount: string) => {
      if (asset === `${i.chainId}:native` && chain) {
        const d = chain.nativeAsset.decimals;
        return `${formatUnits(amount, d, d)} ${chain.nativeAsset.symbol}`;
      }
      const t = tokenStore.find(asset);
      return t
        ? `${formatUnits(amount, t.decimals, t.decimals)} ${t.symbol}`
        : `${amount} base units of ${asset.split(':').pop()?.slice(0, 8) ?? asset}…`;
    };
    if (i.kind === 'swap')
      return `Swap ${amountOf(i.sell, i.sellAmount)} for at least ${amountOf(i.buy, i.minBuyAmount)}`;
    if (i.kind === 'stake') return `Delegate ${amountOf(i.asset, i.amount)}`;
    if (i.kind === 'unstake') return `Undelegate ${amountOf(i.asset, i.amount)}`;
    if (i.kind === 'claim') return 'Claim staking rewards';
    return i.kind;
  };
}

function DecodedLine({ call, chainId }: { call: DecodedCall; chainId: string }) {
  if (call.kind === 'none') return null;
  if (call.kind === 'unknown') {
    return (
      <p className="text-[11px] text-danger">
        Call details unavailable ({call.selector}, {call.bytes} bytes).
      </p>
    );
  }
  return (
    <div className="flex flex-col gap-0.5 text-[11px]">
      <span className="font-mono text-muted">{call.function}(</span>
      {call.args.map((a) => (
        <span key={a.name} className="flex gap-2 pl-3">
          <span className="w-[64px] shrink-0 text-faint">{a.name}</span>
          {a.type === 'address' ? (
            <AddressLabel address={a.value} chainId={chainId} full />
          ) : (
            <span className="font-mono text-ink">{a.value}</span>
          )}
        </span>
      ))}
      <span className="font-mono text-muted">)</span>
      {isUnlimitedApproval(call) && (
        <span className="text-danger">Grants unlimited access to these assets.</span>
      )}
    </div>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex gap-3 text-[12px]">
      <span className="w-[64px] shrink-0 pt-px text-[10px] tracking-[0.08em] text-faint uppercase">
        {label}
      </span>
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  );
}

function warningText(warning: PreviewWarning): string {
  switch (warning.kind) {
    case 'approvalGranted':
      return `Spender ${warning.spender} can use ${warning.amount === 'unlimited' ? 'an unlimited amount' : `${warning.amount} base units`} of ${warning.assetRef}.`;
    case 'contractUnverified':
      return `Unverified contract ${warning.address}.`;
    case 'destinationIsContract':
      return 'The destination is a contract.';
    case 'tokenHasTransferFee':
      return `${warning.assetRef} charges a ${warning.bps / 100}% transfer fee.`;
    case 'tokenHasTransferHook':
      return `Transfers of ${warning.assetRef} run additional token program logic.`;
    case 'highFee':
      return 'The simulation estimates a high network fee.';
    case 'other':
      return warning.message;
  }
}

function ApprovalCard({ tx }: { tx: TxRecord }) {
  const registry = useRegistry();
  const view = useVaultView(vault);
  const headline = useHeadline()(tx);
  const labeler = useLabeler();
  const [passphrase, setPassphrase] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [working, setWorking] = useState(false);
  const directoryState = useDirectory();
  const i = tx.intent;
  const chain = findChain(registry, i.chainId);
  const preview = signingPreview(tx.simulation, tx.simulationOk);
  const sim = preview.details;
  const changes =
    preview.status === 'simulated'
      ? preview.details.assetDeltas.filter((delta) => !/^-?0+$/.test(delta.amount))
      : [];
  const recipient =
    i.kind === 'transfer' || i.kind === 'contractCall'
      ? i.to
      : i.kind === 'stake' || i.kind === 'unstake' || i.kind === 'claim'
        ? i.validator
        : null;
  const unknownRecipient = recipient ? labeler(recipient, i.chainId).source === 'none' : false;
  const evm = tx.unsigned && 'dataHex' in tx.unsigned ? tx.unsigned : null;
  const solana = tx.unsigned && 'recentBlockhash' in tx.unsigned ? tx.unsigned : null;
  const cosmos = tx.unsigned && 'timeoutHeight' in tx.unsigned ? tx.unsigned : null;
  const bitcoin =
    tx.unsigned &&
    'inputs' in tx.unsigned &&
    !('lovelace' in tx.unsigned) &&
    !('nanoerg' in tx.unsigned) &&
    !('attoalph' in tx.unsigned) &&
    !('base' in tx.unsigned) &&
    !('bytes' in tx.unsigned) &&
    !('satoshis' in tx.unsigned) &&
    !('xinat' in tx.unsigned)
      ? tx.unsigned
      : null;
  const xrplTag =
    tx.unsigned && 'drops' in tx.unsigned ? (tx.unsigned.destinationTag ?? undefined) : null;
  const antelope = tx.unsigned && 'antelopeUnits' in tx.unsigned ? tx.unsigned : null;
  const call = decodeCalldata(evm?.dataHex ?? '');
  const native = chain?.nativeAsset;
  const maxFee = evm ? BigInt(evm.maxFeePerGas) * BigInt(evm.gasLimit) : undefined;
  const mainnet = chain !== undefined && !chain.testnet;
  // Families with a dedicated fee row above read the fee from their unsigned tx; the rest
  // fall back to the simulation's estimate so no approval card is silent about cost.
  const genericFee = sim && !bitcoin && !cosmos && !solana && !evm ? sim.fee : null;
  const genericFeeLabel = (() => {
    if (!genericFee) return null;
    if (genericFee.amount === '0') return 'none';
    if (genericFee.assetRef === `${i.chainId}:native` && native)
      return `${formatUnits(genericFee.amount, native.decimals, native.decimals)} ${native.symbol} estimated`;
    const token = tokenStore.find(genericFee.assetRef);
    if (token)
      return `${formatUnits(genericFee.amount, token.decimals, token.decimals)} ${token.symbol} estimated`;
    return `${genericFee.amount} · ${genericFee.assetRef.split(':').slice(-1)[0]} estimated`;
  })();

  const walletKind = directoryState.wallets.find((w) => w.id === i.walletId)?.kind;
  const hardware = walletKind === 'hardware';
  const shared = walletKind === 'tss';
  const shell = useShell();
  const approve = async () => {
    setWorking(true);
    setError(null);
    let r;
    if (hardware) {
      // The browser only shows its device picker inside the click's own task.
      let device: LedgerEth;
      try {
        device = await LedgerEth.request();
      } catch (err) {
        setWorking(false);
        setError(err instanceof Error ? err.message : String(err));
        return;
      }
      try {
        r = await approveWithDevice(registry, tx, { kind: 'passphrase', passphrase }, device);
      } finally {
        void device.close().catch(() => undefined);
      }
    } else r = await approveAndSend(registry, tx, passphrase);
    setPassphrase('');
    setWorking(false);
    if (!r.ok) setError(r.error);
    else if (r.value.state === 'rejected' || r.value.state === 'failed') {
      setError(r.value.error ?? 'The core refused to sign under the current policy.');
    }
  };

  return (
    <li className="flex flex-col gap-2 border-b border-edge p-3">
      <div className="flex items-center gap-2">
        <span className="font-semibold text-ink">{headline}</span>
        <span className="ml-auto text-[10px] text-faint">
          {relativeTime(tx.createdAtMs, Date.now())} ago
        </span>
      </div>
      <Row label="network">
        <span className="text-muted">{chain?.name ?? i.chainId}</span>
        {chain?.testnet && <Badge className="ml-1">testnet</Badge>}
        {mainnet && (
          <Badge tone="danger" className="ml-1">
            mainnet · real funds
          </Badge>
        )}
      </Row>
      {tx.signer && (
        <Row label="from">
          <AddressLabel address={tx.signer.address} chainId={i.chainId} />
        </Row>
      )}
      {recipient && (
        <Row label="to">
          <AddressLabel address={recipient} chainId={i.chainId} full />
        </Row>
      )}
      {xrplTag !== null && (
        // The core binds amount and destination but not the tag, so the user checks it here.
        <Row label="dest. tag">
          <span className="font-mono text-ink">{xrplTag ?? 'none'}</span>
        </Row>
      )}
      {antelope && (
        // The core binds the key, amount and recipient; the sending account and memo are checked here.
        <>
          <Row label="from acct">
            <span className="font-mono text-ink">
              {antelope.from}@{antelope.permission}
            </span>
          </Row>
          <Row label="memo">
            <span className="font-mono text-ink break-all">{antelope.memo || 'none'}</span>
          </Row>
        </>
      )}
      <DecodedLine call={call} chainId={i.chainId} />
      {bitcoin && (
        <p className="text-[11px] text-muted">
          {bitcoin.inputs.length} confirmed input(s) · change returns to the sender. RBF signaled;
          replacement is not implemented. Confirmation waits for six blocks; unknown outcomes stay
          pending.
        </p>
      )}
      {bitcoin && native && (
        <Row label="fee">
          <span className="font-mono">
            {formatUnits(bitcoin.fee, native.decimals, native.decimals)} {native.symbol}
          </span>
        </Row>
      )}
      {bitcoin && (
        <details className="text-[11px] text-muted">
          <summary className="min-h-11 cursor-pointer py-3">Review exact Bitcoin inputs</summary>
          <ul className="space-y-2">
            {bitcoin.inputs.map((input) => (
              <li key={`${input.txid}:${input.vout}`} className="break-all font-mono">
                {input.txid}:{input.vout}
              </li>
            ))}
          </ul>
        </details>
      )}
      {cosmos && (
        <p className="text-[11px] text-muted">
          One native bank transfer · expires after block {cosmos.timeoutHeight}. If the sequence
          changes, propose again.
        </p>
      )}
      {cosmos && native && (
        <Row label="fee">
          <span className="font-mono text-[11px] text-muted">
            {formatUnits(cosmos.feeAmount, native.decimals, native.decimals)} {native.symbol}
          </span>
        </Row>
      )}
      {solana && (
        <p className="text-[11px] text-muted">
          {solana.messageVersion === 'v0' ? 'Versioned v0' : 'Legacy'} · one System Program transfer
          · no address lookup tables · valid through block height {solana.lastValidBlockHeight}. If
          expired, propose again.
        </p>
      )}
      {solana &&
        preview.status === 'simulated' &&
        native &&
        preview.details.fee.assetRef === `${i.chainId}:native` && (
          <Row label="fee">
            <span className="font-mono text-[11px] text-muted">
              {formatUnits(preview.details.fee.amount, native.decimals, native.decimals)}{' '}
              {native.symbol} estimated
            </span>
          </Row>
        )}
      {genericFeeLabel && (
        <Row label="fee">
          <span className="font-mono text-[11px] text-muted">{genericFeeLabel}</span>
        </Row>
      )}
      <Row label="preview">
        {preview.status === 'failed' ? (
          <p className="text-[11px] text-danger break-words">
            Simulation failed{sim?.error ? ` · ${sim.error}` : ''}
          </p>
        ) : preview.status === 'unavailable' ? (
          <p className="text-[11px] text-muted">Simulation unavailable</p>
        ) : changes.length === 0 ? (
          <p className="text-[11px] text-muted">No asset changes reported by the simulation.</p>
        ) : (
          <>
            <p className="text-[11px] text-muted">Expected asset changes</p>
            <ul className="flex flex-col font-mono text-[11px]">
              {changes.map(({ amount, assetRef }, index) => {
                const outgoing = amount.startsWith('-');
                const units = outgoing ? amount.slice(1) : amount;
                const isNative = assetRef === `${i.chainId}:native`;
                const token = isNative ? undefined : tokenStore.find(assetRef);
                const asset = isNative ? native : token;
                return (
                  <li key={`${assetRef}-${index}`} className="flex gap-2 break-all">
                    <span className={outgoing ? 'text-ink' : 'text-ok'}>
                      {outgoing ? 'Out' : 'In'}
                    </span>
                    <span className="min-w-0">
                      {asset
                        ? `${formatUnits(units, asset.decimals, asset.decimals)} ${asset.symbol}`
                        : `${units} base units · ${assetRef}`}
                      {token && <code className="block text-faint">{token.address}</code>}
                    </span>
                  </li>
                );
              })}
            </ul>
          </>
        )}
      </Row>
      {maxFee !== undefined && native && (
        <Row label="fee cap">
          <span className="font-mono text-[11px] text-muted">
            {formatUnits(String(maxFee), native.decimals, native.decimals)} {native.symbol} at most
          </span>
        </Row>
      )}
      {sim?.warnings.map((w, n) => (
        <p
          key={n}
          className={`text-[11px] break-words ${w.kind === 'approvalGranted' && w.amount === 'unlimited' ? 'text-danger' : 'text-warm'}`}
        >
          {warningText(w)}
        </p>
      ))}
      {tx.decision?.decision === 'allow' && tx.decision.auditNotes.length > 0 && (
        <p className="text-[11px] text-faint">
          Audit-only policy notes: {tx.decision.auditNotes.join('; ')}
        </p>
      )}
      <Row label="proposer">
        <span className="text-muted">
          {i.proposer.kind === 'human'
            ? 'you, on this device'
            : i.proposer.kind === 'agent'
              ? `agent: ${i.proposer.rationale}`
              : 'automation'}
        </span>
      </Row>
      {shared ? (
        <div className="flex gap-1.5 pt-1">
          <Button
            size="sm"
            variant={
              unknownRecipient || tx.simulationOk === false || mainnet ? 'danger' : 'primary'
            }
            disabled={view.busy}
            title="Both devices sign; connect to the one holding the other share"
            onClick={() =>
              shell.openDialog({ kind: 'threshold', target: { mode: 'sign', txId: tx.id } })
            }
          >
            Sign with co-signer…
          </Button>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            disabled={view.busy}
            onClick={() => void vault.txReject(tx.id)}
          >
            Reject
          </Button>
        </div>
      ) : (
        <form
          className="flex gap-1.5 pt-1"
          onSubmit={(e) => {
            e.preventDefault();
            void approve();
          }}
        >
          <Input
            type="password"
            autoComplete="current-password"
            placeholder="vault passphrase"
            aria-label="vault passphrase to approve"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            className="h-7 min-w-0 flex-1 text-[12px]"
          />
          <Button
            type="submit"
            size="sm"
            variant={
              unknownRecipient || tx.simulationOk === false || mainnet ? 'danger' : 'primary'
            }
            disabled={!passphrase || working || view.busy}
            title={
              tx.simulationOk === false
                ? 'The simulation failed; this is likely to fail on chain'
                : unknownRecipient
                  ? 'First payment to this address'
                  : mainnet
                    ? 'Mainnet transaction: real funds move'
                    : undefined
            }
          >
            {working ? (
              <LoadingWord label={hardware ? 'confirm on the device' : 'signing'} />
            ) : hardware ? (
              'Approve on Ledger'
            ) : (
              'Approve'
            )}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            disabled={working || view.busy}
            onClick={() => void vault.txReject(tx.id)}
          >
            Reject
          </Button>
        </form>
      )}
      {error && <p className="text-[11px] text-danger">{error}</p>}
    </li>
  );
}

/** Rail content without the panel chrome, so a workspace pane can host it. */
export function ApprovalRailBody() {
  const view = useVaultView(vault);
  const shell = useShell();
  const headline = useHeadline();
  const ledger = view.ledger;
  const awaiting = ledger?.txs.filter((t) => t.state === 'awaiting') ?? [];
  const recent = (ledger?.txs ?? [])
    .filter((t) => t.state !== 'awaiting')
    .sort((a, b) => b.updatedAtMs - a.updatedAtMs)
    .slice(0, 8);
  const policies = ledger?.policies.length ?? 0;

  return (
    <div className="flex h-full flex-col">
      {view.ledgerError && (
        <p className="border-b border-danger/60 bg-danger-soft p-3 text-[12px] text-ink">
          The transaction ledger failed its integrity check: {view.ledgerError}
        </p>
      )}
      <div className="min-h-0 flex-1 overflow-auto">
        {view.status.kind !== 'unlocked' ? (
          <EmptyState
            title="Vault locked"
            description="Pending signatures live in the vault; unlock it to see and approve them."
          />
        ) : awaiting.length === 0 ? (
          <EmptyState
            title="Nothing to approve"
            description="Every signature request from any wallet, agent session or automation lands here before anything is signed."
          />
        ) : (
          <ul>
            {awaiting.map((t) => (
              <ApprovalCard key={t.id} tx={t} />
            ))}
          </ul>
        )}
        {recent.length > 0 && (
          <div className="flex flex-col gap-1 p-3">
            <div className="text-[10px] tracking-[0.08em] text-faint uppercase">recent</div>
            {recent.map((t) => (
              <div key={t.id} className="flex items-center gap-2 text-[11px]">
                <StateChip state={t.state} />
                <span className="truncate text-muted">{headline(t)}</span>
              </div>
            ))}
          </div>
        )}
      </div>
      <div className="flex flex-col gap-3 border-t border-edge p-3">
        <div className="flex items-center justify-between gap-2">
          <StatusDot state="online" label="this device" />
          <Button size="sm" variant="ghost" onClick={() => shell.openDialog({ kind: 'send' })}>
            Send…
          </Button>
        </div>
        <p className="text-[11px] text-faint">
          {policies === 0
            ? 'No policies yet: the core still checks every transaction against its intent and needs your passphrase to sign.'
            : `${policies} polic${policies === 1 ? 'y' : 'ies'} evaluated by the core at proposal and again at signing.`}
        </p>
        <Button size="sm" variant="ghost" onClick={() => shell.openDialog({ kind: 'policies' })}>
          Edit policies…
        </Button>
      </div>
    </div>
  );
}
