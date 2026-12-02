import type { WalletKind } from '@stackwallet/core-client';
import { Badge, Button } from '@stackwallet/ui';

import { vault } from '../../core/bridge.js';
import { useVaultView } from '../../core/vault.js';
import { findChain, listChains } from '../../lib/chains.js';
import { useRegistry } from '../../store/RegistryContext.js';
import type { DirectoryState } from '../../store/schema.js';
import { chainIdsInUse, countByKind } from '../../store/selectors.js';
import { useShell } from '../ShellContext.js';
import { TotalsStrip } from './TotalsStrip.js';

const KIND_ORDER: WalletKind[] = ['watch', 'tss', 'single', 'hardware'];
const KIND_TITLE: Record<WalletKind, string> = {
  watch: 'Watch-only',
  tss: 'Threshold',
  single: 'Single key',
  hardware: 'Hardware',
};

export function Overview({ state }: { state: DirectoryState }) {
  const registry = useRegistry();
  const counts = countByKind(state);
  const total = state.wallets.length;
  const inUse = chainIdsInUse(state);
  const available = listChains(registry);

  if (total === 0) {
    return (
      <div className="p-4">
        <GettingStarted />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-5 p-5">
      <TotalsStrip accounts={state.accounts} label="All holdings" />
      <section className="grid grid-cols-2 gap-3 min-[900px]:grid-cols-4">
        {KIND_ORDER.filter((kind) => counts[kind] > 0).map((kind) => (
          <div key={kind} className="sw-elevated flex flex-col gap-1 px-4 py-3">
            <div className="text-[11px] font-semibold tracking-[0.12em] text-faint uppercase">
              {KIND_TITLE[kind]}
            </div>
            <div className="text-[22px] font-semibold tracking-[-0.01em] text-ink">
              {counts[kind]}
            </div>
          </div>
        ))}
      </section>

      <section className="sw-elevated flex flex-col">
        <header className="flex items-center justify-between border-b border-edge px-4 py-2.5">
          <h3 className="text-[11px] font-semibold tracking-[0.12em] text-muted uppercase">
            Chains in use
          </h3>
          <span className="text-[11px] text-faint">
            {inUse.length} of {available.length} available
          </span>
        </header>
        {inUse.length === 0 ? (
          <p className="px-4 py-3 text-[12px] text-faint">No accounts on a supported chain.</p>
        ) : (
          <ul className="divide-y divide-edge">
            {inUse.map((chainId) => {
              const info = findChain(registry, chainId);
              const n = state.accounts.filter((a) => a.chainId === chainId).length;
              return (
                <li key={chainId} className="flex h-9 items-center gap-3 px-4">
                  <span className="flex-1 truncate text-ink">{info?.name ?? chainId}</span>
                  {info?.testnet && <Badge>testnet</Badge>}
                  <span className="w-16 text-right text-muted">
                    {n} {n === 1 ? 'acct' : 'accts'}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
        {available.length === 0 && (
          <p className="border-t border-edge px-4 py-2.5 text-[11px] text-faint">
            No chain adapters loaded. Balances and address checks are unavailable.
          </p>
        )}
      </section>
    </div>
  );
}

function GettingStarted() {
  const shell = useShell();
  const { status } = useVaultView(vault);
  const needsVault = status.kind === 'absent' || status.kind === 'locked';
  const action = status.kind === 'absent' ? 'Create vault…' : 'Unlock vault…';

  return (
    <section className="sw-elevated flex flex-col gap-3 p-4">
      <h3 className="text-[13px] font-semibold text-ink">Add your first wallet</h3>
      {needsVault && (
        <p className="text-[12px] text-muted">
          To create or restore a wallet, {status.kind === 'locked' ? 'unlock' : 'set up'} your vault
          first.
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        {needsVault && (
          <Button variant="primary" onClick={() => shell.openDialog({ kind: 'vault' })}>
            {action}
          </Button>
        )}
        <Button
          variant={needsVault ? 'default' : 'primary'}
          onClick={() => shell.openDialog({ kind: 'connect' })}
        >
          Add wallet…
        </Button>
      </div>
    </section>
  );
}
