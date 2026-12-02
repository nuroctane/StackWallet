import { Amount, AssetRef } from '@stackwallet/core-client';
import { z } from 'zod';

const address = z.string().min(1);
const warning = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('approvalGranted'),
    spender: address,
    assetRef: AssetRef,
    amount: z.union([Amount, z.literal('unlimited')]),
  }),
  z.object({ kind: z.literal('contractUnverified'), address }),
  z.object({ kind: z.literal('destinationIsContract'), address }),
  z.object({
    kind: z.literal('tokenHasTransferFee'),
    assetRef: AssetRef,
    bps: z.number().int().min(0).max(10_000),
  }),
  z.object({ kind: z.literal('tokenHasTransferHook'), assetRef: AssetRef }),
  z.object({ kind: z.literal('highFee'), feeUsdMicros: z.number().nonnegative() }),
  z.object({ kind: z.literal('other'), message: z.string() }),
]);

const simulation = z.object({
  ok: z.boolean(),
  assetDeltas: z.array(z.object({ assetRef: AssetRef, amount: z.string().regex(/^-?[0-9]+$/) })),
  fee: z.object({ assetRef: AssetRef, amount: Amount }),
  warnings: z.array(warning),
  error: z.string().optional(),
});

export type PreviewWarning = z.infer<typeof warning>;

export function signingPreview(payload: unknown, simulationOk: boolean | null) {
  const result = simulation.safeParse(payload);
  const details = result.success ? result.data : null;
  if (simulationOk === false || details?.ok === false) {
    return { status: 'failed', details } as const;
  }
  if (simulationOk !== true || !details) return { status: 'unavailable', details: null } as const;
  return { status: 'simulated', details } as const;
}
