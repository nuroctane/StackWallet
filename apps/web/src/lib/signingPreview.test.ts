import { describe, expect, it } from 'vitest';
import { signingPreview } from './signingPreview.js';

const details = {
  ok: true,
  assetDeltas: [{ assetRef: 'eip155:1:native', amount: '-100' }],
  fee: { assetRef: 'eip155:1:native', amount: '10' },
  warnings: [
    { kind: 'approvalGranted', spender: '0x1', assetRef: 'eip155:1:token', amount: 'unlimited' },
  ],
};

describe('approval signing preview', () => {
  it('accepts signed deltas and keeps structured warnings', () => {
    expect(signingPreview(details, true)).toEqual({ status: 'simulated', details });
    expect(signingPreview({ ...details, assetDeltas: [] }, true)).toMatchObject({
      status: 'simulated',
      details: { assetDeltas: [] },
    });
  });

  it('combines stored and reported simulation failure conservatively', () => {
    expect(signingPreview(details, false).status).toBe('failed');
    expect(signingPreview({ ...details, ok: false }, true).status).toBe('failed');
    expect(signingPreview(null, false).status).toBe('failed');
  });

  it('treats missing, malformed and unconfirmed previews as unavailable', () => {
    expect(signingPreview(null, true)).toEqual({ status: 'unavailable', details: null });
    expect(signingPreview(details, null).status).toBe('unavailable');
    expect(signingPreview({ ...details, assetDeltas: [{ amount: '0.1' }] }, true).status).toBe(
      'unavailable',
    );
  });
});
