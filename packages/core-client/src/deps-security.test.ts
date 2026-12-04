import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

/**
 * Guards the two dependency CVEs fixed by this change so they do not regress:
 * - GHSA-xjj6-f33q-929c (undici DoS via excessive content-encodings): the
 *   resolved undici 7.x line must be >= 7.30.1, not the vulnerable 7.29.1.
 * - GHSA-mrhx-c7xc-m3w5 (zod memory exhaustion on oversized constrained
 *   collections): the resolved zod must be >= 4.6.6.
 */
const lockfile = readFileSync(new URL('../../../pnpm-lock.yaml', import.meta.url), 'utf8');

describe('dependency security pins', () => {
  it('resolves undici to the patched 7.x version (GHSA-xjj6-f33q-929c)', () => {
    expect(lockfile).toMatch(/^ {2}undici@7\.30\.1:/m);
    expect(lockfile).not.toMatch(/^ {2}undici@7\.29\.1:/m);
    expect(lockfile).not.toMatch(/undici: 7\.29\.1/);
  });

  it('resolves zod to the patched 4.6.6 (GHSA-mrhx-c7xc-m3w5)', () => {
    expect(lockfile).toMatch(/^ {2}zod@4\.6\.6:/m);
    expect(lockfile).not.toMatch(/^ {2}zod@4\.6\.5:/m);
    expect(lockfile).not.toMatch(/zod: 4\.6\.5/);
  });

  /**
   * GHSA-37g9-w4hg-h9qr (unbounded automatic pong buffering): patched in
   * ws 8.23.0 for the 8.x line and backported to ws 7.5.14 for the 7.x line.
   * The tree resolves ws through the solana websocket channel (8.x),
   * walletconnect (7.x) and miniflare, so both lines are pinned by override.
   */
  it('resolves every ws line to a patched version (GHSA-37g9-w4hg-h9qr)', () => {
    expect(lockfile).toMatch(/^ {2}ws@7\.5\.14:/m);
    expect(lockfile).toMatch(/^ {2}ws@8\.23\.0:/m);
    expect(lockfile).not.toMatch(/^ {2}ws@7\.5\.(?:[0-9]|1[0-3]):/m);
    expect(lockfile).not.toMatch(/^ {2}ws@8\.(?:[0-9]|1[0-9]|2[0-2])\.\d+:/m);
    expect(lockfile).not.toMatch(/ws: 7\.5\.13/);
    expect(lockfile).not.toMatch(/ws: 8\.(?:21|22)\.\d+/);
  });
});
