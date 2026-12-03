/**
 * The desktop fallback in `createCoreClient` imports `invoke` from
 * `@tauri-apps/api/core`. Tauri 2.2.0 raised the supported minimum (Rust 1.92)
 * without changing that module's surface, so the package manifest has to keep
 * its floor at 2.2.0 or newer; a lower pin lets installs resolve a build the
 * desktop shell no longer supports.
 */
import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
};

/** Lowest version a range can resolve to, for the simple comparators used here. */
function rangeFloor(range: string): [number, number, number] | null {
  const match = /^(?:\^|~|>=|=)?\s*v?(\d+)\.(\d+)\.(\d+)/.exec(range.trim());
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

describe('@tauri-apps/api pin', () => {
  it('declares a floor of at least 2.2.0', () => {
    const declared =
      manifest.dependencies?.['@tauri-apps/api'] ?? manifest.devDependencies?.['@tauri-apps/api'];

    expect(declared, '@tauri-apps/api must stay a declared dependency').toBeDefined();

    const floor = rangeFloor(declared as string);
    expect(floor, `unparseable range: ${declared}`).not.toBeNull();
    expect(floor![0] > 2 || (floor![0] === 2 && floor![1] >= 2)).toBe(true);
  });
});
