import { execFileSync } from 'node:child_process';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const cargoHome = resolve(root, process.env.CARGO_HOME || join(homedir(), '.cargo'));
const remaps = [
  [root, '/stackwallet'],
  [cargoHome, '/cargo'],
];
const rustFlags = ['--cfg', 'getrandom_backend="wasm_js"'];
for (const [from, to] of remaps) {
  for (const path of new Set([from, from.replaceAll('\\', '/')])) {
    rustFlags.push(`--remap-path-prefix=${path}=${to}`);
  }
}

// The Bitcoin dependencies compile bundled C sources for this target too.
const cFlags = remaps.map(
  ([from, to]) => `"-ffile-prefix-map=${from.replaceAll('\\', '/')}=${to}"`,
);

execFileSync(
  'wasm-pack',
  [
    'build',
    '--target',
    'web',
    '--release',
    '--no-pack',
    '--no-typescript',
    '--out-dir',
    '../../apps/web/public/wasm',
    '--out-name',
    'stackwallet_wasm',
    'crates/stackwallet-wasm',
    '--locked',
  ],
  {
    cwd: root,
    stdio: 'inherit',
    env: {
      ...process.env,
      CARGO_ENCODED_RUSTFLAGS: rustFlags.join('\x1f'),
      CC_SHELL_ESCAPED_FLAGS: '1',
      CFLAGS_wasm32_unknown_unknown: [process.env.CFLAGS_wasm32_unknown_unknown, ...cFlags]
        .filter(Boolean)
        .join(' '),
    },
  },
);
