// The WASM module end to end in Node: tests/wasm/scenario.mjs (the browser runs the same one: browser.html).
//   wasm-bindgen --target nodejs --out-dir target/wasm-pkg/node target/wasm32-unknown-unknown/release-wasm/hearth_chat_wasm.wasm
//   node tests/wasm/node.mjs target/wasm-pkg/node

import { createRequire } from 'node:module';
import path from 'node:path';
import fs from 'node:fs';
import { run } from './scenario.mjs';

const pkgDir = path.resolve(process.argv[2] || 'target/wasm-pkg/node');
const w = createRequire(import.meta.url)(path.join(pkgDir, 'hearth_chat_wasm.js'));
const t0 = Date.now();
const failures = await run(w, (l) => console.log(l));
const wasm = fs.statSync(path.join(pkgDir, 'hearth_chat_wasm_bg.wasm')).size;
console.log(`# wasm ${wasm} bytes; the run took ${Date.now() - t0} ms; ${process.version}`);
if (failures) { console.log(`# ${failures} failure(s)`); process.exit(1); }
console.log('# all ok');
