import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '@modootoday/humanymous';
const require=createRequire(import.meta.url);
assert.deepEqual(Object.keys(esm).sort(),Object.keys(require('@modootoday/humanymous')).sort());
assert.equal(esm.VERSION,'humanymous.adapter/0.1');
console.log('ESM/CJS public surface passed');
