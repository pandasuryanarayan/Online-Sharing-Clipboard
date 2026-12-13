/* Node harness for the browser crypto in app.js.
 *
 * app.js is a classic script, not a module, so it is loaded with
 * vm.runInThisContext: its top-level consts land in the global lexical scope and
 * the test code below can call them. Everything DOM-shaped is stubbed; only the
 * crypto paths are exercised.
 */
'use strict';
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const path = require('path');

const ROOT = __dirname;

// --- argon2-browser, with its inline WASM binary wired up by hand -----------
global.window = global;
global.self = global;
const argon2Src = fs.readFileSync(path.join(__dirname, 'test', 'argon2.js'), 'utf8');
const wasmB64 = argon2Src.match(/721:function\(A,I\)\{A\.exports="([A-Za-z0-9+/=]+)"\}/)[1];
global.loadArgon2WasmBinary = () => Promise.resolve(new Uint8Array(Buffer.from(wasmB64, 'base64')));
Object.defineProperty(process.versions, 'node', { value: undefined, configurable: true });
const argon2 = require(path.join(__dirname, 'test', 'argon2.js'));
global.argon2 = argon2;

// --- minimal DOM ------------------------------------------------------------
const noop = () => {};
global.document = {
  addEventListener: noop,
  getElementById: () => null,
  querySelectorAll: () => [],
  createElement: () => ({ style: {}, classList: { add: noop, remove: noop }, appendChild: noop }),
  body: { appendChild: noop }
};
global.localStorage = { getItem: () => null, setItem: noop, removeItem: noop };
global.navigator = { clipboard: null };

vm.runInThisContext(fs.readFileSync(path.join(ROOT, 'app.js'), 'utf8'), { filename: 'app.js' });

const GOOD = 'correct horse battery staple';
let pass = 0;
const results = [];
function check(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => { pass++; results.push('  ok   ' + name); })
    .catch((e) => { results.push('  FAIL ' + name + ' -> ' + (e && e.message)); throw e; });
}
async function expectThrow(name, fn, match) {
  let threw = null;
  try { await fn(); } catch (e) { threw = e; }
  assert(threw, name + ': expected a failure, got success');
  const desc = [threw.name, threw.message, threw.code].filter(Boolean).join(' ');
  if (match) assert(match.test(desc), name + ': wrong error ' + desc);
  pass++;
  results.push('  ok   ' + name);
}

(async () => {
  const id = '11111111-2222-3333-4444-555555555555';
  const id2 = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
  const TEXT = 'hello **world** \u2014 \u0939\u093f\u0928\u094d\u0926\u0940';

  let cipherP, cipherK;

  await check('password clip: encrypt', async () => {
    cipherP = await encryptPayload({ v: 3, t: TEXT }, GOOD, id);
    assert.strictEqual(cipherP.mode, 'p');
    assert.strictEqual(cipherP.kdf.alg, 'argon2id');
    assert.strictEqual(cipherP.kdf.m, 19456);
    assert.ok(cipherP.key_wrapped, 'key_wrapped missing');
    assert.ok(cipherP.key_salt, 'key_salt missing');
    assert.strictEqual(cipherP.salt, null, 'legacy salt should be null');
    assert.strictEqual(cipherP.rawKey, null, 'password clip must not expose a raw key');
  });

  await check('password clip: decrypt round-trip', async () => {
    const out = await decryptPayload(cipherP, GOOD, 'password', id);
    assert.strictEqual(out.t, TEXT);
    assert.strictEqual(out.v, 3);
  });

  await expectThrow('password clip: wrong password fails', () =>
    decryptPayload(cipherP, GOOD + 'x', 'password', id), /OperationError|decrypt|error/i);

  await expectThrow('password clip: AAD binds the clip id', () =>
    decryptPayload(cipherP, GOOD, 'password', id2), /OperationError|decrypt|error/i);

  await check('key clip: encrypt/decrypt round-trip', async () => {
    cipherK = await encryptPayload({ v: 3, t: TEXT }, '', id2);
    assert.strictEqual(cipherK.mode, 'k');
    assert.strictEqual(cipherK.kdf.alg, 'none');
    assert.strictEqual(cipherK.rawKey.length, 32);
    assert.strictEqual(cipherK.key_wrapped, null);
    const out = await decryptPayload(cipherK, cipherK.rawKey, 'key', id2);
    assert.strictEqual(out.t, TEXT);
  });

  await expectThrow('key clip: AAD binds the clip id', () =>
    decryptPayload(cipherK, cipherK.rawKey, 'key', id), /OperationError|decrypt|error/i);

  await check('pin wrap: round-trip under aad', async () => {
    const pin = '48213';
    const w = await wrapKeyForPin(cipherK.rawKey, pin, aadBytes('pin', id2));
    // how='pin' unwraps internally, exactly as redeemPin does after fetching.
    const out = await decryptPayload(
      { ciphertext: cipherK.ciphertext, iv: cipherK.iv, kdf: cipherK.kdf, pin_wrapped: w.wrapped, pin_salt: w.salt },
      pin, 'pin', id2
    );
    assert.strictEqual(out.t, TEXT);
  });

  await expectThrow('pin wrap: wrong clip id fails', async () => {
    const w = await wrapKeyForPin(cipherK.rawKey, '48213', aadBytes('pin', id2));
    return unwrapKeyFromPin(w.wrapped, w.salt, '48213', aadBytes('pin', id));
  }, /OperationError|decrypt|error/i);

  await check('tampered ciphertext fails authentication', async () => {
    const bytes = fromB64u(cipherK.ciphertext);
    bytes[0] = bytes[0] ^ 0xff;
    await expectThrow('tamper', () =>
      decryptPayload({ ...cipherK, ciphertext: toB64u(bytes) }, cipherK.rawKey, 'key', id2),
      /OperationError|decrypt|error/i);
  });

  // --- legacy (v2) clips must still open -----------------------------------
  await check('legacy v2 password clip still decrypts', async () => {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveKey('legacypass', salt);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, te.encode(JSON.stringify({ v: 2, t: 'old clip' })));
    const legacy = {
      ciphertext: toB64u(ct), iv: toB64u(iv), salt: toB64u(salt), mode: 'p',
      kdf: { alg: 'pbkdf2-sha256', iter: 600000 }
    };
    const out = await decryptPayload(legacy, 'legacypass', 'password', id);
    assert.strictEqual(out.t, 'old clip');
  });

  await check('legacy v2 pin wrap (no aad) still unwraps', async () => {
    const ck = crypto.getRandomValues(new Uint8Array(32));
    const w = await wrapKeyForPin(ck, '48213', null);
    const back = await unwrapKeyFromPin(w.wrapped, w.salt, '48213', null);
    assert.deepStrictEqual(Array.from(back), Array.from(ck));
  });

  // --- password policy -----------------------------------------------------
  await check('password policy', async () => {
    assert.ok(passwordProblem('short'), 'short password accepted');
    assert.ok(passwordProblem('aaaaaaaaaaaa'), 'repeated character accepted');
    assert.ok(passwordProblem('password1234'), 'common prefix accepted');
    assert.strictEqual(passwordProblem(GOOD), null);
    assert.strictEqual(passwordProblem('Tr0ub4dor&3xyz'), null);
    assert.ok(passwordBits(GOOD) > 80, 'entropy estimate too low for a passphrase: ' + passwordBits(GOOD));
    assert.ok(passwordBits('aaaaaaaaaaaa') < passwordBits(GOOD));
  });

  console.log(results.join('\n'));
  console.log('\n' + pass + ' checks passed');
})().catch((e) => {
  console.log(results.join('\n'));
  console.error('\nFAILED:', e && (e.stack || e.message || e));
  process.exit(1);
});
