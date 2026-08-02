/**
 * The signed message and the canonical request hash.
 *
 * These two functions decide what a signature MEANS. If the message loses a
 * field, that field stops being authenticated and nothing else fails. If the
 * canonical hash is order-sensitive, honest clients are refused; if it is
 * order-insensitive in the wrong way, two different payloads collide.
 */

import test from 'node:test';
import assert from 'node:assert';

import {
    ALLOWED_METHODS,
    PROTOCOL,
    buildAuthMessage,
    canonicalHash,
    normaliseRequest,
    stableStringify,
    validateDomain,
} from '../src/message.js';

const parts = {
    domain: 'api.example.com',
    wallet: '11111111111111111111111111111111',
    nonce: 'a'.repeat(64),
    method: 'POST',
    path: '/v1/tasks?limit=10',
    bodySha256: 'b'.repeat(64),
    issuedAt: 1_800_000_000_000,
    expiresAt: 1_800_000_120_000,
};

test('the signed message', async (t) => {
    await t.test('leads with the protocol tag, so a signature cannot cross into another protocol', () => {
        const message = buildAuthMessage(parts);
        assert.ok(message.startsWith(`${PROTOCOL}\n`),
            'the same wallet signs transactions and sign-in messages; none of those start with this line');
    });

    await t.test('names the domain, so a signature cannot cross between two services sharing a store', () => {
        assert.ok(buildAuthMessage(parts).includes('\nDomain: api.example.com\n'));
    });

    await t.test('carries every field a signature is supposed to authenticate', () => {
        const message = buildAuthMessage(parts);
        for (const line of [
            'Wallet: 11111111111111111111111111111111',
            `Nonce: ${'a'.repeat(64)}`,
            'Method: POST',
            'Path: /v1/tasks?limit=10',
            `Body-SHA256: ${'b'.repeat(64)}`,
            'Issued: 2027-01-15T08:00:00.000Z',
            'Expires: 2027-01-15T08:02:00.000Z',
        ]) {
            assert.ok(message.includes(line), `the message must carry "${line}" or that field is not signed`);
        }
        assert.strictEqual(message.split('\n').length, 9, 'nine lines: the tag plus eight fields');
    });

    await t.test('changing any single field changes the bytes that must be signed', () => {
        const baseline = buildAuthMessage(parts);
        for (const key of Object.keys(parts)) {
            const altered = typeof parts[key] === 'number' ? parts[key] + 1000 : `${parts[key]}x`;
            assert.notStrictEqual(buildAuthMessage({ ...parts, [key]: altered }), baseline,
                `${key} must be inside the signed bytes, not merely alongside them`);
        }
    });
});

test('the canonical request hash', async (t) => {
    await t.test('is the same for two objects that differ only in key order', () => {
        // A client whose language sorts struct fields differently must not be
        // refused on a retry it made honestly.
        const a = { items: [{ sku: 'x', qty: 2 }], to: { city: 'Lisbon', country: 'PT' } };
        const b = { to: { country: 'PT', city: 'Lisbon' }, items: [{ qty: 2, sku: 'x' }] };
        assert.strictEqual(canonicalHash(a), canonicalHash(b));
    });

    await t.test('is different when any value changes, however deep', () => {
        const base = { items: [{ sku: 'x', qty: 2 }], to: { city: 'Lisbon' } };
        assert.notStrictEqual(canonicalHash(base), canonicalHash({ ...base, items: [{ sku: 'x', qty: 3 }] }));
        assert.notStrictEqual(canonicalHash(base), canonicalHash({ ...base, to: { city: 'Porto' } }));
    });

    await t.test('array order is content, not presentation', () => {
        assert.notStrictEqual(canonicalHash([1, 2]), canonicalHash([2, 1]));
    });

    await t.test('a field the caller adds is inside the binding, not outside it', () => {
        // The whole argument for hashing everything rather than a projection of
        // the fields that move the price: the fields outside a binding are
        // exactly the fields an attacker edits.
        const quoted = { sku: 'x', qty: 1 };
        assert.notStrictEqual(canonicalHash(quoted), canonicalHash({ ...quoted, deliverTo: 'somewhere else' }));
    });

    await t.test('two different dates do not hash the same', () => {
        // A Date falling through to the object branch serialises as {}, so every
        // timestamp would collide and a payload could be altered freely.
        assert.notStrictEqual(
            canonicalHash({ at: new Date('2027-01-01T00:00:00Z') }),
            canonicalHash({ at: new Date('2028-01-01T00:00:00Z') }),
        );
    });

    await t.test('an undefined value is not the same as an absent key being ignored', () => {
        assert.strictEqual(stableStringify({ a: 1, b: undefined }), '{"a":1}');
        assert.strictEqual(stableStringify(undefined), 'null');
    });

    await t.test('a bigint is encoded rather than thrown on', () => {
        assert.strictEqual(stableStringify({ n: 10n }), '{"n":"10"}');
    });

    await t.test('a value with no canonical form is refused rather than hashed as the word undefined', () => {
        // JSON.stringify answers with the VALUE undefined for a function and for
        // a symbol rather than throwing, so both would land in the canonical
        // string as the same six letters. Two different payloads carrying
        // different functions at the same key would then fingerprint
        // identically, and a quote for one could be settled with the other.
        assert.throws(() => canonicalHash({ run: () => 1 }), /function has no canonical form/);
        assert.throws(() => canonicalHash({ tag: Symbol('x') }), /symbol has no canonical form/);
        assert.throws(() => canonicalHash([() => 1]), /function has no canonical form/);
        // The collision it closes, stated as the thing that must NOT be true.
        assert.notStrictEqual(
            (() => { try { return canonicalHash({ a: () => 1 }); } catch { return 'refused'; } })(),
            canonicalHash({ a: null }),
        );
    });

    await t.test('nesting past the depth limit is a clean refusal, not a stack overflow', () => {
        let deep = {};
        const root = deep;
        for (let i = 0; i < 5000; i += 1) {
            deep.next = {};
            deep = deep.next;
        }
        // The MESSAGE, not merely the class. A stack overflow is also a
        // RangeError, so asserting the class alone would pass whether the depth
        // cap fired or the stack simply ran out, which are different outcomes
        // with different costs.
        assert.throws(() => canonicalHash(root), /nests deeper than 64 levels/);
        // And the limit is generous enough that no honest payload reaches it.
        let shallow = {};
        const shallowRoot = shallow;
        for (let i = 0; i < 30; i += 1) {
            shallow.next = {};
            shallow = shallow.next;
        }
        assert.match(canonicalHash(shallowRoot), /^[0-9a-f]{64}$/);
    });

    await t.test('a value that refers to itself is stopped by the depth cap, not by the stack', () => {
        const circular = { a: 1 };
        circular.self = circular;
        assert.throws(() => canonicalHash(circular), /nests deeper than 64 levels/);
    });
});

test('request normalisation', async (t) => {
    await t.test('accepts the methods a service actually routes and refuses the rest', () => {
        for (const method of ALLOWED_METHODS) {
            assert.strictEqual(normaliseRequest({ method, path: '/x' }).ok, true, method);
        }
        assert.strictEqual(normaliseRequest({ method: 'get', path: '/x' }).method, 'GET', 'case is normalised');
        for (const method of ['TRACE', 'CONNECT', 'BREW', '']) {
            assert.strictEqual(normaliseRequest({ method, path: '/x' }).code, 'BAD_METHOD', method);
        }
    });

    await t.test('a path must be absolute, and the query string is part of it', () => {
        assert.strictEqual(normaliseRequest({ method: 'GET', path: '/v1/x?admin=1' }).path, '/v1/x?admin=1',
            'the query string is where authority hides, so it has to be inside the binding');
        assert.strictEqual(normaliseRequest({ method: 'GET', path: 'v1/x' }).code, 'BAD_PATH');
        assert.strictEqual(normaliseRequest({ method: 'GET', path: `/${'x'.repeat(3000)}` }).code, 'BAD_PATH');
    });

    await t.test('a path carrying a newline is refused, so no field can forge another', () => {
        const forged = normaliseRequest({ method: 'GET', path: '/x\nWallet: attacker' });
        assert.strictEqual(forged.code, 'BAD_PATH');
    });

    await t.test('an absent body hashes as the empty body, and junk is refused', () => {
        const empty = normaliseRequest({ method: 'GET', path: '/x' });
        assert.match(empty.bodySha256, /^e3b0c44298fc1c14/, 'the SHA-256 of nothing at all');
        assert.strictEqual(normaliseRequest({ method: 'POST', path: '/x', bodySha256: 'nothex' }).code, 'BAD_BODY_HASH');
        assert.strictEqual(normaliseRequest({ method: 'POST', path: '/x', bodySha256: 'AB'.repeat(32) }).bodySha256,
            'ab'.repeat(32), 'case is normalised, so a client that upper-cases its hex is not refused');
    });

    await t.test('a domain must be printable text on one line', () => {
        assert.ok(validateDomain('api.example.com'));
        assert.ok(!validateDomain(''));
        assert.ok(!validateDomain(undefined));
        assert.ok(!validateDomain('api.example.com\nWallet: attacker'));
    });
});
