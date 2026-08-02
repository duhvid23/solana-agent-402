/**
 * The signature scheme.
 *
 * Two tests carry the weight and everything else exists to make them mean
 * something.
 *
 *   REPLAY is an identity takeover. A wallet signature over a fixed string is a
 *   bearer token with no expiry, so anyone who ever observes one owns that
 *   identity forever, from any address. Single use plus an expiry is what turns
 *   it back into a proof about one moment.
 *
 *   THE REQUEST BINDING is the same defect one level down. A signature obtained
 *   for a harmless read is byte-identical to one for a write that spends money,
 *   so the binding is tested per field: method, path, body.
 */

import test from 'node:test';
import assert from 'node:assert';
import { generateKeyPairSync, randomBytes, sign as cryptoSign } from 'node:crypto';

import {
    DEFAULT_NONCE_TTL_MS,
    buildAuthMessage,
    createAgent402,
    issueAuthChallenge,
    positiveMs,
    purgeAuthChallenges,
    verifyAuthChallenge,
} from '../src/index.js';
import { encodeBase58 } from '../src/base58.js';
import { MemoryStore } from '../src/store.js';

const DOMAIN = 'api.example.com';

/**
 * A fresh Solana-shaped keypair: a base58 address and something that can sign.
 *
 * A genuine Ed25519 keypair from node:crypto, whose raw public key IS the Solana
 * address once base58 encoded. Nothing about the signing or the verification is
 * stubbed here, so these tests fail if the verification is wrong rather than
 * only if it disagrees with a mock of itself.
 */
function newWallet() {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
    return {
        address: encodeBase58(raw),
        sign: message => encodeBase58(cryptoSign(null, Buffer.from(message, 'utf8'), privateKey)),
    };
}

/** A store, a wallet and a challenge for one request. */
async function setup({ method = 'GET', path = '/v1/whoami', domain = DOMAIN } = {}) {
    const store = new MemoryStore();
    const wallet = newWallet();
    const challenge = await issueAuthChallenge({ store, domain, wallet: wallet.address, method, path });
    assert.strictEqual(challenge.ok, true, JSON.stringify(challenge));
    return { store, wallet, challenge };
}

/** Present a challenge exactly as it was issued. */
const present = ({ store, wallet, challenge, ...overrides }) => verifyAuthChallenge({
    store,
    domain: DOMAIN,
    wallet: wallet.address,
    nonce: challenge.nonce,
    signature: wallet.sign(challenge.message),
    method: 'GET',
    path: '/v1/whoami',
    ...overrides,
});

test('issuing a challenge', async (t) => {
    await t.test('the nonce is server-generated randomness and appears inside the signed bytes', async () => {
        const { challenge } = await setup();
        assert.match(challenge.nonce, /^[0-9a-f]{64}$/, 'a guessable nonce lets a signature be prepared in advance');
        assert.ok(challenge.message.includes(`Nonce: ${challenge.nonce}`),
            'the nonce must be inside the signed bytes, not merely alongside them');
    });

    await t.test('the challenge expires, and the expiry is inside the signed bytes', async () => {
        const { challenge } = await setup();
        assert.strictEqual(challenge.expiresAt - challenge.issuedAt, DEFAULT_NONCE_TTL_MS);
        assert.ok(challenge.message.includes(`Expires: ${new Date(challenge.expiresAt).toISOString()}`));
    });

    await t.test('issuance grants nothing: the record is a nonce and the shape of one request', async () => {
        // This endpoint is reachable by anyone, because it is what an agent calls
        // BEFORE it can prove anything. Anything written here about the caller
        // would be a claim by a stranger.
        const { store, challenge } = await setup();
        const record = store.getNonce(challenge.nonce);
        assert.deepStrictEqual(Object.keys(record).sort(), [
            'bodySha256', 'domain', 'expiresAt', 'issuedAt', 'method', 'nonce', 'path', 'usedAt', 'wallet',
        ]);
        assert.strictEqual(record.usedAt, null);
    });

    await t.test('a malformed wallet, method, path or body hash is refused up front', async () => {
        const store = new MemoryStore();
        const wallet = newWallet();
        const cases = [
            [{ wallet: 'nope', method: 'GET', path: '/x' }, 'BAD_WALLET'],
            [{ wallet: wallet.address, method: 'TRACE', path: '/x' }, 'BAD_METHOD'],
            [{ wallet: wallet.address, method: 'GET', path: 'no-leading-slash' }, 'BAD_PATH'],
            [{ wallet: wallet.address, method: 'POST', path: '/x', bodySha256: 'nothex' }, 'BAD_BODY_HASH'],
        ];
        for (const [options, code] of cases) {
            const result = await issueAuthChallenge({ store, domain: DOMAIN, ...options });
            assert.strictEqual(result.ok, false, JSON.stringify(options));
            assert.strictEqual(result.code, code, JSON.stringify(options));
            assert.strictEqual(result.status, 400);
        }
        assert.strictEqual(store.sizes.nonces, 0, 'a refused request must not leave a usable challenge behind');
    });

    await t.test('a missing domain throws at the operator rather than 400ing at every client', async () => {
        const store = new MemoryStore();
        await assert.rejects(
            () => issueAuthChallenge({ store, wallet: newWallet().address, method: 'GET', path: '/x' }),
            TypeError,
        );
    });

    await t.test('a store missing a method is refused with a message that names it', async () => {
        await assert.rejects(
            () => issueAuthChallenge({ store: { putNonce() {} }, domain: DOMAIN, wallet: newWallet().address, method: 'GET', path: '/x' }),
            /missing required methods: getNonce/,
        );
    });

    await t.test('a non-numeric TTL falls back to the default rather than becoming NaN', () => {
        // NaN propagates: it lands in expiresAt, every comparison against it is
        // false, and a challenge with a NaN expiry never expires. One typo in one
        // environment variable would remove the expiry from the whole protocol.
        assert.strictEqual(positiveMs('2 minutes', DEFAULT_NONCE_TTL_MS), DEFAULT_NONCE_TTL_MS);
        assert.strictEqual(positiveMs('', DEFAULT_NONCE_TTL_MS), DEFAULT_NONCE_TTL_MS);
        assert.strictEqual(positiveMs(-5, DEFAULT_NONCE_TTL_MS), DEFAULT_NONCE_TTL_MS);
        assert.strictEqual(positiveMs(0, DEFAULT_NONCE_TTL_MS), DEFAULT_NONCE_TTL_MS);
        assert.strictEqual(positiveMs(5000, DEFAULT_NONCE_TTL_MS), 5000);
    });
});

test('a genuine signature', async (t) => {
    await t.test('verifies once, and reports the wallet it proved', async () => {
        const context = await setup();
        const result = await present(context);
        assert.strictEqual(result.ok, true, JSON.stringify(result));
        assert.strictEqual(result.wallet, context.wallet.address);
        assert.strictEqual(result.nonce, context.challenge.nonce);
    });

    await t.test('is bound to a body when the challenge named one', async () => {
        const store = new MemoryStore();
        const wallet = newWallet();
        const body = JSON.stringify({ amount: '5.00' });
        const { sha256Hex } = await import('../src/message.js');

        const challenge = await issueAuthChallenge({
            store, domain: DOMAIN, wallet: wallet.address, method: 'POST', path: '/v1/pay',
            bodySha256: sha256Hex(body),
        });
        const result = await verifyAuthChallenge({
            store, domain: DOMAIN, wallet: wallet.address, nonce: challenge.nonce,
            signature: wallet.sign(challenge.message),
            method: 'POST', path: '/v1/pay', body: Buffer.from(body, 'utf8'),
        });
        assert.strictEqual(result.ok, true, JSON.stringify(result));
    });
});

test('REPLAY', async (t) => {
    await t.test('the same signature presented twice is refused the second time', async () => {
        const context = await setup();
        const first = await present(context);
        assert.strictEqual(first.ok, true, 'the genuine request must succeed');

        // Byte for byte the same credential. Anyone who saw the first request
        // holds these three values.
        const replay = await present(context);
        assert.strictEqual(replay.ok, false, 'a replayed signature must not authenticate');
        assert.strictEqual(replay.code, 'NONCE_ALREADY_USED');
        assert.strictEqual(replay.status, 401);

        assert.ok(context.store.getNonce(context.challenge.nonce).usedAt, 'the challenge must be recorded as spent');
    });

    await t.test('two identical presentations arriving together: exactly one wins', async () => {
        // A read-then-write nonce check passes both of these. The conditional
        // write is what makes it one.
        const context = await setup();
        const [a, b] = await Promise.all([present(context), present(context)]);
        const wins = [a, b].filter(r => r.ok).length;
        assert.strictEqual(wins, 1, `exactly one concurrent presentation may pass, ${wins} did`);
        const loser = [a, b].find(r => !r.ok);
        assert.strictEqual(loser.code, 'NONCE_ALREADY_USED');
    });

    await t.test('eight identical presentations arriving together: still exactly one wins', async () => {
        const context = await setup();
        const results = await Promise.all(Array.from({ length: 8 }, () => present(context)));
        assert.strictEqual(results.filter(r => r.ok).length, 1);
    });
});

test('EXPIRY', async (t) => {
    await t.test('a challenge past its expiry is refused', async () => {
        const context = await setup();
        const result = await present({ ...context, now: context.challenge.expiresAt + 1 });
        assert.strictEqual(result.ok, false);
        assert.strictEqual(result.code, 'NONCE_EXPIRED');
    });

    await t.test('a challenge is refused at the exact moment it expires, not one tick later', async () => {
        const context = await setup();
        assert.strictEqual((await present({ ...context, now: context.challenge.expiresAt })).code, 'NONCE_EXPIRED');
    });

    await t.test('an expired challenge is not spent by the attempt, so it cannot be spent later either', async () => {
        const context = await setup();
        await present({ ...context, now: context.challenge.expiresAt + 1 });
        assert.strictEqual(context.store.getNonce(context.challenge.nonce).usedAt, null,
            'an expired challenge must stay refused rather than being quietly consumed');
        const again = await present({ ...context, now: context.challenge.expiresAt + 5000 });
        assert.strictEqual(again.code, 'NONCE_EXPIRED', 'and it must still say expired, not already-used');
    });

    await t.test('expiry is compared as a number, so a record that round-tripped through JSON still expires', async () => {
        // A Date serialised into Redis or Postgres comes back a string, and
        // `'2027-01-15T...' <= Date.now()` is false, so an expired challenge
        // would read as valid forever. Epoch milliseconds survive every
        // serialiser there is, and this is the test that says so.
        const context = await setup();
        const revived = JSON.parse(JSON.stringify(context.store.getNonce(context.challenge.nonce)));
        assert.strictEqual(typeof revived.expiresAt, 'number');
        assert.strictEqual(typeof revived.issuedAt, 'number');
        assert.strictEqual(revived.usedAt, null, 'null must survive too, or a fresh nonce reads as spent');
    });
});

test('THE REQUEST BINDING', async (t) => {
    await t.test('WRONG METHOD: a signature issued for GET does not authorise POST', async () => {
        const context = await setup({ method: 'GET', path: '/v1/tasks' });
        const escalated = await present({ ...context, method: 'POST', path: '/v1/tasks' });
        assert.strictEqual(escalated.ok, false, 'a read signature must not authorise a write');
        assert.strictEqual(escalated.code, 'NONCE_WRONG_REQUEST');

        const honest = await present({ ...context, method: 'GET', path: '/v1/tasks' });
        assert.strictEqual(honest.ok, true, 'the method it was actually signed for must still pass');
    });

    await t.test('WRONG PATH: a signature issued for one path does not authorise another', async () => {
        const context = await setup({ path: '/v1/tasks' });
        const result = await present({ ...context, path: '/v1/admin' });
        assert.strictEqual(result.code, 'NONCE_WRONG_REQUEST');
    });

    await t.test('WRONG PATH: the query string is part of the binding', async () => {
        // A deployment that binds only the pathname lets a signature for /v1/keys
        // be presented on /v1/keys?scope=all.
        const context = await setup({ path: '/v1/keys' });
        const result = await present({ ...context, path: '/v1/keys?scope=all' });
        assert.strictEqual(result.code, 'NONCE_WRONG_REQUEST');
    });

    await t.test('WRONG BODY: a signature issued for one body cannot carry a different one', async () => {
        // The check that stops a signed transfer of 5 being presented as 5000.
        const { sha256Hex } = await import('../src/message.js');
        const store = new MemoryStore();
        const wallet = newWallet();
        const signed = JSON.stringify({ amount: '5.00' });
        const swapped = JSON.stringify({ amount: '5000.00' });

        const challenge = await issueAuthChallenge({
            store, domain: DOMAIN, wallet: wallet.address, method: 'POST', path: '/v1/pay',
            bodySha256: sha256Hex(signed),
        });
        const attack = await verifyAuthChallenge({
            store, domain: DOMAIN, wallet: wallet.address, nonce: challenge.nonce,
            signature: wallet.sign(challenge.message),
            method: 'POST', path: '/v1/pay', body: Buffer.from(swapped, 'utf8'),
        });
        assert.strictEqual(attack.ok, false);
        assert.strictEqual(attack.code, 'NONCE_WRONG_REQUEST');

        const honest = await verifyAuthChallenge({
            store, domain: DOMAIN, wallet: wallet.address, nonce: challenge.nonce,
            signature: wallet.sign(challenge.message),
            method: 'POST', path: '/v1/pay', body: Buffer.from(signed, 'utf8'),
        });
        assert.strictEqual(honest.ok, true, 'the body it was actually signed for must still pass');
    });

    await t.test('WRONG BODY: a body added to a challenge issued for none is refused', async () => {
        // The empty-body default is not a wildcard. A POST that carries bytes has
        // a hash that is not the hash of nothing.
        const context = await setup({ method: 'POST', path: '/v1/pay' });
        const result = await present({
            ...context, method: 'POST', path: '/v1/pay', body: Buffer.from('{"amount":"9000"}'),
        });
        assert.strictEqual(result.code, 'NONCE_WRONG_REQUEST');
    });

    await t.test('WRONG DOMAIN: a challenge from another service sharing the store is refused', async () => {
        const context = await setup({ domain: 'staging.example.com' });
        const result = await verifyAuthChallenge({
            store: context.store,
            domain: DOMAIN,
            wallet: context.wallet.address,
            nonce: context.challenge.nonce,
            signature: context.wallet.sign(context.challenge.message),
            method: 'GET',
            path: '/v1/whoami',
        });
        assert.strictEqual(result.ok, false);
        assert.strictEqual(result.code, 'NONCE_WRONG_DOMAIN');
    });
});

test('FORGERY', async (t) => {
    await t.test('a valid signature from another key over the right message is refused', async () => {
        const context = await setup();
        const attacker = newWallet();
        const result = await verifyAuthChallenge({
            store: context.store,
            domain: DOMAIN,
            wallet: context.wallet.address,
            nonce: context.challenge.nonce,
            // Signed correctly, over the right message, by the wrong key.
            signature: attacker.sign(context.challenge.message),
            method: 'GET',
            path: '/v1/whoami',
        });
        assert.strictEqual(result.ok, false);
        assert.strictEqual(result.code, 'BAD_SIGNATURE');
    });

    await t.test('a challenge cannot be presented by the wallet it was not issued to', async () => {
        const context = await setup();
        const other = newWallet();
        const result = await verifyAuthChallenge({
            store: context.store,
            domain: DOMAIN,
            wallet: other.address,
            nonce: context.challenge.nonce,
            signature: other.sign(context.challenge.message),
            method: 'GET',
            path: '/v1/whoami',
        });
        assert.strictEqual(result.code, 'NONCE_WRONG_WALLET');
    });

    await t.test('UNKNOWN NONCE: a nonce the server never issued is refused', async () => {
        // The reason the nonce is server-issued at all: a signature over a string
        // the client chose proves only that the client can sign.
        const store = new MemoryStore();
        const wallet = newWallet();
        const invented = randomBytes(32).toString('hex');
        const message = buildAuthMessage({
            domain: DOMAIN,
            wallet: wallet.address,
            nonce: invented,
            method: 'GET',
            path: '/v1/whoami',
            bodySha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
            issuedAt: Date.now(),
            expiresAt: Date.now() + 60_000,
        });
        const result = await verifyAuthChallenge({
            store, domain: DOMAIN, wallet: wallet.address, nonce: invented,
            signature: wallet.sign(message), method: 'GET', path: '/v1/whoami',
        });
        assert.strictEqual(result.code, 'NONCE_NOT_FOUND');
    });

    await t.test('a program-derived address cannot authenticate, because it cannot sign', async () => {
        // 32 valid base58 bytes that are not a point on the curve. Node refuses
        // to build a key from it, and the correct answer is a plain refusal
        // rather than an exception an attacker can trigger at will.
        const store = new MemoryStore();
        const offCurve = '11111111111111111111111111111111';
        const challenge = await issueAuthChallenge({
            store, domain: DOMAIN, wallet: offCurve, method: 'GET', path: '/v1/whoami',
        });
        assert.strictEqual(challenge.ok, true, 'the shape is valid, so a challenge is issued');
        const result = await verifyAuthChallenge({
            store, domain: DOMAIN, wallet: offCurve, nonce: challenge.nonce,
            signature: newWallet().sign(challenge.message), method: 'GET', path: '/v1/whoami',
        });
        assert.strictEqual(result.code, 'BAD_SIGNATURE');
    });

    await t.test('an enormous signature is refused without being decoded', async () => {
        // Base58 decoding is quadratic in input length. Without a length guard an
        // attacker posts an oversized header and the event loop stops for
        // everybody: the refusal is correct and arrives far too late.
        //
        // The character matters. All 1s would take the leading-zero fast path and
        // return in milliseconds, so a test written with those would pass whether
        // the guard existed or not. 'z' is the expensive path: 40000 of them
        // measure at roughly half a second on the machine this was written on.
        const context = await setup();
        const started = Date.now();
        const result = await verifyAuthChallenge({
            store: context.store,
            domain: DOMAIN,
            wallet: context.wallet.address,
            nonce: context.challenge.nonce,
            signature: 'z'.repeat(40_000),
            method: 'GET',
            path: '/v1/whoami',
        });
        const elapsed = Date.now() - started;
        assert.strictEqual(result.code, 'BAD_SIGNATURE');
        assert.ok(elapsed < 100, `the refusal must be immediate, not after a decode; took ${elapsed}ms`);
    });

    await t.test('junk in any credential field is a refusal, never a throw', async () => {
        const context = await setup();
        const cases = [
            ['no credential at all', { wallet: undefined, nonce: undefined, signature: undefined }, 'MISSING_CREDENTIAL'],
            ['wallet is not base58', { wallet: '0OIl-not-an-address' }, 'BAD_WALLET'],
            ['signature is too short', { signature: '1111' }, 'BAD_SIGNATURE'],
            ['signature is not base58', { signature: '!!!!' }, 'BAD_SIGNATURE'],
            ['nonce is an object', { nonce: {} }, 'NONCE_NOT_FOUND'],
        ];
        for (const [name, overrides, code] of cases) {
            const result = await verifyAuthChallenge({
                store: context.store,
                domain: DOMAIN,
                wallet: context.wallet.address,
                nonce: context.challenge.nonce,
                signature: context.wallet.sign(context.challenge.message),
                method: 'GET',
                path: '/v1/whoami',
                ...overrides,
            });
            assert.strictEqual(result.ok, false, name);
            assert.strictEqual(result.code, code, name);
        }
    });
});

test('VERIFY BEFORE SPEND', async (t) => {
    await t.test('a stranger cannot burn a legitimate challenge by presenting junk against it', async () => {
        // If the nonce were spent before the signature was checked, anyone who
        // can reach the endpoint could poison every challenge an agent holds, and
        // it would cost them nothing.
        const context = await setup();
        const attacker = newWallet();

        for (let i = 0; i < 5; i += 1) {
            const attack = await verifyAuthChallenge({
                store: context.store,
                domain: DOMAIN,
                wallet: context.wallet.address,
                nonce: context.challenge.nonce,
                signature: attacker.sign(context.challenge.message),
                method: 'GET',
                path: '/v1/whoami',
            });
            assert.strictEqual(attack.code, 'BAD_SIGNATURE');
        }

        assert.strictEqual(context.store.getNonce(context.challenge.nonce).usedAt, null,
            'a failed presentation must not spend the challenge');
        assert.strictEqual((await present(context)).ok, true,
            'the legitimate agent must still be able to use its challenge');
    });

    await t.test('a wrong-request presentation does not spend the challenge either', async () => {
        const context = await setup({ path: '/v1/tasks' });
        assert.strictEqual((await present({ ...context, path: '/v1/admin' })).code, 'NONCE_WRONG_REQUEST');
        assert.strictEqual((await present({ ...context, path: '/v1/tasks' })).ok, true);
    });
});

test('a bound instance', async (t) => {
    await t.test('a caller-supplied domain cannot replace the one the deployment was built with', async () => {
        // The mistake this closes is one line of integration code:
        // `agent.verifyAuthChallenge({ ...req.body })`. If a caller-shaped object
        // could carry a domain, the caller would pick it at issue time too, the
        // record would agree, the signature would agree, and the check that stops
        // one service's challenge authenticating another would quietly do nothing.
        const store = new MemoryStore();
        const wallet = newWallet();
        const agent = createAgent402({ store, domain: DOMAIN });

        const challenge = await agent.issueAuthChallenge({
            wallet: wallet.address, method: 'GET', path: '/v1/whoami', domain: 'attacker.example',
        });
        assert.ok(challenge.message.includes(`Domain: ${DOMAIN}`), 'the signed bytes name the real service');
        assert.ok(!challenge.message.includes('attacker.example'));
        assert.strictEqual(store.getNonce(challenge.nonce).domain, DOMAIN);

        const result = await agent.verifyAuthChallenge({
            wallet: wallet.address,
            nonce: challenge.nonce,
            signature: wallet.sign(challenge.message),
            method: 'GET',
            path: '/v1/whoami',
            domain: 'attacker.example',
        });
        assert.strictEqual(result.ok, true, 'and the pin holds on both calls, so the honest agent still passes');
    });

    await t.test('a caller-supplied store cannot replace the one the deployment was built with', async () => {
        // A caller that supplies the store supplies the nonce table, and a nonce
        // table an attacker controls is one where every challenge is unspent.
        const bound = new MemoryStore();
        const attackerStore = new MemoryStore();
        const agent = createAgent402({ store: bound, domain: DOMAIN });

        await agent.issueAuthChallenge({
            wallet: newWallet().address, method: 'GET', path: '/v1/whoami', store: attackerStore,
        });
        assert.strictEqual(bound.sizes.nonces, 1, 'the challenge belongs in the deployment own store');
        assert.strictEqual(attackerStore.sizes.nonces, 0);
    });

    await t.test('per-call options still win for everything that genuinely varies', async () => {
        const store = new MemoryStore();
        const agent = createAgent402({ store, domain: DOMAIN, nonceTtlMs: 60_000 });
        const challenge = await agent.issueAuthChallenge({
            wallet: newWallet().address, method: 'GET', path: '/v1/whoami', ttlMs: 5_000,
        });
        assert.strictEqual(challenge.expiresAt - challenge.issuedAt, 5_000);
    });
});

test('purging spent challenges', async (t) => {
    await t.test('removes records older than the retention window and keeps the rest', async () => {
        const store = new MemoryStore();
        const wallet = newWallet();
        const now = 1_800_000_000_000;
        await issueAuthChallenge({ store, domain: DOMAIN, wallet: wallet.address, method: 'GET', path: '/a', now: now - 100_000 });
        await issueAuthChallenge({ store, domain: DOMAIN, wallet: wallet.address, method: 'GET', path: '/b', now });
        assert.strictEqual(store.sizes.nonces, 2);

        const removed = await purgeAuthChallenges({ store, retentionMs: 50_000, now });
        assert.strictEqual(removed, 1);
        assert.strictEqual(store.sizes.nonces, 1);
    });
});
