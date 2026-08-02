/**
 * The Express adapter.
 *
 * Express is not installed, and does not need to be: its middleware contract is
 * a function of three arguments, so two object literals stand in for req and
 * res perfectly. If this file needed Express to run, the adapter would be
 * carrying a dependency it does not need.
 *
 * The test that matters here is UNREADABLE_BODY. Every other adapter concern is
 * plumbing; that one is the difference between a signature bound to the body and
 * a signature bound to nothing.
 */

import test from 'node:test';
import assert from 'node:assert';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';

import { agentAuth, captureRawBody, hasAgentCredential, sendPaymentRequired } from '../src/adapters/express.js';
import { encodeBase58 } from '../src/base58.js';
import { MemoryStore, issueAuthChallenge } from '../src/index.js';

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

/** A stand-in for an Express response that records what was sent. */
function fakeRes() {
    const sent = {};
    return {
        sent,
        status(code) { sent.status = code; return this; },
        json(payload) { sent.body = payload; return this; },
    };
}

/** A stand-in for an Express request. */
function fakeReq({ method = 'GET', url = '/v1/whoami', headers = {}, rawBody } = {}) {
    return { method, originalUrl: url, url, headers, rawBody };
}

test('the express adapter', async (t) => {
    await t.test('puts the proven wallet on the request and calls next', async () => {
        const store = new MemoryStore();
        const wallet = newWallet();
        const challenge = await issueAuthChallenge({
            store, domain: DOMAIN, wallet: wallet.address, method: 'GET', path: '/v1/whoami',
        });

        const req = fakeReq({
            headers: {
                'x-agent-wallet': wallet.address,
                'x-agent-nonce': challenge.nonce,
                'x-agent-signature': wallet.sign(challenge.message),
            },
        });
        const res = fakeRes();
        let called = false;

        await agentAuth({ store, domain: DOMAIN })(req, res, () => { called = true; });

        assert.strictEqual(called, true);
        assert.deepStrictEqual(req.agent, { wallet: wallet.address, nonce: challenge.nonce });
        assert.deepStrictEqual(res.sent, {}, 'a middleware that both refuses and continues does nothing');
    });

    await t.test('refuses a body it could not read rather than hashing it as empty', async () => {
        // The verify hook only runs for content types the parser handles, so a
        // POST sent as application/octet-stream arrives with a Content-Length and
        // no rawBody. Treating that as an empty body would let a signature
        // obtained for an empty POST authorise a POST carrying anything at all,
        // which removes the body binding entirely without any test failing.
        const req = fakeReq({
            method: 'POST',
            headers: { 'content-length': '42', 'x-agent-wallet': 'anything' },
            rawBody: undefined,
        });
        const res = fakeRes();
        let called = false;

        await agentAuth({ store: new MemoryStore(), domain: DOMAIN })(req, res, () => { called = true; });

        assert.strictEqual(called, false);
        assert.strictEqual(res.sent.status, 415);
        assert.strictEqual(res.sent.body.code, 'UNREADABLE_BODY');
    });

    await t.test('refuses an unreadable chunked body, which declares no length at all', async () => {
        const req = fakeReq({
            method: 'POST',
            headers: { 'transfer-encoding': 'chunked', 'x-agent-wallet': 'anything' },
            rawBody: undefined,
        });
        const res = fakeRes();
        await agentAuth({ store: new MemoryStore(), domain: DOMAIN })(req, res, () => {});
        assert.strictEqual(res.sent.status, 415);
    });

    await t.test('answers a refusal with the status the core suggested', async () => {
        const req = fakeReq({ headers: {} });
        const res = fakeRes();
        await agentAuth({ store: new MemoryStore(), domain: DOMAIN })(req, res, () => {});
        assert.strictEqual(res.sent.status, 401);
        assert.strictEqual(res.sent.body.code, 'MISSING_CREDENTIAL');
    });

    await t.test('a store that throws is a 503, not a 401', async () => {
        // Telling an agent its credential is bad when the database is
        // unreachable sends it into a retry loop refreshing a nonce that was
        // never the problem.
        const brokenStore = {
            putNonce() {}, getNonce() { throw new Error('connection refused'); },
            markNonceUsed() {}, purgeNonces() {},
            putPayment() {}, getPayment() {}, markPaymentSettled() {},
            markPaymentClaimed() {}, purgePayments() {},
        };
        const wallet = newWallet();
        const req = fakeReq({
            headers: {
                'x-agent-wallet': wallet.address,
                'x-agent-nonce': 'a'.repeat(64),
                'x-agent-signature': wallet.sign('anything'),
            },
        });
        const res = fakeRes();
        await agentAuth({ store: brokenStore, domain: DOMAIN })(req, res, () => {});
        assert.strictEqual(res.sent.status, 503);
        assert.strictEqual(res.sent.body.code, 'AUTH_UNAVAILABLE');
    });

    await t.test('an onError hook can answer in the caller own error shape', async () => {
        const req = fakeReq({ headers: {} });
        const res = fakeRes();
        let seen = null;
        await agentAuth({
            store: new MemoryStore(),
            domain: DOMAIN,
            onError: ({ result }) => { seen = result.code; },
        })(req, res, () => {});
        assert.strictEqual(seen, 'MISSING_CREDENTIAL');
        assert.deepStrictEqual(res.sent, {}, 'the hook takes over the response entirely');
    });

    await t.test('captureRawBody keeps the exact bytes, which is the whole reason it exists', () => {
        // req.body is a parsed object by the time a handler sees it, and
        // re-serialising it produces different bytes whenever the client used
        // different spacing or key order. The hash would then never match for
        // clients that did nothing wrong.
        const req = {};
        const bytes = Buffer.from('{ "a" : 1 }', 'utf8');
        captureRawBody(req, null, bytes);
        assert.strictEqual(req.rawBody, bytes);
        assert.notStrictEqual(
            createHash('sha256').update(bytes).digest('hex'),
            createHash('sha256').update(JSON.stringify(JSON.parse(bytes.toString()))).digest('hex'),
            'proof that re-serialising changes the bytes: this is the bug captureRawBody prevents',
        );
    });

    await t.test('recognises an agent credential so a route can accept either kind', () => {
        assert.strictEqual(hasAgentCredential({ headers: { 'x-agent-wallet': 'x' } }), true);
        assert.strictEqual(hasAgentCredential({ headers: { 'x-agent-signature': 'x' } }), true);
        assert.strictEqual(hasAgentCredential({ headers: { authorization: 'Bearer x' } }), false);
        assert.strictEqual(hasAgentCredential({}), false);
    });

    await t.test('sends a 402 with the status code that is the protocol', () => {
        const res = fakeRes();
        sendPaymentRequired(res, { challengeId: 'abc', payment: { amount: '1.00' } });
        assert.strictEqual(res.sent.status, 402,
            'a challenge inside a 200 leaves every generic client unable to tell "pay" from "here you go"');
        assert.strictEqual(res.sent.body.code, 'PAYMENT_REQUIRED');
        assert.strictEqual(res.sent.body.challengeId, 'abc');
    });
});
