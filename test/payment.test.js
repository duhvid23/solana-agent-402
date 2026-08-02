/**
 * The 402 challenge and the proof that answers it.
 *
 * Two failures under test.
 *
 *   ACCEPTING A PAYMENT THAT DID NOT LAND, or that landed somewhere else. The
 *   destination and the reference are chosen by the server and stored before any
 *   money moves, and the verifier is asked about THOSE. Nothing the caller sends
 *   reaches it.
 *
 *   CREDITING ONE PAYMENT TWICE. Settlement is a conditional write, so a
 *   repeated presentation returns the first receipt rather than a second credit,
 *   and two concurrent presentations produce exactly one.
 *
 * The chain is stood in for by an injected function, which is not a shortcut:
 * `verifyPayment` is a required argument of the real API, because this library
 * never reads the chain. What is under test here is everything around it.
 */

import test from 'node:test';
import assert from 'node:assert';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';

import {
    DEFAULT_QUOTE_TTL_MS,
    PAYMENT_SCHEME,
    claimSettlement,
    issuePaymentChallenge,
    purgePaymentChallenges,
    readReceipt,
    settlePayment,
} from '../src/index.js';
import { encodeBase58 } from '../src/base58.js';
import { MemoryStore } from '../src/store.js';

/** USDC on Solana mainnet, used here only as a well-formed mint address. */
const ASSET = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

/** CAIP-2 for Solana mainnet. */
const NETWORK = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';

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

const REQUEST = { task: 'summarise', url: 'https://example.com/report.pdf', pages: 12 };

/** A verifier that records how it was called. The arguments matter as much as the answer. */
function stubVerifier(result) {
    const calls = [];
    const fn = async (args) => {
        calls.push(args);
        return typeof result === 'function' ? result(args, calls.length) : result;
    };
    return { fn, calls };
}

const PAID = { ok: true, amount: '2.50', asset: ASSET, txSignature: '5xTestSignature' };

/** A quoted, unpaid challenge. */
async function quoted(overrides = {}) {
    const store = new MemoryStore();
    const payer = newWallet().address;
    const treasury = newWallet().address;
    const issued = await issuePaymentChallenge({
        store,
        payer,
        amount: '2.50',
        asset: ASSET,
        network: NETWORK,
        payTo: treasury,
        request: REQUEST,
        ...overrides,
    });
    assert.strictEqual(issued.ok, true, JSON.stringify(issued));
    return { store, payer, treasury, challenge: issued.challenge };
}

test('the 402 challenge', async (t) => {
    await t.test('names the CAIP-2 network, the asset, the exact amount and the destination', async () => {
        const { challenge, payer, treasury } = await quoted();
        const { payment } = challenge;

        // CAIP-2, because "devnet" means nothing to a signer, and the value a
        // signer fills in for itself when a name means nothing to it is mainnet.
        assert.strictEqual(payment.network, NETWORK);
        assert.match(payment.network, /^solana:[1-9A-HJ-NP-Za-km-z]{32}$/);
        assert.strictEqual(payment.asset, ASSET);
        assert.strictEqual(payment.amount, '2.50');
        assert.strictEqual(payment.payTo, treasury);
        assert.strictEqual(payment.payer, payer);
        assert.strictEqual(payment.scheme, PAYMENT_SCHEME);
        assert.match(payment.reference, /^[0-9a-f]{64}$/);
    });

    await t.test('the amount stays a decimal string and is never turned into a float', async () => {
        // 0.1 + 0.2 is 0.30000000000000004. Money that goes through a Number
        // comes back subtly wrong, and it comes back wrong on an invoice.
        const { challenge } = await quoted({ amount: '0.30' });
        assert.strictEqual(challenge.payment.amount, '0.30');
        assert.strictEqual(typeof challenge.payment.amount, 'string');
    });

    await t.test('each challenge mints its own reference, so one payment cannot answer two', async () => {
        const a = await quoted();
        const b = await quoted();
        assert.notStrictEqual(a.challenge.payment.reference, b.challenge.payment.reference);
        assert.notStrictEqual(a.challenge.challengeId, b.challenge.challengeId);
    });

    await t.test('the request payload is fingerprinted, never stored', async () => {
        // A quote exists before there is anything to attach it to, so a plaintext
        // copy of the payload would put whatever it contains, addresses, names,
        // prompts, into a table with no reason to hold any of it.
        const { store, challenge } = await quoted();
        const record = store.getPayment(challenge.challengeId);
        const serialised = JSON.stringify(record);
        assert.ok(!serialised.includes('report.pdf'), 'no request content may be stored with the quote');
        assert.ok(!serialised.includes('summarise'));
        assert.match(record.requestSha256, /^[0-9a-f]{64}$/);
    });

    await t.test('a malformed payer, destination, asset, network or amount is refused', async () => {
        const store = new MemoryStore();
        const base = { store, payer: newWallet().address, amount: '1.00', asset: ASSET, network: NETWORK, payTo: newWallet().address };
        const cases = [
            [{ payer: 'nope' }, 'BAD_PAYER'],
            [{ payTo: 'nope' }, 'BAD_DESTINATION'],
            [{ asset: 'nope' }, 'BAD_ASSET'],
            [{ network: 'devnet' }, 'BAD_NETWORK'],
            [{ network: 'eip155:1' }, 'BAD_NETWORK'],
            [{ amount: '0' }, 'BAD_AMOUNT'],
            [{ amount: '-5' }, 'BAD_AMOUNT'],
            [{ amount: 'free' }, 'BAD_AMOUNT'],
            [{ amount: 1e21 }, 'BAD_AMOUNT'],
        ];
        for (const [override, code] of cases) {
            const result = await issuePaymentChallenge({ ...base, ...override });
            assert.strictEqual(result.ok, false, JSON.stringify(override));
            assert.strictEqual(result.code, code, JSON.stringify(override));
        }
        assert.strictEqual(store.sizes.payments, 0, 'a refused quote must not leave a payable challenge behind');
    });

    await t.test('the quote expires', async () => {
        const now = 1_800_000_000_000;
        const { challenge } = await quoted({ now });
        assert.strictEqual(challenge.expiresAt, new Date(now + DEFAULT_QUOTE_TTL_MS).toISOString());
    });
});

test('settlement asks the verifier about the right payment', async (t) => {
    await t.test('every argument comes from the record, not from the caller', async () => {
        // The entire attack is an agent telling the verifier which payment to
        // look at. Nothing the caller sent reaches it.
        const { store, payer, treasury, challenge } = await quoted();
        const verifier = stubVerifier(PAID);

        const settled = await settlePayment({
            store, payer, challengeId: challenge.challengeId, request: REQUEST, verifyPayment: verifier.fn,
        });
        assert.strictEqual(settled.ok, true, JSON.stringify(settled));
        assert.strictEqual(verifier.calls.length, 1);

        const args = verifier.calls[0];
        assert.strictEqual(args.payTo, treasury, 'the destination checked must be the one the server chose');
        assert.strictEqual(args.reference, challenge.payment.reference, 'and the reference it minted for this quote');
        assert.strictEqual(args.amount, '2.50', 'and the amount it quoted, read from the record');
        assert.strictEqual(args.payer, payer);
        assert.strictEqual(args.network, NETWORK);
        assert.strictEqual(args.asset, ASSET);
    });

    await t.test('a payload that names its own destination, asset and reference steers nothing', async () => {
        // The payload is attacker-controlled. If any of it reached the verifier,
        // an agent could point the check at a payment it made to itself for a
        // cent. The payload is hashed and otherwise never read.
        const store = new MemoryStore();
        const payer = newWallet().address;
        const treasury = newWallet().address;
        const hostile = {
            task: 'summarise',
            reference: 'ff'.repeat(32),
            payTo: newWallet().address,
            asset: newWallet().address,
            amount: '0.01',
            network: 'solana:11111111111111111111111111111111',
        };
        const issued = await issuePaymentChallenge({
            store, payer, amount: '2.50', asset: ASSET, network: NETWORK, payTo: treasury, request: hostile,
        });
        const verifier = stubVerifier(PAID);
        await settlePayment({
            store, payer, challengeId: issued.challenge.challengeId, request: hostile, verifyPayment: verifier.fn,
        });

        const args = verifier.calls[0];
        assert.strictEqual(args.reference, issued.challenge.payment.reference);
        assert.notStrictEqual(args.reference, hostile.reference);
        assert.strictEqual(args.payTo, treasury);
        assert.strictEqual(args.asset, ASSET);
        assert.strictEqual(args.amount, '2.50');
        assert.strictEqual(args.network, NETWORK);
    });

    await t.test('an amount the caller puts in the request changes nothing', async () => {
        const { store, payer, challenge } = await quoted();
        const verifier = stubVerifier(PAID);
        await settlePayment({
            store,
            payer,
            challengeId: challenge.challengeId,
            request: REQUEST,
            // A caller-supplied total simply has no way in: it is not a parameter.
            amount: '0.01',
            verifyPayment: verifier.fn,
        });
        assert.strictEqual(verifier.calls[0].amount, '2.50');
    });
});

test('settlement refuses', async (t) => {
    await t.test('a verifier that says no credits nothing and leaves the challenge unsettled', async () => {
        const { store, payer, challenge } = await quoted();
        const settled = await settlePayment({
            store, payer, challengeId: challenge.challengeId, request: REQUEST,
            verifyPayment: stubVerifier({ ok: false, reason: 'no-transfer-found' }).fn,
        });
        assert.strictEqual(settled.ok, false);
        assert.strictEqual(settled.code, 'PAYMENT_UNVERIFIED');
        assert.strictEqual(settled.status, 402, 'a payment that did not land leaves payment still required');
        assert.match(settled.error, /no-transfer-found/, 'the verifier reason must reach the caller');
        assert.strictEqual(store.getPayment(challenge.challengeId).settledAt, null);
    });

    await t.test('a verifier that throws is a refusal, not a crash', async () => {
        const { store, payer, challenge } = await quoted();
        const settled = await settlePayment({
            store, payer, challengeId: challenge.challengeId, request: REQUEST,
            verifyPayment: async () => { throw new Error('rpc down'); },
        });
        assert.strictEqual(settled.ok, false);
        assert.match(settled.error, /verifier-threw: rpc down/);
        assert.strictEqual(store.getPayment(challenge.challengeId).settledAt, null);
    });

    await t.test('UNDERPAID: a reported amount below the quote is refused, and 9.9 is not more than 10', async () => {
        // A string comparison says "9.9" > "10". That single mistake is how a
        // service accepts nine when it quoted ten.
        const { store, payer, challenge } = await quoted({ amount: '10' });
        const short = await settlePayment({
            store, payer, challengeId: challenge.challengeId, request: REQUEST,
            verifyPayment: stubVerifier({ ok: true, amount: '9.9' }).fn,
        });
        assert.strictEqual(short.ok, false);
        assert.strictEqual(short.code, 'UNDERPAID');
        assert.strictEqual(store.getPayment(challenge.challengeId).settledAt, null);
    });

    await t.test('overpaying is accepted and recorded as what was actually paid', async () => {
        const { store, payer, challenge } = await quoted({ amount: '10' });
        const settled = await settlePayment({
            store, payer, challengeId: challenge.challengeId, request: REQUEST,
            verifyPayment: stubVerifier({ ok: true, amount: '10.000001' }).fn,
        });
        assert.strictEqual(settled.ok, true);
        assert.strictEqual(settled.receipt.amountRequired, '10');
        assert.strictEqual(settled.receipt.amountPaid, '10.000001',
            'the proven figure has to survive the handoff, or nobody can explain the gap later');
    });

    await t.test('REQUEST MISMATCH: a different request cannot be presented at this price', async () => {
        const { store, payer, challenge } = await quoted();
        const verifier = stubVerifier(PAID);
        const settled = await settlePayment({
            store, payer, challengeId: challenge.challengeId,
            request: { ...REQUEST, pages: 1200 },
            verifyPayment: verifier.fn,
        });
        assert.strictEqual(settled.ok, false);
        assert.strictEqual(settled.code, 'REQUEST_MISMATCH');
        assert.strictEqual(verifier.calls.length, 0, 'refused before the network is touched');
    });

    await t.test('key order in the resent request does not matter, its content does', async () => {
        // A binding that refused an honest retry because the client serialiser
        // sorts differently would push clients into resending raw bytes, which is
        // a worse contract than the one they started with.
        const { store, payer, challenge } = await quoted();
        const settled = await settlePayment({
            store, payer, challengeId: challenge.challengeId,
            request: { pages: 12, url: REQUEST.url, task: REQUEST.task },
            verifyPayment: stubVerifier(PAID).fn,
        });
        assert.strictEqual(settled.ok, true, JSON.stringify(settled));
    });

    await t.test('a challenge issued to another wallet is refused before the verifier is called', async () => {
        const { store, challenge } = await quoted();
        const verifier = stubVerifier(PAID);
        const settled = await settlePayment({
            store, payer: newWallet().address, challengeId: challenge.challengeId,
            request: REQUEST, verifyPayment: verifier.fn,
        });
        assert.strictEqual(settled.code, 'CHALLENGE_NOT_YOURS');
        assert.strictEqual(settled.status, 403);
        assert.strictEqual(verifier.calls.length, 0);
    });

    await t.test('an expired quote is refused, and says the money is not lost', async () => {
        const { store, payer, challenge } = await quoted();
        const settled = await settlePayment({
            store, payer, challengeId: challenge.challengeId, request: REQUEST,
            verifyPayment: stubVerifier(PAID).fn,
            now: Date.parse(challenge.expiresAt) + 1,
        });
        assert.strictEqual(settled.code, 'CHALLENGE_EXPIRED');
        assert.strictEqual(settled.status, 410);
        assert.match(settled.error, /still wherever you sent it/,
            'an agent that already paid must be told the money is recoverable, not that it vanished');
    });

    await t.test('a SETTLED challenge cannot be re-presented with a different request', async () => {
        // The binding is checked BEFORE the already-settled shortcut, and this is
        // why. If it were checked after, an agent that paid for request A could
        // present the same challenge with request B, get an ok receipt back, and
        // a server that trusts that ok would do the work for B at A's price.
        const { store, payer, challenge } = await quoted();
        const settle = request => settlePayment({
            store, payer, challengeId: challenge.challengeId, request, verifyPayment: stubVerifier(PAID).fn,
        });

        assert.strictEqual((await settle(REQUEST)).ok, true);

        const swapped = await settle({ ...REQUEST, pages: 5000 });
        assert.strictEqual(swapped.ok, false, 'a settled challenge must only ever answer for what it quoted');
        assert.strictEqual(swapped.code, 'REQUEST_MISMATCH');
    });

    await t.test('a payload nested past the depth limit is refused, not a stack overflow', async () => {
        // JSON.parse will hand you a 100000-deep object quite happily. Hashing it
        // recursively would then blow the stack, which is a crash any caller can
        // trigger with one request.
        let deep = {};
        const root = deep;
        for (let i = 0; i < 5000; i += 1) {
            deep.next = {};
            deep = deep.next;
        }
        const store = new MemoryStore();
        const result = await issuePaymentChallenge({
            store,
            payer: newWallet().address,
            amount: '1.00',
            asset: ASSET,
            network: NETWORK,
            payTo: newWallet().address,
            request: root,
        });
        assert.strictEqual(result.ok, false);
        assert.strictEqual(result.code, 'BAD_REQUEST_SHAPE');
    });

    await t.test('a request that refers to itself is refused rather than recursing forever', async () => {
        const circular = { a: 1 };
        circular.self = circular;
        const store = new MemoryStore();
        const result = await issuePaymentChallenge({
            store,
            payer: newWallet().address,
            amount: '1.00',
            asset: ASSET,
            network: NETWORK,
            payTo: newWallet().address,
            request: circular,
        });
        assert.strictEqual(result.code, 'BAD_REQUEST_SHAPE');
    });

    await t.test('a challenge that was never issued is refused', async () => {
        const store = new MemoryStore();
        const settled = await settlePayment({
            store, payer: newWallet().address, challengeId: 'never-existed',
            request: REQUEST, verifyPayment: stubVerifier(PAID).fn,
        });
        assert.strictEqual(settled.code, 'CHALLENGE_NOT_FOUND');
        assert.strictEqual(settled.status, 404);
    });

    await t.test('settling without a verifier throws, because there is no safe default', async () => {
        const { store, payer, challenge } = await quoted();
        await assert.rejects(
            () => settlePayment({ store, payer, challengeId: challenge.challengeId, request: REQUEST }),
            /verifyPayment is required/,
        );
    });
});

test('IDEMPOTENT SETTLEMENT', async (t) => {
    await t.test('the same proof twice credits once and returns the same receipt', async () => {
        const { store, payer, challenge } = await quoted();
        const verifier = stubVerifier(PAID);
        const settle = () => settlePayment({
            store, payer, challengeId: challenge.challengeId, request: REQUEST, verifyPayment: verifier.fn,
        });

        const first = await settle();
        assert.strictEqual(first.ok, true);
        assert.strictEqual(first.receipt.alreadySettled, false);

        const second = await settle();
        assert.strictEqual(second.ok, true, 'a retry must be safe, so it answers rather than errors');
        assert.strictEqual(second.receipt.alreadySettled, true);
        assert.strictEqual(second.receipt.settledAt, first.receipt.settledAt,
            'the settlement moment must not be rewritten by a replay');
        assert.strictEqual(second.receipt.txSignature, first.receipt.txSignature);
        assert.strictEqual(verifier.calls.length, 1,
            'a settled challenge must not be re-verified; the recorded credit is the answer');
    });

    await t.test('CONCURRENT: two presentations of one payment settle exactly once', async () => {
        // A read-then-write settlement passes both of these. The conditional
        // write is what makes it one credit.
        const { store, payer, challenge } = await quoted();
        const verifier = stubVerifier(PAID);
        const settle = () => settlePayment({
            store, payer, challengeId: challenge.challengeId, request: REQUEST, verifyPayment: verifier.fn,
        });

        const [a, b] = await Promise.all([settle(), settle()]);
        assert.strictEqual(a.ok, true);
        assert.strictEqual(b.ok, true);
        assert.strictEqual([a, b].filter(r => r.receipt.alreadySettled === false).length, 1,
            'exactly one presentation may take the credit');
        assert.strictEqual(a.receipt.settledAt, b.receipt.settledAt,
            'both must report the one settlement that happened');
    });

    await t.test('CONCURRENT: eight presentations still settle exactly once', async () => {
        const { store, payer, challenge } = await quoted();
        const verifier = stubVerifier(PAID);
        const results = await Promise.all(Array.from({ length: 8 }, () => settlePayment({
            store, payer, challengeId: challenge.challengeId, request: REQUEST, verifyPayment: verifier.fn,
        })));
        assert.strictEqual(results.filter(r => r.receipt.alreadySettled === false).length, 1);
        assert.strictEqual(new Set(results.map(r => r.receipt.settledAt)).size, 1);
    });
});

test('claiming a settled payment', async (t) => {
    /** A settled challenge, ready to be claimed. */
    async function settled() {
        const context = await quoted();
        await settlePayment({
            store: context.store, payer: context.payer, challengeId: context.challenge.challengeId,
            request: REQUEST, verifyPayment: stubVerifier(PAID).fn,
        });
        return context;
    }

    await t.test('one payment can be claimed for exactly one delivery', async () => {
        const { store, challenge } = await settled();
        const first = await claimSettlement({ store, challengeId: challenge.challengeId, claimRef: 'job-1' });
        assert.strictEqual(first.ok, true);

        const second = await claimSettlement({ store, challengeId: challenge.challengeId, claimRef: 'job-2' });
        assert.strictEqual(second.ok, false, 'one payment must not back two deliveries');
        assert.strictEqual(second.reason, 'already-claimed');
        assert.strictEqual(second.claimRef, 'job-1',
            'the refusal must name the claim that won, so a repeat can be answered with it');
    });

    await t.test('CONCURRENT: three claims on one settled payment, exactly one wins', async () => {
        const { store, challenge } = await settled();
        const results = await Promise.all(['a', 'b', 'c'].map(claimRef => claimSettlement({
            store, challengeId: challenge.challengeId, claimRef,
        })));
        assert.strictEqual(results.filter(r => r.ok).length, 1);
    });

    await t.test('an unsettled payment cannot be claimed at all', async () => {
        const { store, challenge } = await quoted();
        const claim = await claimSettlement({ store, challengeId: challenge.challengeId, claimRef: 'job-1' });
        assert.strictEqual(claim.ok, false);
        assert.strictEqual(claim.reason, 'not-settled');
    });

    await t.test('a challenge that does not exist cannot be claimed', async () => {
        const claim = await claimSettlement({ store: new MemoryStore(), challengeId: 'nope', claimRef: 'x' });
        assert.strictEqual(claim.reason, 'no-such-challenge');
    });

    await t.test('a store that drops null fields does not turn settlement into an exception', async () => {
        // Document stores routinely omit a field that is null. The contract asks
        // for null and checkStoreContract says so, but reading `undefined` as
        // "already settled" would skip the verifier entirely for a challenge
        // nobody has paid, and then throw on new Date(undefined) while building
        // the receipt. An exception inside the settlement path is the one failure
        // nobody can read out of the logs.
        class NullDroppingStore extends MemoryStore {
            getPayment(id) {
                const record = super.getPayment(id);
                if (!record) return record;
                for (const key of Object.keys(record)) {
                    if (record[key] === null) delete record[key];
                }
                return record;
            }
        }

        const store = new NullDroppingStore();
        const payer = newWallet().address;
        const issued = await issuePaymentChallenge({
            store, payer, amount: '2.50', asset: ASSET, network: NETWORK, payTo: newWallet().address, request: REQUEST,
        });
        const verifier = stubVerifier(PAID);
        const settled = await settlePayment({
            store, payer, challengeId: issued.challenge.challengeId, request: REQUEST, verifyPayment: verifier.fn,
        });

        assert.strictEqual(settled.ok, true, JSON.stringify(settled));
        assert.strictEqual(verifier.calls.length, 1, 'an unsettled challenge must still reach the verifier');
        assert.strictEqual(settled.receipt.alreadySettled, false);
        assert.match(settled.receipt.settledAt, /^\d{4}-/);
        assert.strictEqual(
            (await claimSettlement({ store, challengeId: issued.challenge.challengeId, claimRef: 'job-1' })).ok,
            true,
            'and it must be claimable, rather than reading as not-settled',
        );
    });

    await t.test('a receipt can be read back without settling anything', async () => {
        const { store, challenge } = await settled();
        const receipt = await readReceipt({ store, challengeId: challenge.challengeId });
        assert.strictEqual(receipt.alreadySettled, true);
        assert.strictEqual(receipt.txSignature, PAID.txSignature);
        assert.strictEqual(await readReceipt({ store, challengeId: 'nope' }), null);
    });
});

test('purging spent quotes', async (t) => {
    await t.test('removes records older than the retention window and keeps the rest', async () => {
        const store = new MemoryStore();
        const payer = newWallet().address;
        const payTo = newWallet().address;
        const now = 1_800_000_000_000;
        const base = { store, payer, amount: '1.00', asset: ASSET, network: NETWORK, payTo };
        await issuePaymentChallenge({ ...base, now: now - 100_000 });
        await issuePaymentChallenge({ ...base, now });

        assert.strictEqual(await purgePaymentChallenges({ store, retentionMs: 50_000, now }), 1);
        assert.strictEqual(store.sizes.payments, 1);
    });
});
