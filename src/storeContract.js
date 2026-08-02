/**
 * Hold any store to the contract in ./store.js.
 *
 * The in-memory store is not the interesting case. The interesting case is the
 * Postgres or Redis one somebody writes on a Tuesday, where `markNonceUsed` is a
 * SELECT followed by an UPDATE. That store passes every ordinary test and loses
 * the replay defence entirely, silently, and only under load.
 *
 * So this runs the atomicity cases too, and it is runner-agnostic on purpose:
 * it returns a list of results rather than calling `test()`, so it can be used
 * from node:test, from Jest, or from a script in a deploy pipeline.
 */

/** A record shaped the way auth.js writes one. */
function nonceRecord(nonce, issuedAt) {
    return {
        nonce,
        domain: 'contract.test',
        wallet: '11111111111111111111111111111111',
        method: 'GET',
        path: '/x',
        bodySha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        issuedAt,
        expiresAt: issuedAt + 60_000,
        usedAt: null,
    };
}

/** A record shaped the way payment.js writes one. */
function paymentRecord(id, issuedAt) {
    return {
        challengeId: id,
        payer: '11111111111111111111111111111111',
        amount: '1.00',
        asset: '11111111111111111111111111111111',
        network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
        payTo: '11111111111111111111111111111111',
        reference: 'ref',
        requestSha256: 'x',
        metadata: null,
        issuedAt,
        expiresAt: issuedAt + 60_000,
        settledAt: null,
        paidAmount: null,
        paidAsset: null,
        txSignature: null,
        claimedAt: null,
        claimRef: null,
    };
}

/**
 * @param {Function} createStore  async or sync factory returning a FRESH store
 * @returns {Promise<{ok:boolean, results:Array<{name:string, ok:boolean, detail?:string}>}>}
 */
export async function checkStoreContract(createStore) {
    const results = [];
    const check = async (name, fn) => {
        try {
            await fn();
            results.push({ name, ok: true });
        } catch (err) {
            results.push({ name, ok: false, detail: err?.message || String(err) });
        }
    };
    const expect = (condition, detail) => {
        if (!condition) throw new Error(detail);
    };

    await check('putNonce then getNonce returns the record', async () => {
        const store = await createStore();
        await store.putNonce(nonceRecord('n1', 1000));
        const read = await store.getNonce('n1');
        expect(read !== null, 'getNonce returned null for a nonce that was just stored');
        expect(read.wallet === '11111111111111111111111111111111', 'the wallet did not survive the round trip');
        expect(read.usedAt === null, 'usedAt must come back null, not undefined or 0');
    });

    await check('getNonce returns null for a nonce that was never stored', async () => {
        const store = await createStore();
        expect(await store.getNonce('missing') === null, 'an unknown nonce must be null, not undefined or a throw');
    });

    await check('putNonce refuses a duplicate rather than overwriting', async () => {
        const store = await createStore();
        await store.putNonce(nonceRecord('n1', 1000));
        let threw = false;
        try {
            await store.putNonce(nonceRecord('n1', 2000));
        } catch {
            threw = true;
        }
        expect(threw, 'a duplicate nonce silently overwrote the first, which resurrects a spent challenge');
    });

    await check('markNonceUsed answers true once and false after', async () => {
        const store = await createStore();
        await store.putNonce(nonceRecord('n1', 1000));
        expect(await store.markNonceUsed('n1', 1500) === true, 'the first spend must answer true');
        expect(await store.markNonceUsed('n1', 1600) === false, 'the second spend must answer false');
        const read = await store.getNonce('n1');
        expect(read.usedAt === 1500, 'the first spend must be the one recorded, not the last');
    });

    await check('markNonceUsed is atomic under concurrent callers', async () => {
        const store = await createStore();
        await store.putNonce(nonceRecord('n1', 1000));
        const answers = await Promise.all([
            store.markNonceUsed('n1', 1500),
            store.markNonceUsed('n1', 1500),
            store.markNonceUsed('n1', 1500),
            store.markNonceUsed('n1', 1500),
        ]);
        const wins = answers.filter(Boolean).length;
        expect(wins === 1, `exactly one concurrent spend may win, ${wins} did: this store is read-then-write`);
    });

    await check('markNonceUsed on an unknown nonce answers false', async () => {
        const store = await createStore();
        expect(await store.markNonceUsed('missing', 1) === false, 'spending a nonce that does not exist must be false');
    });

    await check('purgeNonces removes only records older than the cutoff', async () => {
        const store = await createStore();
        await store.putNonce(nonceRecord('old', 1000));
        await store.putNonce(nonceRecord('new', 5000));
        const removed = await store.purgeNonces(3000);
        expect(removed === 1, `purge must report what it removed, said ${removed}`);
        expect(await store.getNonce('old') === null, 'the old record must be gone');
        expect(await store.getNonce('new') !== null, 'the newer record must survive');
    });

    await check('putPayment then getPayment returns the record', async () => {
        const store = await createStore();
        await store.putPayment(paymentRecord('p1', 1000));
        const read = await store.getPayment('p1');
        expect(read !== null, 'getPayment returned null for a challenge that was just stored');
        expect(read.settledAt === null && read.claimedAt === null, 'a fresh challenge is neither settled nor claimed');
    });

    await check('markPaymentSettled answers true once, and the patch is visible after', async () => {
        const store = await createStore();
        await store.putPayment(paymentRecord('p1', 1000));
        const patch = { settledAt: 2000, paidAmount: '1.00', paidAsset: 'a', txSignature: 'sig' };
        expect(await store.markPaymentSettled('p1', patch) === true, 'the first settle must answer true');
        const read = await store.getPayment('p1');
        expect(read.settledAt === 2000, 'the settlement must be visible to a read that follows it');
        expect(read.txSignature === 'sig', 'the whole patch must be written, not just settledAt');
        expect(await store.markPaymentSettled('p1', { ...patch, settledAt: 9999 }) === false,
            'the second settle must answer false');
        expect((await store.getPayment('p1')).settledAt === 2000,
            'a losing settle must not rewrite the moment the payment was credited');
    });

    await check('markPaymentSettled is atomic under concurrent callers', async () => {
        const store = await createStore();
        await store.putPayment(paymentRecord('p1', 1000));
        const answers = await Promise.all([
            store.markPaymentSettled('p1', { settledAt: 2000 }),
            store.markPaymentSettled('p1', { settledAt: 2001 }),
            store.markPaymentSettled('p1', { settledAt: 2002 }),
        ]);
        const wins = answers.filter(Boolean).length;
        expect(wins === 1, `exactly one concurrent settle may win, ${wins} did: one payment credited ${wins} times`);
    });

    await check('markPaymentClaimed refuses a challenge that is not settled', async () => {
        const store = await createStore();
        await store.putPayment(paymentRecord('p1', 1000));
        expect(await store.markPaymentClaimed('p1', 'job-1', 3000) === false,
            'an unsettled challenge must not be claimable, or goods go out for a payment nobody proved');
    });

    await check('markPaymentClaimed answers true once and records who won', async () => {
        const store = await createStore();
        await store.putPayment(paymentRecord('p1', 1000));
        await store.markPaymentSettled('p1', { settledAt: 2000 });
        expect(await store.markPaymentClaimed('p1', 'job-1', 3000) === true, 'the first claim must win');
        expect(await store.markPaymentClaimed('p1', 'job-2', 3001) === false, 'the second claim must lose');
        const read = await store.getPayment('p1');
        expect(read.claimRef === 'job-1', 'the winning claim reference must be readable afterwards');
    });

    await check('markPaymentClaimed is atomic under concurrent callers', async () => {
        const store = await createStore();
        await store.putPayment(paymentRecord('p1', 1000));
        await store.markPaymentSettled('p1', { settledAt: 2000 });
        const answers = await Promise.all([
            store.markPaymentClaimed('p1', 'a', 3000),
            store.markPaymentClaimed('p1', 'b', 3000),
            store.markPaymentClaimed('p1', 'c', 3000),
        ]);
        const wins = answers.filter(Boolean).length;
        expect(wins === 1, `exactly one concurrent claim may win, ${wins} did: one payment backing ${wins} deliveries`);
    });

    await check('purgePayments removes only records older than the cutoff', async () => {
        const store = await createStore();
        await store.putPayment(paymentRecord('old', 1000));
        await store.putPayment(paymentRecord('new', 5000));
        const removed = await store.purgePayments(3000);
        expect(removed === 1, `purge must report what it removed, said ${removed}`);
        expect(await store.getPayment('old') === null, 'the old record must be gone');
        expect(await store.getPayment('new') !== null, 'the newer record must survive');
    });

    return { ok: results.every(r => r.ok), results };
}
