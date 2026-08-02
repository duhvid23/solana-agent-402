/**
 * The whole protocol over real HTTP, against the example server.
 *
 * The unit tests call the library directly, which is where the interesting
 * assertions live. This file exists to prove two other things: that the library
 * works with no framework at all, and that the example in examples/ is not
 * decoration. It is the same code a reader would copy, so it is held to the same
 * bar as the library.
 */

import test from 'node:test';
import assert from 'node:assert';
import { createHash } from 'node:crypto';

import { createServer } from '../examples/server.js';
import { AgentClient, localWallet } from '../examples/agent.js';

/** A running example server on an ephemeral loopback port. */
async function running() {
    const example = createServer();
    await new Promise(resolve => example.server.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${example.server.address().port}`;
    return { ...example, baseUrl, close: () => new Promise(r => example.server.close(r)) };
}

/** A signed credential for one request, held rather than spent. */
async function credentialFor(baseUrl, wallet, { method = 'GET', path = '/v1/whoami', body } = {}) {
    const bytes = body === undefined ? undefined : Buffer.from(JSON.stringify(body), 'utf8');
    const response = await fetch(`${baseUrl}/v1/auth/challenge`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
            wallet: wallet.address,
            method,
            path,
            ...(bytes ? { bodySha256: createHash('sha256').update(bytes).digest('hex') } : {}),
        }),
    });
    const challenge = await response.json();
    return {
        bytes,
        headers: {
            ...(bytes ? { 'content-type': 'application/json' } : {}),
            'x-agent-wallet': wallet.address,
            'x-agent-nonce': challenge.nonce,
            'x-agent-signature': wallet.sign(challenge.message),
        },
    };
}

test('end to end over HTTP, no framework', async (t) => {
    const example = await running();
    const wallet = localWallet();
    const agent = new AgentClient({ baseUrl: example.baseUrl, address: wallet.address, sign: wallet.sign });

    t.after(() => example.close());

    await t.test('a signed request proves the wallet', async () => {
        const result = await agent.request('GET', '/v1/whoami');
        assert.strictEqual(result.status, 200, JSON.stringify(result.body));
        assert.strictEqual(result.body.wallet, wallet.address);
    });

    await t.test('an unsigned request never reaches the handler', async () => {
        const response = await fetch(`${example.baseUrl}/v1/whoami`);
        assert.strictEqual(response.status, 401);
        assert.strictEqual((await response.json()).code, 'MISSING_CREDENTIAL');
    });

    await t.test('REPLAY over the wire: the second use of one credential is refused', async () => {
        const captured = await credentialFor(example.baseUrl, wallet);
        const first = await fetch(`${example.baseUrl}/v1/whoami`, { headers: captured.headers });
        assert.strictEqual(first.status, 200);

        const replay = await fetch(`${example.baseUrl}/v1/whoami`, { headers: captured.headers });
        assert.strictEqual(replay.status, 401);
        assert.strictEqual((await replay.json()).code, 'NONCE_ALREADY_USED');
    });

    await t.test('a credential for one endpoint is refused at another', async () => {
        const captured = await credentialFor(example.baseUrl, wallet, { path: '/v1/whoami' });
        const response = await fetch(`${example.baseUrl}/v1/receipts/anything`, { headers: captured.headers });
        assert.strictEqual(response.status, 401);
        assert.strictEqual((await response.json()).code, 'NONCE_WRONG_REQUEST');
    });

    await t.test('a body swapped after signing is refused', async () => {
        // The credential is genuine and covers this method and path. Only the
        // bytes changed, which is the case a naive implementation waves through.
        const captured = await credentialFor(example.baseUrl, wallet, {
            method: 'POST', path: '/v1/summaries', body: { url: 'https://example.com/cheap.pdf' },
        });
        const response = await fetch(`${example.baseUrl}/v1/summaries`, {
            method: 'POST',
            headers: captured.headers,
            body: JSON.stringify({ url: 'https://example.com/something-else.pdf' }),
        });
        assert.strictEqual(response.status, 401);
        assert.strictEqual((await response.json()).code, 'NONCE_WRONG_REQUEST');
    });

    await t.test('an unpaid priced call answers 402 with everything needed to pay it', async () => {
        const result = await agent.request('POST', '/v1/summaries', { url: 'https://example.com/a.pdf' });
        assert.strictEqual(result.status, 402, 'the status code is the protocol');
        assert.strictEqual(result.body.code, 'PAYMENT_REQUIRED');
        assert.match(result.body.payment.network, /^solana:/);
        assert.strictEqual(result.body.payment.payer, wallet.address);
        assert.strictEqual(result.body.payment.amount, example.price);
        assert.match(result.body.payment.reference, /^[0-9a-f]{64}$/);
    });

    await t.test('paying and retrying delivers the work', async () => {
        const request = { url: 'https://example.com/quarterly.pdf' };
        const result = await agent.paidRequest('POST', '/v1/summaries', request, {
            pay: payment => example.chain.pay({
                reference: payment.reference,
                payTo: payment.payTo,
                payer: payment.payer,
                asset: payment.asset,
                amount: payment.amount,
            }),
        });
        assert.strictEqual(result.status, 200, JSON.stringify(result.body));
        assert.ok(result.body.summary.includes('quarterly.pdf'));
        assert.strictEqual(result.body.receipt.alreadySettled, false);
        assert.strictEqual(result.body.receipt.amountPaid, example.price);
    });

    await t.test('presenting the same payment again returns the same delivery, not a second one', async () => {
        const request = { url: 'https://example.com/again.pdf' };
        const paid = await agent.paidRequest('POST', '/v1/summaries', request, {
            pay: payment => example.chain.pay({
                reference: payment.reference,
                payTo: payment.payTo,
                payer: payment.payer,
                asset: payment.asset,
                amount: payment.amount,
            }),
        });
        assert.strictEqual(paid.status, 200);

        const repeat = await agent.request(
            'POST',
            `/v1/summaries?challenge=${paid.body.receipt.challengeId}`,
            request,
        );
        assert.strictEqual(repeat.status, 200);
        assert.strictEqual(repeat.body.repeated, true);
        assert.strictEqual(repeat.body.jobId, paid.body.jobId, 'one payment, one job');
        assert.strictEqual(repeat.body.receipt.settledAt, paid.body.receipt.settledAt);
    });

    await t.test('a payment for one request cannot be presented for another', async () => {
        const quoted = await agent.request('POST', '/v1/summaries', { url: 'https://example.com/cheap.pdf' });
        example.chain.pay({ ...quoted.body.payment });

        const swapped = await agent.request(
            'POST',
            `/v1/summaries?challenge=${quoted.body.challengeId}`,
            { url: 'https://example.com/expensive.pdf' },
        );
        assert.strictEqual(swapped.status, 409);
        assert.strictEqual(swapped.body.code, 'REQUEST_MISMATCH');
    });

    await t.test('an unpaid challenge presented as if paid is refused with 402, not delivered', async () => {
        const quoted = await agent.request('POST', '/v1/summaries', { url: 'https://example.com/unpaid.pdf' });
        const bluff = await agent.request(
            'POST',
            `/v1/summaries?challenge=${quoted.body.challengeId}`,
            { url: 'https://example.com/unpaid.pdf' },
        );
        assert.strictEqual(bluff.status, 402);
        assert.strictEqual(bluff.body.code, 'PAYMENT_UNVERIFIED');
        assert.match(bluff.body.error, /no-transfer-carrying-that-reference/);
    });

    await t.test("another agent cannot settle a challenge issued to this one", async () => {
        const quoted = await agent.request('POST', '/v1/summaries', { url: 'https://example.com/mine.pdf' });
        example.chain.pay({ ...quoted.body.payment });

        const stranger = localWallet();
        const strangerClient = new AgentClient({
            baseUrl: example.baseUrl, address: stranger.address, sign: stranger.sign,
        });
        const stolen = await strangerClient.request(
            'POST',
            `/v1/summaries?challenge=${quoted.body.challengeId}`,
            { url: 'https://example.com/mine.pdf' },
        );
        assert.strictEqual(stolen.status, 403);
        assert.strictEqual(stolen.body.code, 'CHALLENGE_NOT_YOURS');
    });
});
