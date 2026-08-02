/**
 * The whole exchange, end to end, on one machine. `npm run example`.
 *
 * Starts the example server on an ephemeral port, drives it with the example
 * agent, and prints what happened at each step, including the refusals. The
 * refusals are the interesting part: a demo that only shows the happy path shows
 * nothing about whether the protocol works.
 */

import { AgentClient, localWallet } from './agent.js';
import { createServer } from './server.js';

const line = (label, value) => console.log(`  ${label.padEnd(26)} ${value}`);

async function main() {
    const { server, chain } = createServer();
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${server.address().port}`;

    const wallet = localWallet();
    const agent = new AgentClient({ baseUrl, address: wallet.address, sign: wallet.sign });

    console.log('\n1. The agent proves its wallet');
    line('wallet', wallet.address);
    const whoami = await agent.request('GET', '/v1/whoami');
    line('GET /v1/whoami', `${whoami.status} ${JSON.stringify(whoami.body)}`);

    console.log('\n2. A captured signature is replayed');
    // Reach past the client to reuse one credential twice, which is exactly what
    // anyone who observed the first request would be able to do.
    const captured = await captureCredential(baseUrl, wallet);
    line('first use', `${(await useCredential(baseUrl, captured)).status}`);
    const replay = await useCredential(baseUrl, captured);
    line('replayed', `${replay.status} ${replay.body?.code}`);

    console.log('\n3. An unspent signature, presented against a different endpoint');
    // A fresh credential, so this shows the request binding rather than the
    // replay refusal from step 2. It is signed, valid, unused, and for /v1/whoami.
    const forWhoami = await captureCredential(baseUrl, wallet);
    const elsewhere = await fetch(`${baseUrl}/v1/receipts/anything`, { headers: forWhoami.headers });
    line('GET /v1/receipts/...', `${elsewhere.status} ${(await elsewhere.json()).code}`);

    console.log('\n4. A priced call, unpaid');
    const request = { url: 'https://example.com/quarterly.pdf' };
    const unpaid = await agent.request('POST', '/v1/summaries', request);
    line('POST /v1/summaries', `${unpaid.status} ${unpaid.body.code}`);
    line('network', unpaid.body.payment.network);
    line('asset', unpaid.body.payment.asset);
    line('amount', unpaid.body.payment.amount);
    line('payTo', unpaid.body.payment.payTo);
    line('reference', unpaid.body.payment.reference);

    console.log('\n5. The agent pays and retries');
    let paidReference = null;
    const paid = await agent.paidRequest('POST', '/v1/summaries', request, {
        pay: (payment) => {
            paidReference = payment.reference;
            // Stand-in for a confirmed SPL transfer. See examples/fake-chain.js
            // for what a real verifier has to check instead.
            chain.pay({
                reference: payment.reference,
                payTo: payment.payTo,
                payer: payment.payer,
                asset: payment.asset,
                amount: payment.amount,
            });
        },
    });
    line('POST ...?challenge=', `${paid.status}`);
    line('delivered', paid.body.summary);
    line('paid', `${paid.body.receipt.amountPaid} (asked ${paid.body.receipt.amountRequired})`);

    console.log('\n6. The same payment presented again');
    const again = await agent.request('POST', `/v1/summaries?challenge=${paid.body.receipt.challengeId}`, request);
    line('second presentation', `${again.status} ${again.body.repeated ? 'the same delivery, not a second one' : JSON.stringify(again.body)}`);
    line('settled once at', paid.body.receipt.settledAt);

    console.log('\n7. A different request at the price that was quoted for another one');
    const quoted = await agent.request('POST', '/v1/summaries', { url: 'https://example.com/cheap.pdf' });
    chain.pay({ ...quoted.body.payment, payer: wallet.address });
    const swapped = await agent.request(
        'POST',
        `/v1/summaries?challenge=${quoted.body.challengeId}`,
        { url: 'https://example.com/expensive-to-produce.pdf' },
    );
    line('swapped payload', `${swapped.status} ${swapped.body.code}`);

    console.log(`\nOne payment, reference ${paidReference?.slice(0, 12)}..., credited exactly once.\n`);
    server.close();
}

/** Get a signed credential for GET /v1/whoami without spending it. */
async function captureCredential(baseUrl, wallet) {
    const response = await fetch(`${baseUrl}/v1/auth/challenge`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ wallet: wallet.address, method: 'GET', path: '/v1/whoami' }),
    });
    const challenge = await response.json();
    return {
        headers: {
            'x-agent-wallet': wallet.address,
            'x-agent-nonce': challenge.nonce,
            'x-agent-signature': wallet.sign(challenge.message),
        },
    };
}

async function useCredential(baseUrl, captured) {
    const response = await fetch(`${baseUrl}/v1/whoami`, { headers: captured.headers });
    return { status: response.status, body: await response.json().catch(() => null) };
}

main().catch((err) => {
    console.error(err);
    process.exitCode = 1;
});
