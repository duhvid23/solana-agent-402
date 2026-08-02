/**
 * A priced API, in node:http, with no framework and no database.
 *
 * Four endpoints:
 *
 *   POST /v1/auth/challenge   unauthenticated, hands out the bytes to sign
 *   GET  /v1/whoami           proves the signature works before money is involved
 *   POST /v1/summaries        priced: answers 402, then delivers once paid
 *   GET  /v1/receipts/<id>    read a receipt back
 *
 * The store is in memory and the chain is a stand-in, so this is a demonstration
 * of the protocol rather than a service. What is real is every call into the
 * library, and the order they happen in.
 */

import { createServer as createHttpServer } from 'node:http';
import { randomUUID } from 'node:crypto';

import { MemoryStore, createAgent402, encodeBase58 } from '../src/index.js';
import { FakeChain } from './fake-chain.js';

/** What this service charges, and where it wants to be paid. */
const PRICE = '2.50';

/** USDC on Solana mainnet. A real mint address, used here only as a label. */
const ASSET = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

/** CAIP-2 for Solana mainnet. */
const NETWORK = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';

/**
 * A destination that is definitely not anybody's account.
 *
 * Built from fixed bytes rather than typed out, so it is guaranteed to be a
 * well-formed 32-byte address. An example that ships a plausible-looking real
 * address is an example somebody eventually pays.
 */
const TREASURY = encodeBase58(Buffer.alloc(32, 7));

export function createServer({ domain = 'summaries.example', price = PRICE, payTo = TREASURY } = {}) {
    const store = new MemoryStore();
    const chain = new FakeChain();

    // Bind the store, the domain and the payment defaults once. Everything below
    // is the same plain function with fewer arguments to get wrong.
    const agent = createAgent402({
        store,
        domain,
        network: NETWORK,
        asset: ASSET,
        payTo,
        verifyPayment: chain.verifyPayment,
    });

    /** Work already delivered, so a retry is answered rather than refused. */
    const deliveries = new Map();

    const server = createHttpServer(async (req, res) => {
        const json = (status, payload) => {
            res.writeHead(status, { 'content-type': 'application/json' });
            res.end(JSON.stringify(payload));
        };

        // The EXACT bytes that arrived, not a parsed object re-serialised. The
        // signature is over what was sent, and JSON.stringify of a parsed body
        // produces different bytes whenever the client used different spacing or
        // key order, so honest clients would be refused.
        const rawBody = await readBody(req);
        const url = new URL(req.url, 'http://localhost');

        try {
            if (req.method === 'POST' && url.pathname === '/v1/auth/challenge') {
                const asked = safeJson(rawBody);
                const challenge = await agent.issueAuthChallenge({
                    wallet: asked?.wallet,
                    method: asked?.method,
                    path: asked?.path,
                    bodySha256: asked?.bodySha256,
                });
                return json(challenge.status, challenge.ok
                    ? { nonce: challenge.nonce, message: challenge.message, expiresAt: challenge.expiresAt }
                    : { code: challenge.code, error: challenge.error });
            }

            // Everything below needs a proven wallet.
            const auth = await agent.verifyAuthChallenge({
                wallet: req.headers['x-agent-wallet'],
                nonce: req.headers['x-agent-nonce'],
                signature: req.headers['x-agent-signature'],
                method: req.method,
                // req.url, the FULL target including the query string. The
                // challenge id travels in the query on the retry, and binding
                // only the pathname would leave it unauthenticated.
                path: req.url,
                body: rawBody,
            });
            if (!auth.ok) return json(auth.status, { code: auth.code, error: auth.error });

            if (req.method === 'GET' && url.pathname === '/v1/whoami') {
                return json(200, { wallet: auth.wallet });
            }

            if (req.method === 'GET' && url.pathname.startsWith('/v1/receipts/')) {
                const receipt = await agent.readReceipt({ challengeId: url.pathname.split('/').pop() });
                return receipt
                    ? json(200, receipt)
                    : json(404, { code: 'NOT_FOUND', error: 'No such receipt.' });
            }

            if (req.method === 'POST' && url.pathname === '/v1/summaries') {
                return await handlePricedCall({ auth, url, rawBody, json });
            }

            return json(404, { code: 'NOT_FOUND', error: 'No such endpoint.' });
        } catch (err) {
            // A 500 that leaks a stack trace tells an attacker about your stack;
            // a 500 that logs nothing tells you nothing. Both, in the right
            // directions.
            console.error('[example] unhandled:', err);
            return json(500, { code: 'INTERNAL', error: 'Something went wrong.' });
        }
    });

    /** The priced endpoint: 402 first, delivery second. */
    async function handlePricedCall({ auth, url, rawBody, json }) {
        const request = safeJson(rawBody);
        if (!request || typeof request.url !== 'string') {
            return json(400, { code: 'BAD_REQUEST', error: 'Send { "url": "..." }.' });
        }

        const challengeId = url.searchParams.get('challenge');
        if (!challengeId) {
            const quoted = await agent.issuePaymentChallenge({
                payer: auth.wallet,
                amount: price,
                // The payload is what the quote is bound to. The challenge id is
                // deliberately NOT part of it: it travels in the query string, so
                // the body on the retry is byte-identical to the body that was
                // quoted, and the id is still inside the signed request path.
                request,
            });
            return json(402, { code: 'PAYMENT_REQUIRED', ...quoted.challenge });
        }

        const settled = await agent.settlePayment({ payer: auth.wallet, challengeId, request });
        if (!settled.ok) return json(settled.status, { code: settled.code, error: settled.error });

        // CLAIM BEFORE DELIVERING. A settled challenge that two requests both act
        // on is one payment backing two deliveries. If the claim is lost the work
        // was already done, so answer with it: the agent is retrying, not
        // cheating, and refusing a retry is how a paying customer loses both the
        // money and the answer.
        const jobId = randomUUID();
        const claim = await agent.claimSettlement({ challengeId, claimRef: jobId });
        if (!claim.ok) {
            const existing = deliveries.get(claim.claimRef);
            if (existing) return json(200, { ...existing, repeated: true });
            return json(409, { code: 'ALREADY_CLAIMED', error: 'That payment has already been used.' });
        }

        const delivery = {
            jobId,
            summary: `A summary of ${request.url}, delivered because ${settled.receipt.amountPaid} was paid.`,
            receipt: settled.receipt,
        };
        deliveries.set(jobId, delivery);
        return json(200, delivery);
    }

    return { server, store, chain, network: NETWORK, asset: ASSET, payTo, price, domain };
}

/** Read the whole body as bytes, or undefined when there was none. */
function readBody(req) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        req.on('data', c => chunks.push(c));
        req.on('error', reject);
        req.on('end', () => resolve(chunks.length === 0 ? undefined : Buffer.concat(chunks)));
    });
}

/** Parse, or null. A body that is not JSON is a bad request, never a crash. */
function safeJson(raw) {
    if (raw === undefined) return null;
    try {
        return JSON.parse(raw.toString('utf8'));
    } catch {
        return null;
    }
}
