/**
 * The HTTP 402 challenge, and the proof that answers it.
 *
 * An agent asks for something priced. It is told PAYMENT REQUIRED along with the
 * chain, the asset, the exact amount, the destination and a reference minted for
 * this challenge and no other. It pays from its own wallet, and comes back with
 * the challenge id and the same request.
 *
 * This module owns both halves of that exchange and NOTHING else. It does not
 * read the chain: `verifyPayment` is a function you pass in, because the only
 * honest way to prove a Solana payment is to ask a node you trust, and a library
 * that quietly picked an RPC for you would be choosing who to trust on your
 * behalf. It also does not deliver whatever was paid for. `claimSettlement` is
 * the mutex that lets your code turn one receipt into exactly one delivery.
 *
 * ---------------------------------------------------------------------------
 * THE TWO FAILURES THIS IS SHAPED AGAINST
 * ---------------------------------------------------------------------------
 *
 * ACCEPTING A PAYMENT THAT DID NOT LAND, or that landed somewhere else. The
 * destination and the reference are chosen by the SERVER and stored before any
 * money moves. The verifier is asked about those, never about anything the
 * caller sent, so an agent cannot point at somebody else's payment, or at one of
 * its own from a cheaper quote.
 *
 * CREDITING ONE PAYMENT TWICE. `settledAt` is written by a conditional update.
 * Two concurrent presentations of one genuine payment both verify, exactly one
 * writes, and the loser reads back the winner's receipt: same answer, one
 * credit. `claimedAt` is the same mutex one level up, so one settled challenge
 * can back one delivery.
 */

import { randomBytes } from 'node:crypto';
import { assertStoreShape } from './store.js';
import { isSolanaAddress } from './ed25519.js';
import { canonicalHash } from './message.js';
import { positiveMs } from './ttl.js';
import { compareDecimal, isPositiveAmount, normaliseAmount } from './decimal.js';

/**
 * How long a quote stands.
 *
 * Long enough for an agent to build, sign and confirm a Solana transaction on a
 * slow link; short enough that a price is not honoured after the thing behind it
 * has moved. A quote that never expired would be a standing offer at last
 * month's numbers.
 */
export const DEFAULT_QUOTE_TTL_MS = 900_000;

/** How long a spent quote is kept before purge may take it. */
export const DEFAULT_QUOTE_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

/**
 * The scheme name an agent sees, so a client can dispatch on it.
 *
 * This is this library's own name, not a registered one. It is NOT Coinbase's
 * x402 `exact` scheme and the wire format is not theirs; a client that assumes
 * otherwise will parse the wrong fields, so the name says which protocol it is
 * looking at.
 */
export const PAYMENT_SCHEME = 'solana-agent-402/transfer';

/** CAIP-2 for Solana: the literal "solana:" plus a 32-character genesis hash prefix. */
const CAIP2_SOLANA = /^solana:[1-9A-HJ-NP-Za-km-z]{32}$/;

const refuse = (code, error, status = 400) => ({ ok: false, code, error, status });

/**
 * Has this challenge been credited?
 *
 * `undefined` counts as NOT settled, and the distinction is not academic. A
 * document store that drops null fields hands back a fresh record with no
 * `settledAt` at all, and `undefined !== null` would read that as settled: the
 * agent's real payment would never be verified, and the receipt built from it
 * would throw on `new Date(undefined)`. The store contract requires null and
 * `checkStoreContract` says so, but a library that turns a store's shortcut into
 * an exception inside the settlement path is one nobody can debug from the logs.
 */
const isSettled = record => record.settledAt !== null && record.settledAt !== undefined;

/**
 * Fingerprint a request payload, or say why it could not be.
 *
 * `canonicalHash` throws on a payload nested past its depth limit, which is what
 * a circular reference or a hostile 100000-deep body looks like, and on a value
 * with no canonical form. A throw here would be an unhandled 500 that any caller
 * could trigger at will, so it becomes a plain refusal instead.
 */
function fingerprint(request) {
    try {
        return { ok: true, hash: canonicalHash(request ?? null) };
    } catch (err) {
        return {
            ok: false,
            ...refuse('BAD_REQUEST_SHAPE', `That request payload cannot be fingerprinted: ${err.message}`, 400),
        };
    }
}

/**
 * Price something and issue the 402 challenge for it.
 *
 * Writes the row BEFORE any money moves, which is the whole point: the amount an
 * agent is asked for and the amount its payment is checked against are read from
 * the same record, so a price change between the two cannot move the goalposts
 * under a payment that is already in flight.
 *
 * This function does not price anything. You pass the amount in, from whatever
 * already decides what your service costs. A second opinion about price living
 * inside an auth library is how two parts of one system come to disagree about
 * what a thing costs.
 *
 * @param {object} p
 * @param {object} p.store
 * @param {string} p.payer    the wallet that must pay, normally the wallet just proven by verifyAuthChallenge
 * @param {string} p.amount   decimal string in whole units of the asset, e.g. "12.50"
 * @param {string} p.asset    base58 mint address
 * @param {string} p.network  CAIP-2 chain id, e.g. solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp
 * @param {string} p.payTo    base58 destination the SERVER chose
 * @param {object} [p.request] the request payload this quote is for; fingerprinted, not stored
 * @param {object} [p.metadata] opaque, stored and echoed back in the receipt
 * @param {number} [p.ttlMs]
 * @param {number} [p.now]
 */
export async function issuePaymentChallenge({
    store,
    payer,
    amount,
    asset,
    network,
    payTo,
    request,
    metadata = null,
    ttlMs,
    now = Date.now(),
}) {
    assertStoreShape(store);

    if (!isSolanaAddress(payer)) return refuse('BAD_PAYER', 'payer must be a base58 Solana address.');
    if (!isSolanaAddress(payTo)) return refuse('BAD_DESTINATION', 'payTo must be a base58 Solana address.');
    if (!isSolanaAddress(asset)) return refuse('BAD_ASSET', 'asset must be a base58 mint address.');
    // CAIP-2 rather than "devnet" or "mainnet". A signer cannot act on a friendly
    // name, and the value it fills in for itself when a name means nothing to it
    // is mainnet, which is where the real money is.
    if (typeof network !== 'string' || !CAIP2_SOLANA.test(network)) {
        return refuse('BAD_NETWORK',
            'network must be a CAIP-2 Solana chain id, e.g. solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp.');
    }

    const quoted = normaliseAmount(amount);
    if (quoted === null || !isPositiveAmount(quoted)) {
        return refuse('BAD_AMOUNT', 'amount must be a positive decimal string in whole units, e.g. "12.50".');
    }

    const fingerprinted = fingerprint(request);
    if (!fingerprinted.ok) return fingerprinted;

    // 32 random bytes chosen HERE. A reference the caller supplied could be the
    // reference of a payment it made last week for something cheaper, and that
    // payment would then answer this challenge.
    const reference = randomBytes(32).toString('hex');
    const challengeId = randomBytes(16).toString('hex');
    const expiresAt = now + positiveMs(ttlMs, DEFAULT_QUOTE_TTL_MS);

    const record = {
        challengeId,
        payer,
        amount: quoted,
        asset,
        network,
        payTo,
        reference,
        // The request is fingerprinted, never stored. A quote is issued before
        // anything exists to attach it to, so a plaintext copy of the payload
        // would put whatever it contains, addresses, names, prompts, into a
        // table that has no reason to hold any of it. The agent resends the
        // payload when it presents payment and the hashes are compared.
        requestSha256: fingerprinted.hash,
        metadata,
        issuedAt: now,
        expiresAt,
        settledAt: null,
        paidAmount: null,
        paidAsset: null,
        txSignature: null,
        claimedAt: null,
        claimRef: null,
    };
    await store.putPayment(record);

    return {
        ok: true,
        status: 402,
        challenge: {
            challengeId,
            expiresAt: new Date(expiresAt).toISOString(),
            payment: {
                scheme: PAYMENT_SCHEME,
                network,
                asset,
                // A decimal string in whole units, and no base-unit figure beside
                // it. Base units need the mint's decimals and the mint account is
                // the authority on those; an SPL client reads the mint anyway to
                // build the transfer, so a second answer here could only ever be
                // the wrong one.
                amount: quoted,
                payTo,
                payer,
                // Put this on the transaction so the payment can be matched to
                // this challenge and to no other. On Solana the usual place is an
                // extra read-only account key on the transfer instruction, the
                // Solana Pay reference convention, or a memo. This library does
                // not enforce where: your verifyPayment is what looks for it.
                reference,
            },
            retry: {
                note: 'Resend the same request with this challengeId. The quote is bound to the '
                    + 'request payload, so a different payload is refused rather than charged at this price.',
                challengeId,
            },
        },
    };
}

/** The receipt shape, built from a record in one place so two callers cannot see two shapes. */
function receiptFor(record, { alreadySettled }) {
    return {
        challengeId: record.challengeId,
        payer: record.payer,
        network: record.network,
        asset: record.asset,
        payTo: record.payTo,
        reference: record.reference,
        // What the server ASKED for and what the verifier PROVED. Both, because
        // your code has to persist the proven figure and has to be able to
        // explain a gap between them.
        amountRequired: record.amount,
        amountPaid: record.paidAmount,
        assetPaid: record.paidAsset,
        txSignature: record.txSignature,
        metadata: record.metadata,
        // Formatted only from a number. `new Date(undefined).toISOString()`
        // throws, so a store that hands back anything else would turn reading a
        // receipt into an exception rather than into a receipt.
        settledAt: typeof record.settledAt === 'number' ? new Date(record.settledAt).toISOString() : null,
        alreadySettled,
        claimRef: record.claimRef ?? null,
    };
}

/**
 * Prove the agent paid the challenge it was issued, and record it once.
 *
 * ORDER OF CHECKS. Everything decidable from our own record is decided before
 * `verifyPayment` is called: an agent presenting somebody else's challenge, or a
 * different request, is refused without costing a network round trip and without
 * any chance of a partial write.
 *
 * @param {object}   p
 * @param {object}   p.store
 * @param {string}   p.payer          the wallet just proven by verifyAuthChallenge
 * @param {string}   p.challengeId
 * @param {object}   [p.request]      the request payload, resent, for the binding
 * @param {Function} p.verifyPayment  async ({network, asset, amount, payTo, payer, reference, challengeId})
 *                                    -> {ok:true, amount?, asset?, txSignature?} | {ok:false, reason}
 * @param {number}   [p.now]
 */
export async function settlePayment({
    store,
    payer,
    challengeId,
    request,
    verifyPayment,
    now = Date.now(),
}) {
    assertStoreShape(store);
    if (typeof verifyPayment !== 'function') {
        // A throw, not a refusal. There is no safe default here: a library that
        // shipped one would be a library that says "paid" without asking anybody.
        throw new TypeError('verifyPayment is required: this library never reads the chain for you');
    }
    if (!challengeId) return refuse('NO_CHALLENGE', 'Send the challengeId from the 402 response.');

    const record = await store.getPayment(String(challengeId));
    if (!record) return refuse('CHALLENGE_NOT_FOUND', 'No such payment challenge. Ask for a fresh one.', 404);

    // A challenge belongs to the wallet it was issued to. The id is 16 random
    // bytes and unguessable, so this is not the primary defence; it is the one
    // that still holds the day an id ends up in a log somebody pastes somewhere.
    if (record.payer !== payer) {
        return refuse('CHALLENGE_NOT_YOURS', 'That payment challenge was issued to a different wallet.', 403);
    }

    // THE BINDING TO ONE REQUEST, and it is checked BEFORE the already-settled
    // shortcut below, not after.
    //
    // After would be a hole. A caller that paid for request A could present the
    // same challenge with request B, get back an ok receipt, and a server that
    // trusts that ok would then do the work for B at A's price. Checking here
    // means a settled challenge only ever answers for the request it was quoted
    // for. Without it, a quote for a cheap request is a quote for an expensive
    // one: the challenge id is the same either way.
    const fingerprinted = fingerprint(request);
    if (!fingerprinted.ok) return fingerprinted;
    if (fingerprinted.hash !== record.requestSha256) {
        return refuse('REQUEST_MISMATCH',
            'The request you are presenting is not the request this price was quoted for. '
            + 'Resend it exactly as it was quoted.', 409);
    }

    // Settled already: hand back the SAME receipt without asking the verifier
    // again. This is what makes the exchange safe to retry, and it is why a lost
    // response or a duplicated request cannot credit a payment twice.
    //
    // Above the expiry check on purpose: a payment that settled and then sat
    // past the quote's expiry is still a payment, and refusing to acknowledge it
    // would make a slow retry look like a failed one.
    if (isSettled(record)) {
        return { ok: true, status: 200, receipt: receiptFor(record, { alreadySettled: true }) };
    }

    if (Number(record.expiresAt) <= now) {
        // Says plainly that the money is not gone. An agent told only "expired"
        // would reasonably assume it had paid for nothing, and the difference
        // between a refund case and a write-off is whether anyone goes looking.
        return refuse('CHALLENGE_EXPIRED',
            'That quote expired before it was paid. Ask for a fresh one. If you already sent the '
            + 'payment it was not consumed by this challenge, so it is still wherever you sent it.', 410);
    }

    // ---- THE VERIFIER DECIDES, NOT US ----------------------------------
    //
    // Every argument comes from the RECORD. Passing anything the caller sent
    // would let an agent tell the verifier which payment to look at, which is
    // the entire attack.
    const proof = await Promise.resolve()
        .then(() => verifyPayment({
            network: record.network,
            asset: record.asset,
            amount: record.amount,
            payTo: record.payTo,
            payer: record.payer,
            reference: record.reference,
            challengeId: record.challengeId,
        }))
        .catch(err => ({ ok: false, reason: `verifier-threw: ${err?.message || 'unknown'}` }));

    if (!proof || proof.ok !== true) {
        return refuse('PAYMENT_UNVERIFIED',
            `The payment could not be proven (${proof?.reason || 'no reason given'}). Nothing was credited.`, 402);
    }

    // If the verifier reports an amount, hold it to the quote here as well. A
    // verifier that forgets this check is the likeliest bug in anyone's
    // integration, and a short payment accepted once is a short payment accepted
    // forever.
    if (proof.amount !== undefined && proof.amount !== null) {
        const paid = normaliseAmount(proof.amount);
        if (paid === null) {
            return refuse('PAYMENT_UNVERIFIED',
                'The verifier reported an amount that is not a decimal figure. Nothing was credited.', 402);
        }
        if (compareDecimal(paid, record.amount) < 0) {
            return refuse('UNDERPAID',
                `The payment of ${paid} does not cover the quoted ${record.amount}. Nothing was credited.`, 402);
        }
    }

    // ---- THE CREDIT, WRITTEN ONCE --------------------------------------
    const patch = {
        settledAt: now,
        paidAmount: proof.amount === undefined || proof.amount === null ? record.amount : normaliseAmount(proof.amount),
        paidAsset: proof.asset ?? record.asset,
        txSignature: proof.txSignature ?? null,
    };
    const won = await store.markPaymentSettled(record.challengeId, patch);

    // Read back rather than trusting the local copy. The loser of a race must
    // report the WINNER's receipt: same settledAt, same transaction, same
    // answer, so a retry cannot be told a different story than the request it is
    // retrying.
    const settled = await store.getPayment(record.challengeId);
    return { ok: true, status: 200, receipt: receiptFor(settled ?? { ...record, ...patch }, { alreadySettled: !won }) };
}

/**
 * Claim a settled challenge for exactly one delivery.
 *
 * Call this BEFORE you hand over whatever was paid for, and abandon the delivery
 * if it answers false. A settled challenge that two requests both act on is one
 * payment backing two deliveries, which is the second of the two failures this
 * module exists to prevent.
 *
 * The refusal names WHICH claim won, so a repeated request can be answered with
 * the thing that already exists rather than with an error. Making the caller
 * query the store to find that out is how a mutex and its reader come to
 * disagree.
 */
export async function claimSettlement({ store, challengeId, claimRef, now = Date.now() }) {
    assertStoreShape(store);
    const id = String(challengeId ?? '');
    const won = await store.markPaymentClaimed(id, claimRef ?? null, now);
    if (won) return { ok: true, claimRef: claimRef ?? null };

    const record = await store.getPayment(id);
    if (!record) return { ok: false, reason: 'no-such-challenge' };
    if (!isSettled(record)) return { ok: false, reason: 'not-settled' };
    return { ok: false, reason: 'already-claimed', claimRef: record.claimRef ?? null };
}

/** Read a receipt without settling anything. Null if there is no such challenge. */
export async function readReceipt({ store, challengeId }) {
    assertStoreShape(store);
    const record = await store.getPayment(String(challengeId ?? ''));
    if (!record) return null;
    return receiptFor(record, { alreadySettled: isSettled(record) });
}

/**
 * Delete quotes old enough that nobody can still be holding one.
 *
 * Not called automatically, for the same reason purgeAuthChallenges is not: see
 * the comment there. Retention here is much longer than for nonces, because a
 * settled quote is a payment record and somebody will eventually ask about it.
 */
export async function purgePaymentChallenges({ store, retentionMs, now = Date.now() }) {
    assertStoreShape(store);
    return store.purgePayments(now - positiveMs(retentionMs, DEFAULT_QUOTE_RETENTION_MS));
}
