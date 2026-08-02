/**
 * A wallet signature bound to ONE request.
 *
 * The problem this solves: an agent with a wallet has no session. The obvious
 * substitute is a signature over some fixed string, and that is a permanent
 * bearer token. Whoever sees it once holds the identity forever, from any
 * address, against any endpoint.
 *
 * So the signed text is built by the SERVER from a single-use nonce with a short
 * expiry, plus the method, path and body hash of the one request it
 * authenticates. The client sends only a wallet, a nonce and a signature; the
 * message that gets verified is rebuilt here from the stored challenge. Nothing
 * an attacker chooses ends up in the signed bytes.
 */

import { randomBytes } from 'node:crypto';
import { assertStoreShape } from './store.js';
import { isSolanaAddress, verifySignature } from './ed25519.js';
import { positiveMs } from './ttl.js';
import {
    EMPTY_BODY_SHA256,
    messageForRecord,
    normaliseRequest,
    sha256Hex,
    validateDomain,
} from './message.js';

export { positiveMs };

/**
 * How long a challenge lives, in milliseconds.
 *
 * Short enough that a signature captured off a compromised client is worthless
 * by the time it is replayed, long enough that an agent on a slow link can sign
 * and send inside it. Two minutes is a starting point, not a law: shorten it if
 * your clients are close, lengthen it if they sign in a hardware module.
 */
export const DEFAULT_NONCE_TTL_MS = 120_000;

/**
 * How long a spent or expired challenge is kept before purge may remove it.
 *
 * Far longer than the TTL on purpose. A purge that can delete a record while a
 * request is still holding it turns a replay refusal into a "no such challenge",
 * and the two mean different things to whoever is reading the logs.
 */
export const DEFAULT_NONCE_RETENTION_MS = 24 * 60 * 60 * 1000;

/** A refusal, shaped the way every caller here expects one. */
const refuse = (code, error, status = 401) => ({ ok: false, code, error, status });

/**
 * Issue a challenge for ONE request.
 *
 * Creates no account and grants nothing. This endpoint is reachable by anyone
 * (it is what an agent calls BEFORE it can prove anything), so anything it
 * wrote about the caller would be a claim by a stranger. All it writes is a
 * random nonce and the shape of the request that nonce is good for.
 *
 * @param {object} p
 * @param {object} p.store        see the contract in ./store.js
 * @param {string} p.domain       identifies THIS deployment inside the signed bytes
 * @param {string} p.wallet       base58 Solana address the challenge is for
 * @param {string} p.method       the method of the request being authenticated
 * @param {string} p.path         the absolute request target, query string included
 * @param {string} [p.bodySha256] hex digest of the exact body bytes; empty body if absent
 * @param {number} [p.ttlMs]
 * @param {number} [p.now]        epoch ms, injectable so expiry is testable
 * @returns {Promise<object>}
 */
export async function issueAuthChallenge({
    store,
    domain,
    wallet,
    method,
    path,
    bodySha256,
    ttlMs,
    now = Date.now(),
}) {
    assertStoreShape(store);
    if (!validateDomain(domain)) {
        // A throw, not a refusal. A missing domain is the operator's mistake,
        // not the caller's, and answering 400 would hide a misconfigured service
        // behind what looks like a bad request from every client at once.
        throw new TypeError('domain is required and must be printable text, e.g. "api.example.com"');
    }
    if (!isSolanaAddress(wallet)) {
        return { ...refuse('BAD_WALLET', 'wallet must be a base58 Solana address.', 400) };
    }

    const request = normaliseRequest({ method, path, bodySha256 });
    if (!request.ok) return { ...request, status: 400 };

    // 32 bytes from the CSPRNG. The nonce is the only thing standing between a
    // captured signature and a replay, so it must be unguessable, not merely
    // unique: a counter or a timestamp lets an attacker prepare a signature for
    // a challenge that has not been issued yet.
    const nonce = randomBytes(32).toString('hex');
    const issuedAt = now;
    const expiresAt = now + positiveMs(ttlMs, DEFAULT_NONCE_TTL_MS);

    const record = {
        nonce,
        domain,
        wallet,
        method: request.method,
        path: request.path,
        bodySha256: request.bodySha256,
        // Epoch milliseconds, never Date objects. A Date that round-trips
        // through JSON comes back a string, and `'2026-08-02T...' <= Date.now()`
        // is false, so an expired challenge stored in Redis or Postgres would
        // read as still valid. A number survives every serialiser there is.
        issuedAt,
        expiresAt,
        usedAt: null,
    };
    await store.putNonce(record);

    return {
        ok: true,
        status: 200,
        nonce,
        issuedAt,
        expiresAt,
        // The exact bytes to sign, handed to the client. A client that rebuilds
        // this string itself is a second implementation of the one thing both
        // sides must agree on to the byte, and it will drift on the day a field
        // is added.
        message: messageForRecord(record),
    };
}

/**
 * Turn a presented signature into a proven wallet, or say exactly why not.
 *
 * ORDER MATTERS. The nonce is spent LAST, after the signature verifies.
 *
 *   Spending it first lets any stranger who can reach this endpoint burn a
 *   legitimate agent's challenge by presenting junk against it. The agent then
 *   has to fetch a fresh challenge for every request an attacker poisons, which
 *   is a denial of service that costs the attacker nothing.
 *
 *   Spending it last is still safe against replay, because the spend is a
 *   conditional write. Two concurrent presentations of one genuine signature
 *   both verify, and exactly one wins the write; the loser is refused as a
 *   replay. A read-then-write would let both through.
 *
 * @param {object} p
 * @param {object} p.store
 * @param {string} p.domain        must match the domain the challenge was issued under
 * @param {string} p.wallet
 * @param {string} p.nonce
 * @param {string} p.signature     base58 Ed25519
 * @param {string} p.method
 * @param {string} p.path          the absolute request target, query string included
 * @param {Buffer|Uint8Array|string} [p.body]  the EXACT bytes received
 * @param {string} [p.bodySha256]  a digest YOU computed over the bytes that
 *     arrived, for callers that hashed a stream rather than buffering it. It
 *     wins over `body`, so NEVER fill it from a header or any other field the
 *     client sent: a client that supplies the hash of its own body is a client
 *     that has just been handed the body binding, and every test here still
 *     passes while a signature obtained for one payload carries any other.
 * @param {number} [p.now]
 * @returns {Promise<{ok:true,wallet:string,nonce:string,challenge:object}|{ok:false,code:string,error:string,status:number}>}
 */
export async function verifyAuthChallenge({
    store,
    domain,
    wallet,
    nonce,
    signature,
    method,
    path,
    body,
    bodySha256,
    now = Date.now(),
}) {
    assertStoreShape(store);
    if (!validateDomain(domain)) {
        throw new TypeError('domain is required and must be printable text, e.g. "api.example.com"');
    }

    if (!wallet || !nonce || !signature) {
        return refuse('MISSING_CREDENTIAL', 'An agent request needs a wallet, a nonce and a signature.');
    }
    if (!isSolanaAddress(wallet)) {
        return refuse('BAD_WALLET', 'wallet must be a base58 Solana address.');
    }

    const record = await store.getNonce(String(nonce));
    if (!record) {
        return refuse('NONCE_NOT_FOUND', 'No such challenge. Request a fresh one.');
    }
    if (record.usedAt !== null && record.usedAt !== undefined) {
        return refuse('NONCE_ALREADY_USED', 'That challenge has already been used. Request a fresh one.');
    }
    if (Number(record.expiresAt) <= now) {
        return refuse('NONCE_EXPIRED', 'That challenge has expired. Request a fresh one.');
    }
    if (record.wallet !== wallet) {
        return refuse('NONCE_WRONG_WALLET', 'That challenge was issued to a different wallet.');
    }
    // Two services sharing one store is a supported deployment, and without this
    // line a challenge issued by the low-value one authenticates a request to the
    // high-value one. The domain is in the signed bytes as well, so this check
    // and the signature agree; it is here so the refusal names the real reason.
    if (record.domain !== domain) {
        return refuse('NONCE_WRONG_DOMAIN', 'That challenge was issued for a different service.');
    }

    // THE REQUEST BINDING. Without it, a signature obtained for a harmless read
    // is a signature for any write, because the bytes are identical.
    const presentedMethod = String(method ?? '').toUpperCase();
    const presentedPath = String(path ?? '');
    const presentedHash = bodySha256
        ? String(bodySha256).toLowerCase()
        : (body === undefined || body === null ? EMPTY_BODY_SHA256 : sha256Hex(body));

    if (record.method !== presentedMethod
        || record.path !== presentedPath
        || record.bodySha256 !== presentedHash) {
        return refuse('NONCE_WRONG_REQUEST',
            'That challenge was issued for a different request. A signature authenticates one method, '
            + 'one path and one body.');
    }

    if (!verifySignature({ address: wallet, message: messageForRecord(record), signature })) {
        return refuse('BAD_SIGNATURE', 'Signature does not verify for that wallet.');
    }

    const spent = await store.markNonceUsed(record.nonce, now);
    if (!spent) {
        // Reached only by the loser of a genuine race, or by a replay that
        // arrived while the first copy was still in flight. Both are the same
        // answer to the caller.
        return refuse('NONCE_ALREADY_USED', 'That challenge has already been used. Request a fresh one.');
    }

    return { ok: true, status: 200, wallet, nonce: record.nonce, challenge: { ...record, usedAt: now } };
}

/**
 * Delete challenges old enough that nobody can still be holding one.
 *
 * NOT called automatically. A library that quietly starts background work in
 * your process is a library you cannot reason about, and a fire-and-forget purge
 * inside a request handler is a swallowed error waiting to happen. Call this
 * from a cron, a timer you own, or a maintenance route.
 *
 * Without it the nonce table grows by one row per challenge, forever.
 */
export async function purgeAuthChallenges({ store, retentionMs, now = Date.now() }) {
    assertStoreShape(store);
    const cutoff = now - positiveMs(retentionMs, DEFAULT_NONCE_RETENTION_MS);
    return store.purgeNonces(cutoff);
}
