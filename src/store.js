/**
 * The store contract, and the reference implementation of it.
 *
 * This library holds no database. It holds two kinds of record, and it needs
 * exactly one thing from whatever holds them for you: a COMPARE AND SET. Both
 * of the guarantees the protocol makes come from that one operation.
 *
 * ---------------------------------------------------------------------------
 * THE CONTRACT
 * ---------------------------------------------------------------------------
 *
 * A store is a plain object with these nine methods. Each may be synchronous
 * or return a promise; the library awaits all of them.
 *
 *   putNonce(record)                   -> void
 *       Store a new nonce record. MUST reject a nonce that already exists,
 *       by throwing. The library never overwrites a nonce, so a store that
 *       silently overwrites turns a collision into a spent challenge coming
 *       back to life.
 *
 *   getNonce(nonce)                    -> record | null
 *
 *   markNonceUsed(nonce, usedAt)       -> boolean
 *       ATOMIC. Set usedAt on the record if and only if usedAt is currently
 *       null, and answer true only for the caller that changed it. In SQL this
 *       is one statement:
 *           UPDATE nonces SET used_at = $2 WHERE nonce = $1 AND used_at IS NULL
 *       and the answer is "one row affected".
 *
 *       A read-then-write implementation passes every single-threaded test and
 *       fails in production, because two copies of the same captured signature
 *       arriving together both read null and both write. That is the replay this
 *       whole library exists to stop, so this is the method to get right.
 *
 *   purgeNonces(issuedBefore)          -> number removed
 *
 *   putPayment(record)                 -> void      (same duplicate rule)
 *   getPayment(id)                     -> record | null
 *
 *   markPaymentSettled(id, patch)      -> boolean
 *       ATOMIC, conditional on settledAt being null. Must not answer false
 *       until the winning write is visible to a following getPayment: the
 *       loser reads back the winner's receipt and returns it, so a store that
 *       reports the loss before the win is durable hands back a half-written
 *       row.
 *
 *   markPaymentClaimed(id, claimRef, claimedAt) -> boolean
 *       ATOMIC, conditional on settledAt being SET and claimedAt being null.
 *       This is what stops one payment backing two deliveries.
 *
 *   purgePayments(issuedBefore)        -> number removed
 *
 * `checkStoreContract` in ./storeContract.js exercises all of this against any
 * implementation, including the atomicity, so a store you write for Postgres or
 * Redis can be held to the same bar as the one below.
 */

/**
 * Thrown by putNonce and putPayment when the key already exists.
 *
 * A distinct class rather than a bare Error, so a caller can tell a genuine
 * collision apart from the store being down. They need different responses:
 * one is a retry, the other is an outage.
 */
export class DuplicateRecordError extends Error {
    constructor(message) {
        super(message);
        this.name = 'DuplicateRecordError';
        this.code = 'DUPLICATE_RECORD';
    }
}

/**
 * An in-memory store. Complete, correct, and not durable.
 *
 * Use it in tests, in examples, and in a single-process service that can afford
 * to lose in-flight challenges on restart. Losing them costs an agent one round
 * trip; it is never a correctness problem, because a lost challenge is refused
 * rather than assumed valid.
 *
 * Do NOT use it behind more than one process. Two processes have two Maps, so a
 * nonce spent in one is still unspent in the other, and the replay defence is
 * gone without a single test failing.
 */
export class MemoryStore {
    #nonces = new Map();

    #payments = new Map();

    /**
     * Every method below is synchronous on purpose.
     *
     * An async body with an await between the read and the write would put the
     * exact race back that the conditional write exists to close: the event loop
     * would interleave two callers between their read and their write and both
     * would win. The concurrency tests in test/auth.test.js and
     * test/payment.test.js are what catch that.
     */

    putNonce(record) {
        if (this.#nonces.has(record.nonce)) {
            throw new DuplicateRecordError(`nonce already stored: ${record.nonce}`);
        }
        this.#nonces.set(record.nonce, { ...record });
    }

    getNonce(nonce) {
        const found = this.#nonces.get(String(nonce));
        // A copy, not the stored object. Handing out the live record lets a
        // caller mutate usedAt or expiresAt in place and walk straight past
        // every check that reads them.
        return found ? { ...found } : null;
    }

    markNonceUsed(nonce, usedAt) {
        const found = this.#nonces.get(String(nonce));
        if (!found || found.usedAt !== null) return false;
        found.usedAt = usedAt;
        return true;
    }

    purgeNonces(issuedBefore) {
        let removed = 0;
        for (const [key, record] of this.#nonces) {
            if (record.issuedAt < issuedBefore) {
                this.#nonces.delete(key);
                removed += 1;
            }
        }
        return removed;
    }

    putPayment(record) {
        if (this.#payments.has(record.challengeId)) {
            throw new DuplicateRecordError(`payment challenge already stored: ${record.challengeId}`);
        }
        this.#payments.set(record.challengeId, { ...record });
    }

    getPayment(id) {
        const found = this.#payments.get(String(id));
        return found ? { ...found } : null;
    }

    markPaymentSettled(id, patch) {
        const found = this.#payments.get(String(id));
        if (!found || found.settledAt !== null) return false;
        Object.assign(found, patch);
        return true;
    }

    markPaymentClaimed(id, claimRef, claimedAt) {
        const found = this.#payments.get(String(id));
        // Both conditions in one place. Claiming an unsettled challenge would
        // hand out goods for a payment nobody has proven yet, and claiming a
        // claimed one is one payment backing two deliveries.
        if (!found || found.settledAt === null || found.claimedAt !== null) return false;
        found.claimedAt = claimedAt;
        found.claimRef = claimRef ?? null;
        return true;
    }

    purgePayments(issuedBefore) {
        let removed = 0;
        for (const [key, record] of this.#payments) {
            if (record.issuedAt < issuedBefore) {
                this.#payments.delete(key);
                removed += 1;
            }
        }
        return removed;
    }

    /** Record counts. For tests and for a health endpoint, not for logic. */
    get sizes() {
        return { nonces: this.#nonces.size, payments: this.#payments.size };
    }
}

/** The nine methods a store must have, in one place so validation cannot drift. */
export const STORE_METHODS = Object.freeze([
    'putNonce', 'getNonce', 'markNonceUsed', 'purgeNonces',
    'putPayment', 'getPayment', 'markPaymentSettled', 'markPaymentClaimed', 'purgePayments',
]);

/**
 * Refuse a store that is missing a method, at construction rather than at 3am.
 *
 * Without this the first sign of a half-implemented store is a TypeError inside
 * the verification path, which reads in the logs as an auth outage rather than
 * as the configuration mistake it is.
 */
export function assertStoreShape(store) {
    if (!store || typeof store !== 'object') {
        throw new TypeError('store is required: see the contract in src/store.js');
    }
    const missing = STORE_METHODS.filter(name => typeof store[name] !== 'function');
    if (missing.length > 0) {
        throw new TypeError(`store is missing required methods: ${missing.join(', ')}`);
    }
    return store;
}
