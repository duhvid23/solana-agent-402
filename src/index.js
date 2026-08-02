/**
 * solana-agent-402: request-bound wallet signatures and HTTP 402 payment
 * challenges for autonomous agents on Solana.
 *
 * Everything is a plain function taking an options object. Nothing here knows
 * about Express, about a database, or about what you are selling. If you want
 * the functions with the store and domain already attached, `createAgent402`
 * below binds them and changes nothing else.
 */

export {
    encodeBase58,
    decodeBase58,
    BASE58_ALPHABET,
} from './base58.js';

export {
    isSolanaAddress,
    publicKeyBytes,
    verifySignature,
} from './ed25519.js';

export {
    PROTOCOL,
    ALLOWED_METHODS,
    EMPTY_BODY_SHA256,
    sha256Hex,
    stableStringify,
    canonicalHash,
    buildAuthMessage,
    messageForRecord,
    normaliseRequest,
    validateDomain,
} from './message.js';

export {
    DEFAULT_NONCE_TTL_MS,
    DEFAULT_NONCE_RETENTION_MS,
    issueAuthChallenge,
    verifyAuthChallenge,
    purgeAuthChallenges,
    positiveMs,
} from './auth.js';

export {
    DEFAULT_QUOTE_TTL_MS,
    DEFAULT_QUOTE_RETENTION_MS,
    PAYMENT_SCHEME,
    issuePaymentChallenge,
    settlePayment,
    claimSettlement,
    readReceipt,
    purgePaymentChallenges,
} from './payment.js';

export {
    normaliseAmount,
    compareDecimal,
    isPositiveAmount,
} from './decimal.js';

export {
    MemoryStore,
    DuplicateRecordError,
    STORE_METHODS,
    assertStoreShape,
} from './store.js';

export { checkStoreContract } from './storeContract.js';

import { assertStoreShape } from './store.js';
import { validateDomain } from './message.js';
import {
    issueAuthChallenge,
    verifyAuthChallenge,
    purgeAuthChallenges,
} from './auth.js';
import {
    issuePaymentChallenge,
    settlePayment,
    claimSettlement,
    readReceipt,
    purgePaymentChallenges,
} from './payment.js';

/**
 * Bind a store, a domain and the defaults you never want to retype.
 *
 * The store and the domain are checked HERE, at startup, rather than on the
 * first request. A service that boots fine and then refuses every agent at
 * 4pm because `domain` was undefined is a service nobody debugs quickly.
 *
 * Per-call options win for everything that varies per call, so one deployment
 * can quote on more than one network or use a different verifier for one
 * endpoint. They do NOT win for the store or the domain, and that is a security
 * boundary rather than a style choice.
 *
 *   Those two are the identity of the deployment, and an integrator who writes
 *   `agent.verifyAuthChallenge({ ...req.body })` or spreads any other
 *   caller-shaped object into one of these calls would otherwise be handing the
 *   caller a `domain` field. A caller that picks the domain picks it at issue
 *   time as well, so the record agrees, the signature agrees, and the check that
 *   stops one service's challenge authenticating another quietly does nothing.
 *   Pinned last, that mistake is impossible instead of merely undocumented.
 *
 *   `store` is pinned for the same reason one level up: a caller that supplies a
 *   store supplies the nonce table, and a nonce table an attacker controls is
 *   one where every challenge is fresh and unspent.
 *
 * @param {object} defaults
 * @param {object} defaults.store
 * @param {string} defaults.domain
 * @param {number} [defaults.nonceTtlMs]
 * @param {number} [defaults.quoteTtlMs]
 * @param {string} [defaults.network]        CAIP-2 default for payment challenges
 * @param {string} [defaults.asset]          default mint
 * @param {string} [defaults.payTo]          default destination
 * @param {Function} [defaults.verifyPayment]
 */
export function createAgent402(defaults) {
    const { store, domain } = defaults ?? {};
    assertStoreShape(store);
    if (!validateDomain(domain)) {
        throw new TypeError('domain is required and must be printable text, e.g. "api.example.com"');
    }

    const base = { store, domain };

    return {
        store,
        domain,

        // In every call below, `...base` is spread AFTER `...options`. That is
        // the pin: whatever the caller passes, the store and the domain are the
        // ones this instance was built with.
        issueAuthChallenge: (options = {}) => issueAuthChallenge({
            ttlMs: defaults.nonceTtlMs,
            ...options,
            ...base,
        }),

        verifyAuthChallenge: (options = {}) => verifyAuthChallenge({ ...options, ...base }),

        purgeAuthChallenges: (options = {}) => purgeAuthChallenges({
            retentionMs: defaults.nonceRetentionMs,
            ...options,
            store,
        }),

        issuePaymentChallenge: (options = {}) => issuePaymentChallenge({
            network: defaults.network,
            asset: defaults.asset,
            payTo: defaults.payTo,
            ttlMs: defaults.quoteTtlMs,
            ...options,
            store,
        }),

        settlePayment: (options = {}) => settlePayment({
            verifyPayment: defaults.verifyPayment,
            ...options,
            store,
        }),

        claimSettlement: (options = {}) => claimSettlement({ ...options, store }),

        readReceipt: (options = {}) => readReceipt({ ...options, store }),

        purgePaymentChallenges: (options = {}) => purgePaymentChallenges({
            retentionMs: defaults.quoteRetentionMs,
            ...options,
            store,
        }),
    };
}
