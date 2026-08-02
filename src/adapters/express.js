/**
 * The Express adapter. Optional, and about sixty lines of real work.
 *
 * It imports nothing from Express. Express middleware is a function of three
 * arguments, so an adapter for it is a function that returns one, and keeping
 * the dependency out means the core stays testable with two object literals.
 *
 * The whole reason this file exists rather than a paragraph in the README is
 * `req.rawBody`. The signature is bound to the EXACT bytes that arrived, and by
 * the time a handler sees `req.body` those bytes are gone: they have been parsed
 * into an object and re-serialising it gives different bytes. Getting that wrong
 * is the one integration mistake that silently removes the body binding.
 */

import { verifyAuthChallenge } from '../auth.js';

/** The three headers an agent presents. */
export const WALLET_HEADER = 'x-agent-wallet';
export const NONCE_HEADER = 'x-agent-nonce';
export const SIGNATURE_HEADER = 'x-agent-signature';

/**
 * Keep the exact request bytes for the signature check.
 *
 * Wire it as the `verify` hook of your body parser:
 *
 *     app.use(express.json({ verify: captureRawBody }));
 *
 * `verify` is the only place Express hands you the raw buffer. Anything later
 * has to re-serialise, and a re-serialised body is a different byte string
 * whenever the client used different spacing, different key order, or a unicode
 * escape, so the hash would never match for perfectly honest clients.
 */
export function captureRawBody(req, _res, buf) {
    req.rawBody = buf;
}

/** Does this request even claim to be an agent? */
export function hasAgentCredential(req) {
    return Boolean(req.headers?.[WALLET_HEADER] || req.headers?.[SIGNATURE_HEADER]);
}

/**
 * Middleware that proves the wallet signed THIS request.
 *
 * On success it sets `req.agent = { wallet, nonce }` and calls next. On failure
 * it answers with the status the core suggested and does not call next: a
 * middleware that refuses and continues is a middleware that does nothing.
 *
 * @param {object} p
 * @param {object} p.store
 * @param {string} p.domain
 * @param {Function} [p.onError]  ({req, res, result}) => void, to answer in your own error shape
 */
export function agentAuth({ store, domain, onError }) {
    return async function agentAuthMiddleware(req, res, next) {
        // A body we could not read must be a refusal, never a hash of nothing.
        // The verify hook only runs for content types the parser handles, so a
        // POST sent as application/octet-stream arrives with a Content-Length
        // and no rawBody. Treating that as an empty body would let a signature
        // obtained for an empty POST authorise a POST carrying anything at all.
        const declaredLength = Number(req.headers['content-length'] || 0);
        const chunked = String(req.headers['transfer-encoding'] || '').includes('chunked');
        if ((declaredLength > 0 || chunked) && req.rawBody === undefined) {
            return res.status(415).json({
                code: 'UNREADABLE_BODY',
                error: 'Send a JSON body, so the signature can be bound to its exact bytes.',
            });
        }

        let result;
        try {
            result = await verifyAuthChallenge({
                store,
                domain,
                wallet: req.headers[WALLET_HEADER],
                nonce: req.headers[NONCE_HEADER],
                signature: req.headers[SIGNATURE_HEADER],
                method: req.method,
                // originalUrl, never req.path. `req.path` drops the query string,
                // and a signature that does not cover ?role=admin does not cover
                // the request that was actually made.
                path: req.originalUrl ?? req.url,
                body: req.rawBody,
            });
        } catch (err) {
            // A store that is down is a 503, not a 401. Telling an agent its
            // credential is bad when the database is unreachable sends it into a
            // retry loop refreshing a nonce that was never the problem.
            result = {
                ok: false,
                status: 503,
                code: 'AUTH_UNAVAILABLE',
                error: 'Could not check the agent credential right now. Retry shortly.',
                cause: err,
            };
        }

        if (!result.ok) {
            if (onError) return onError({ req, res, result });
            return res.status(result.status || 401).json({ code: result.code, error: result.error });
        }

        req.agent = { wallet: result.wallet, nonce: result.nonce };
        return next();
    };
}

/**
 * Answer a request with a 402 challenge.
 *
 * The status code is the protocol. A service that returns the challenge inside a
 * 200 leaves every generic HTTP client, and every agent framework's retry logic,
 * with no way to tell "you must pay" from "here is your answer".
 */
export function sendPaymentRequired(res, challenge) {
    return res.status(402).json({ code: 'PAYMENT_REQUIRED', ...challenge });
}
