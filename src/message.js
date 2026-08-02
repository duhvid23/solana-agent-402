/**
 * The exact bytes an agent signs, and the canonical form of a request.
 *
 * Everything in the signed message is chosen by the SERVER. The client supplies
 * a wallet, a nonce and a signature; it never supplies the text that is
 * verified, because the text is rebuilt here from the stored challenge. There
 * is therefore nothing in the signed bytes an attacker gets to pick.
 */

import { createHash } from 'node:crypto';

/**
 * The first line of every signed message.
 *
 * Domain separation against OTHER protocols. An agent's wallet also signs
 * transactions, sign-in-with-Solana messages and whatever else its operator
 * wired up. None of those messages begin with this line, so none of them can be
 * presented here, and nothing signed here can be presented to them.
 */
export const PROTOCOL = 'solana-agent-402/v1';

/**
 * Methods a challenge may be issued for.
 *
 * An allowlist rather than a format check. A method the server will never route
 * is a method nobody needs a signature for, and accepting arbitrary strings
 * here puts caller-controlled text into the signed message for no gain.
 */
export const ALLOWED_METHODS = Object.freeze(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']);

/** Hex SHA-256 of exact bytes. A missing body hashes as the empty body. */
export function sha256Hex(input) {
    const bytes = input == null
        ? Buffer.alloc(0)
        : (typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(input));
    return createHash('sha256').update(bytes).digest('hex');
}

/** The hash of a request that carried no body at all. */
export const EMPTY_BODY_SHA256 = sha256Hex('');

/**
 * How deep a payload may nest before it is refused.
 *
 * This function recurses, and `JSON.parse` does not: V8 will happily hand you a
 * 100000-deep object that then blows the stack here. That is a crash any caller
 * could trigger with one request, so depth is a refusal rather than a
 * RangeError. It also terminates a circular reference, which would otherwise
 * recurse forever.
 *
 * Sixty-four is far past anything a real payload reaches and far short of the
 * stack.
 */
export const MAX_CANONICAL_DEPTH = 64;

/**
 * JSON with object keys in a fixed order, so two encodings of the same value
 * hash the same.
 *
 * Key order in JSON is whatever the agent's serialiser produced. Hashing that
 * directly would refuse an honest retry from a client whose language sorts
 * struct fields differently, and clients pushed into resending raw bytes to work
 * around it end up with a worse contract than the one they started with.
 *
 * Dates are handled explicitly. Falling through to the object branch would
 * serialise every Date as `{}`, so two different timestamps would hash
 * identically and a request could be altered without changing its fingerprint.
 */
export function stableStringify(value, depth = 0) {
    if (depth > MAX_CANONICAL_DEPTH) {
        throw new RangeError(`payload nests deeper than ${MAX_CANONICAL_DEPTH} levels`);
    }
    if (value === undefined) return 'null';
    if (value === null || typeof value !== 'object') {
        // BigInt has no JSON representation and JSON.stringify throws on it. A
        // throw here would turn a caller's unusual but honest payload into a
        // 500, so it is encoded as its decimal string instead.
        if (typeof value === 'bigint') return JSON.stringify(value.toString());
        // A function or a symbol has no JSON representation either, but
        // JSON.stringify answers with the VALUE undefined rather than throwing,
        // which would land in the template below as the four letters "undef" and
        // "ined". Every payload carrying a function at the same key would then
        // fingerprint identically, so a quote for one could be settled with
        // another. Nothing that arrives as JSON can be either of these, so
        // refusing costs an honest caller nothing and closes the collision.
        if (typeof value === 'function' || typeof value === 'symbol') {
            throw new TypeError(`a ${typeof value} has no canonical form and cannot be fingerprinted`);
        }
        return JSON.stringify(value);
    }
    if (value instanceof Date) return JSON.stringify(value.toISOString());
    if (Array.isArray(value)) return `[${value.map(v => stableStringify(v, depth + 1)).join(',')}]`;
    const keys = Object.keys(value).filter(k => value[k] !== undefined).sort();
    return `{${keys.map(k => `${JSON.stringify(k)}:${stableStringify(value[k], depth + 1)}`).join(',')}}`;
}

/**
 * The fingerprint of a whole request payload.
 *
 * EVERYTHING is hashed, never a projection of the fields that happen to move the
 * price. A projection leaves the rest of the payload outside the binding, and
 * the fields outside a binding are exactly the fields an attacker edits: the
 * quantity that was not priced, the URL that was not read, the destination that
 * was not checked. A strict fingerprint can only ever refuse an honest retry,
 * which is the safe direction to be wrong in.
 */
export function canonicalHash(value) {
    return sha256Hex(stableStringify(value));
}

/**
 * Reject text that could forge a second field.
 *
 * The message is compared as whole bytes, so a newline inside a field cannot
 * currently change what verifies. It is rejected anyway because `path` is
 * caller-supplied at issue time, and the day somebody adds a parser, or logs the
 * message, or renders it in a wallet prompt, a path of "/x\nWallet: attacker"
 * becomes an injection into a format that was never designed to resist one.
 */
function hasControlCharacters(text) {
    return /[\u0000-\u001f\u007f]/.test(text);
}

/**
 * Validate and normalise the parts of a request a challenge is bound to.
 *
 * @returns {{ok:true, method:string, path:string, bodySha256:string}|{ok:false, code:string, error:string}}
 */
export function normaliseRequest({ method, path, bodySha256 }) {
    const upperMethod = String(method ?? '').toUpperCase();
    if (!ALLOWED_METHODS.includes(upperMethod)) {
        return {
            ok: false,
            code: 'BAD_METHOD',
            error: `method must be one of ${ALLOWED_METHODS.join(', ')}.`,
        };
    }

    const requestPath = String(path ?? '');
    // The FULL request target, query string included. A deployment that binds
    // only the pathname lets a signature for /items be presented on
    // /items?admin=1, and the query string is where authority hides.
    if (!requestPath.startsWith('/') || requestPath.length > 2048 || hasControlCharacters(requestPath)) {
        return {
            ok: false,
            code: 'BAD_PATH',
            error: 'path must be the absolute request target, query string included, e.g. /v1/tasks?limit=10.',
        };
    }

    // Defaulting to the empty-body hash is what lets a GET challenge be
    // requested without the caller hashing anything. It is NOT a wildcard: a
    // POST that carries a body then fails the binding, because the hash of its
    // real bytes is not the hash of nothing.
    const hash = bodySha256 === undefined || bodySha256 === null || bodySha256 === ''
        ? EMPTY_BODY_SHA256
        : String(bodySha256).toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(hash)) {
        return { ok: false, code: 'BAD_BODY_HASH', error: 'bodySha256 must be a hex SHA-256 digest.' };
    }

    return { ok: true, method: upperMethod, path: requestPath, bodySha256: hash };
}

/** A domain must be usable inside the signed message and must identify one deployment. */
export function validateDomain(domain) {
    if (typeof domain !== 'string' || domain.length === 0 || domain.length > 255 || hasControlCharacters(domain)) {
        return false;
    }
    return true;
}

/**
 * The exact text an agent signs.
 *
 * Field order and spacing are part of the wire contract. Changing either
 * invalidates every challenge in flight, which is survivable, but it has to be a
 * decision rather than a tidy-up: both sides rebuild this string independently
 * and compare the result byte for byte.
 *
 * Times are formatted from epoch milliseconds. The expiry is inside the signed
 * bytes so an agent can see what it is agreeing to, and it is checked against
 * the stored record so an agent cannot choose it.
 */
export function buildAuthMessage({ domain, wallet, nonce, method, path, bodySha256, issuedAt, expiresAt }) {
    return [
        PROTOCOL,
        `Domain: ${domain}`,
        `Wallet: ${wallet}`,
        `Nonce: ${nonce}`,
        `Method: ${method}`,
        `Path: ${path}`,
        `Body-SHA256: ${bodySha256}`,
        `Issued: ${new Date(issuedAt).toISOString()}`,
        `Expires: ${new Date(expiresAt).toISOString()}`,
    ].join('\n');
}

/** Rebuild the message a stored challenge stands for. */
export function messageForRecord(record) {
    return buildAuthMessage({
        domain: record.domain,
        wallet: record.wallet,
        nonce: record.nonce,
        method: record.method,
        path: record.path,
        bodySha256: record.bodySha256,
        issuedAt: record.issuedAt,
        expiresAt: record.expiresAt,
    });
}
