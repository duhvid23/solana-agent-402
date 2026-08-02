/**
 * Ed25519 verification against a Solana address.
 *
 * A Solana address IS a raw 32-byte Ed25519 public key written in base58. It
 * does not need a curve library: Node's own crypto verifies Ed25519, and the
 * only work is wrapping the raw key in the SubjectPublicKeyInfo header that
 * `createPublicKey` expects. That is why this library has no dependencies.
 */

import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { decodeBase58 } from './base58.js';

/**
 * The DER prefix of an Ed25519 SubjectPublicKeyInfo carrying a raw 32-byte key.
 *
 * Fixed bytes, because the structure is fixed: SEQUENCE, SEQUENCE, OID
 * 1.3.101.112, BIT STRING of 33 bytes with no unused bits. Building it with an
 * ASN.1 encoder would be another dependency for a constant.
 */
const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/** How long a base58 Solana address can be, in characters. */
const ADDRESS_SHAPE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

/**
 * The longest string that will even be handed to the base58 decoder.
 *
 * A 64-byte signature is 87 or 88 base58 characters. The decoder is quadratic in
 * input length, so without this an attacker posts a ten megabyte header and the
 * event loop stops for everybody: the refusal would be correct and would arrive
 * a minute late. 128 is generous room around 88.
 */
const MAX_SIGNATURE_CHARS = 128;

/**
 * The 32 raw bytes behind a base58 address, or null.
 *
 * Length is checked in BYTES, never in characters. Base58 is not a fixed-width
 * encoding, so a 32-byte key is 32 to 44 characters depending on how many
 * leading zero bytes it has. A character-count check of exactly 44 rejects
 * perfectly valid wallets, and the ones it rejects are rare enough that the
 * bug survives to production and then locks out one agent in about 256.
 *
 * @param {string} address
 * @returns {Buffer|null}
 */
export function publicKeyBytes(address) {
    const text = typeof address === 'string' ? address : '';
    if (!ADDRESS_SHAPE.test(text)) return null;
    try {
        const raw = Buffer.from(decodeBase58(text));
        return raw.length === 32 ? raw : null;
    } catch {
        return null;
    }
}

/**
 * Does this look like a Solana address at all?
 *
 * Shape only. It cannot tell you the address is on the Ed25519 curve, so it
 * says true for a program-derived address, which is deliberately off-curve and
 * can never sign. `verifySignature` is where that is found out, because that is
 * the only place it matters.
 *
 * @param {string} address
 * @returns {boolean}
 */
export function isSolanaAddress(address) {
    return publicKeyBytes(address) !== null;
}

/**
 * Verify a base58 Ed25519 signature over a message, for a base58 address.
 *
 * Returns false for every malformed input rather than throwing. A caller has to
 * refuse the request either way, and a throw here turns an attacker's junk into
 * an unhandled 500 that they can trigger at will: the difference between a
 * refusal and an outage is this try/catch.
 *
 * @param {object} p
 * @param {string} p.address    base58 Solana address
 * @param {string} p.message    the exact text that was signed
 * @param {string} p.signature  base58, 64 bytes
 * @returns {boolean}
 */
export function verifySignature({ address, message, signature }) {
    const raw = publicKeyBytes(address);
    if (!raw) return false;
    if (typeof message !== 'string') return false;

    const encodedSignature = typeof signature === 'string' ? signature : '';
    if (encodedSignature.length > MAX_SIGNATURE_CHARS) return false;

    let sig;
    try {
        sig = Buffer.from(decodeBase58(encodedSignature));
    } catch {
        return false;
    }
    // An Ed25519 signature is exactly 64 bytes. Checking here means a short or
    // padded signature is a refusal rather than an exception out of OpenSSL.
    if (sig.length !== 64) return false;

    try {
        const key = createPublicKey({
            key: Buffer.concat([SPKI_ED25519_PREFIX, raw]),
            format: 'der',
            type: 'spki',
        });
        return cryptoVerify(null, Buffer.from(message, 'utf8'), key, sig);
    } catch {
        // An address that is 32 valid base58 bytes but not a point on the curve
        // lands here. A program-derived address is exactly that: it has no
        // private key, so nothing can ever sign for it, and the correct answer
        // is a plain false.
        return false;
    }
}

export { SPKI_ED25519_PREFIX };
