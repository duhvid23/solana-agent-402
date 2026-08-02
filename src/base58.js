/**
 * Base58, the encoding a Solana address is written in.
 *
 * Sixty lines instead of a dependency. This library has one job, security, and
 * every package in its tree is a key somebody else holds to it. The two
 * functions here are the entire base58 surface the protocol needs.
 *
 * The alphabet is Bitcoin's, which is what Solana uses: no 0, no O, no I, no l,
 * because those are the pairs a human transcribing an address gets wrong.
 */

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/**
 * Character to digit, as a lookup rather than indexOf.
 *
 * Filled with -1 rather than 0, so an unmapped character decodes as an error
 * instead of silently decoding as the digit '1'. A table of zeroes would make
 * every invalid address decode to something, and an invalid address that
 * decodes is an invalid address that gets verified against.
 */
const DIGIT = new Int8Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i += 1) DIGIT[ALPHABET.charCodeAt(i)] = i;

/**
 * Bytes to base58.
 *
 * Leading zero bytes are counted and emitted as leading '1's before the number
 * is encoded at all. Arithmetic cannot preserve them: 0x00 0x01 and 0x01 are the
 * same integer, and an Ed25519 public key that happens to start with a zero byte
 * is a perfectly ordinary wallet whose address would otherwise be one character
 * short and would never match itself again.
 *
 * @param {Uint8Array|Buffer|number[]} bytes
 * @returns {string}
 */
export function encodeBase58(bytes) {
    const input = Uint8Array.from(bytes);
    if (input.length === 0) return '';

    let zeroes = 0;
    while (zeroes < input.length && input[zeroes] === 0) zeroes += 1;

    // Little-endian base58 digits, accumulated by repeated multiply-and-carry.
    const digits = [];
    for (let i = zeroes; i < input.length; i += 1) {
        let carry = input[i];
        for (let j = 0; j < digits.length; j += 1) {
            carry += digits[j] << 8;
            digits[j] = carry % 58;
            carry = (carry / 58) | 0;
        }
        while (carry > 0) {
            digits.push(carry % 58);
            carry = (carry / 58) | 0;
        }
    }

    let out = '1'.repeat(zeroes);
    for (let i = digits.length - 1; i >= 0; i -= 1) out += ALPHABET[digits[i]];
    return out;
}

/**
 * Base58 to bytes.
 *
 * Throws rather than returning a partial decode. A caller that gets back
 * whatever could be salvaged from a malformed address will compare it against a
 * key and get a confident false, which reads in a log as "wrong signature"
 * rather than "that is not an address".
 *
 * @param {string} text
 * @returns {Uint8Array}
 */
export function decodeBase58(text) {
    if (typeof text !== 'string') throw new TypeError('base58 input must be a string');
    if (text.length === 0) return new Uint8Array(0);

    let zeroes = 0;
    while (zeroes < text.length && text[zeroes] === '1') zeroes += 1;

    const bytes = [];
    for (let i = zeroes; i < text.length; i += 1) {
        const code = text.charCodeAt(i);
        // The >= 128 arm is not redundant with the -1 arm: a character outside
        // ASCII indexes past the end of the table, and a typed array returns
        // undefined there rather than throwing, so `undefined < 0` would be
        // false and a Cyrillic homoglyph would decode as digit undefined.
        const digit = code < 128 ? DIGIT[code] : -1;
        if (digit < 0) throw new Error(`invalid base58 character at index ${i}`);

        let carry = digit;
        for (let j = 0; j < bytes.length; j += 1) {
            carry += bytes[j] * 58;
            bytes[j] = carry & 0xff;
            carry >>= 8;
        }
        while (carry > 0) {
            bytes.push(carry & 0xff);
            carry >>= 8;
        }
    }

    const out = new Uint8Array(zeroes + bytes.length);
    for (let i = 0; i < bytes.length; i += 1) out[zeroes + i] = bytes[bytes.length - 1 - i];
    return out;
}

export { ALPHABET as BASE58_ALPHABET };
