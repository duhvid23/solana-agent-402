/**
 * Base58 is 60 lines of arithmetic that every other test depends on being right.
 *
 * A round trip alone proves only that the encoder and the decoder agree with
 * each other, which they would if both used the wrong alphabet. So there are
 * fixed vectors here as well: strings whose base58 form is published and does
 * not depend on this implementation being correct.
 */

import test from 'node:test';
import assert from 'node:assert';
import { randomBytes, generateKeyPairSync } from 'node:crypto';

import { decodeBase58, encodeBase58 } from '../src/base58.js';
import { isSolanaAddress, publicKeyBytes } from '../src/ed25519.js';

test('base58', async (t) => {
    await t.test('matches published vectors, so the alphabet and the order are not merely self-consistent', () => {
        // Bitcoin's base58 test vectors. These are the check that catches an
        // alphabet with two characters transposed, which round-trips perfectly
        // and produces addresses nothing else on Solana can read.
        assert.strictEqual(encodeBase58(Buffer.from('Hello World!', 'utf8')), '2NEpo7TZRRrLZSi2U');
        assert.strictEqual(
            encodeBase58(Buffer.from('The quick brown fox jumps over the lazy dog.', 'utf8')),
            'USm3fpXnKG5EUBx2ndxBDMPVciP5hGey2Jh4NDv6gmeo1LkMeiKrLJUUBk6Z',
        );
        assert.strictEqual(
            Buffer.from(decodeBase58('2NEpo7TZRRrLZSi2U')).toString('utf8'),
            'Hello World!',
        );
    });

    await t.test('the all-zero address is 32 zero bytes, not an empty decode', () => {
        // Solana's System Program is written as 32 ones for exactly this reason:
        // in base58 a leading zero byte is the character 1. An implementation
        // that drops leading zeroes decodes this to nothing at all.
        const bytes = decodeBase58('11111111111111111111111111111111');
        assert.strictEqual(bytes.length, 32);
        assert.ok(bytes.every(b => b === 0));
        assert.strictEqual(encodeBase58(bytes), '11111111111111111111111111111111');
    });

    await t.test('round-trips 500 random 32-byte keys', () => {
        for (let i = 0; i < 500; i += 1) {
            const bytes = randomBytes(32);
            assert.deepStrictEqual(Buffer.from(decodeBase58(encodeBase58(bytes))), bytes);
        }
    });

    await t.test('round-trips keys with leading zero bytes, which encode to fewer than 44 characters', () => {
        // About one Ed25519 key in 256 starts with a zero byte. A length check
        // written as "exactly 44 characters" locks those agents out, and the bug
        // survives review because it works for the first 255 wallets tested.
        for (let zeroes = 1; zeroes <= 4; zeroes += 1) {
            const bytes = Buffer.concat([Buffer.alloc(zeroes), randomBytes(32 - zeroes)]);
            const encoded = encodeBase58(bytes);
            assert.ok(encoded.startsWith('1'.repeat(zeroes)), 'each leading zero byte is one leading 1');
            assert.deepStrictEqual(Buffer.from(decodeBase58(encoded)), bytes);
            assert.ok(isSolanaAddress(encoded), 'a wallet with a leading zero byte is still a wallet');
            assert.strictEqual(publicKeyBytes(encoded).length, 32);
        }

        // Two zero bytes cannot reach 44 characters, whatever the other thirty
        // are, so this is the case a fixed-width check certainly rejects. It is
        // asserted separately because with a single zero byte the address can
        // still happen to be 44 long, and a test that depends on which random
        // key it drew is a test that fails once a fortnight for no reason.
        const twoZeroes = encodeBase58(Buffer.concat([Buffer.alloc(2), randomBytes(30)]));
        assert.ok(twoZeroes.length < 44, `a 32-byte key can be shorter than 44 characters, got ${twoZeroes.length}`);
        assert.ok(isSolanaAddress(twoZeroes));
    });

    await t.test('encodes a real Ed25519 public key to something Solana would accept', () => {
        const { publicKey } = generateKeyPairSync('ed25519');
        const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
        const address = encodeBase58(raw);
        assert.match(address, /^[1-9A-HJ-NP-Za-km-z]{32,44}$/);
        assert.deepStrictEqual(publicKeyBytes(address), raw);
    });

    await t.test('rejects characters outside the alphabet rather than decoding them as zero', () => {
        // 0, O, I and l are excluded on purpose, and a table of zeroes would
        // decode all four as the digit 1: an address with a typo would decode
        // to a valid-looking key that belongs to nobody.
        for (const bad of ['0OIl', 'abc0', 'hello world', '!!!!', 'abсd']) {
            assert.throws(() => decodeBase58(bad), /invalid base58 character/, bad);
        }
        assert.throws(() => decodeBase58(null), TypeError);
    });

    await t.test('the empty string and empty bytes are each other, not the digit 1', () => {
        assert.strictEqual(encodeBase58(new Uint8Array(0)), '');
        assert.strictEqual(decodeBase58('').length, 0);
        assert.strictEqual(encodeBase58(Buffer.from([0])), '1');
        assert.deepStrictEqual(Array.from(decodeBase58('1')), [0]);
    });
});
