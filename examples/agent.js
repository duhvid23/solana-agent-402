/**
 * The client half. This is the file an agent author copies.
 *
 * It does the whole dance: ask for a challenge for the exact request it is about
 * to make, sign the bytes the server handed back, send them, and if the answer
 * is 402, pay and retry once.
 *
 * `sign` is supplied by you. Here it is a node:crypto keypair, because the
 * example has to run without a wallet. In a real agent it is a wallet adapter, a
 * KMS, or a hardware signer, and this file does not care which: it needs a
 * function from a string to a base58 signature and nothing else.
 */

import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { encodeBase58 } from '../src/index.js';

/** A local keypair standing in for a wallet. Do not do this with real money. */
export function localWallet() {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
    return {
        address: encodeBase58(raw),
        sign: message => encodeBase58(cryptoSign(null, Buffer.from(message, 'utf8'), privateKey)),
    };
}

export class AgentClient {
    /**
     * @param {object} p
     * @param {string} p.baseUrl
     * @param {string} p.address  the agent's base58 wallet address
     * @param {Function} p.sign   (message: string) => base58 signature
     */
    constructor({ baseUrl, address, sign }) {
        this.baseUrl = baseUrl.replace(/\/$/, '');
        this.address = address;
        this.sign = sign;
    }

    /**
     * One signed request.
     *
     * The body is serialised ONCE, here, and the same bytes are hashed and sent.
     * Serialising twice is the classic way to break this: two calls to
     * JSON.stringify can differ, and the server hashes what actually arrived, so
     * the signature would fail for a client that did nothing wrong.
     */
    async request(method, path, body) {
        const bytes = body === undefined ? undefined : Buffer.from(JSON.stringify(body), 'utf8');
        const bodySha256 = bytes === undefined
            ? undefined
            : createHash('sha256').update(bytes).digest('hex');

        const challenge = await this.#post('/v1/auth/challenge', {
            wallet: this.address,
            method,
            // The FULL path including the query string, exactly as it will be
            // sent. A challenge for /x does not authenticate a request to /x?y=1.
            path,
            bodySha256,
        });
        if (challenge.status !== 200) {
            throw new Error(`challenge refused: ${challenge.body?.code} ${challenge.body?.error}`);
        }

        // The server hands back the exact bytes to sign. A client that rebuilds
        // that string itself is a second implementation of the one thing both
        // sides have to agree on to the byte, and it drifts the day a field is
        // added.
        const response = await fetch(`${this.baseUrl}${path}`, {
            method,
            headers: {
                ...(bytes ? { 'content-type': 'application/json' } : {}),
                'x-agent-wallet': this.address,
                'x-agent-nonce': challenge.body.nonce,
                'x-agent-signature': this.sign(challenge.body.message),
            },
            body: bytes,
        });
        return { status: response.status, body: await response.json().catch(() => null) };
    }

    /**
     * A request that may cost money.
     *
     * `pay` is called with the payment block from the 402 and must return once
     * the transfer is confirmed. Returning early is the one mistake that matters
     * here: the retry would arrive before the transfer is visible, the verifier
     * would honestly say no, and the agent would conclude it had not paid when it
     * had.
     */
    async paidRequest(method, path, body, { pay }) {
        const first = await this.request(method, path, body);
        if (first.status !== 402) return first;

        await pay(first.body.payment);

        // The challenge id goes in the QUERY STRING, not the body. The body is
        // what the quote was priced against, so it has to arrive byte-identical;
        // and the path is inside the signed bytes, so putting the id there keeps
        // it authenticated rather than merely attached.
        const separator = path.includes('?') ? '&' : '?';
        const retryPath = `${path}${separator}challenge=${encodeURIComponent(first.body.challengeId)}`;
        return this.request(method, retryPath, body);
    }

    async #post(path, payload) {
        const response = await fetch(`${this.baseUrl}${path}`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(payload),
        });
        return { status: response.status, body: await response.json().catch(() => null) };
    }
}
