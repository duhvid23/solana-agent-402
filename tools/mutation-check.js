/**
 * Break each defence on purpose, and check that a named test notices.
 *
 * A green suite tells you the tests pass. It does not tell you the tests would
 * fail if the code were wrong, and for a security library that is the only
 * question worth asking. Every row of the threat model table in the README
 * appears below as a deliberate mutation, paired with the test that has to catch
 * it. If a mutation comes back MISSED, the defence is untested and the table is
 * a claim rather than a fact.
 *
 * Run it with: node tools/mutation-check.js
 *
 * It never touches your working tree. The repository is copied to a temporary
 * directory first and the mutations are applied there, so an interrupted run
 * leaves nothing broken behind. That matters: an in-place version of this script
 * that is killed halfway through leaves sabotaged source on disk, and the next
 * person to run the tests has no idea why.
 */

import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const repo = dirname(dirname(fileURLToPath(import.meta.url)));

/**
 * Each mutation names the failure it introduces, in the words of the threat
 * model, and the test that must go red. Naming the test rather than just
 * counting failures is what stops a mutation from looking caught because it
 * happened to break something unrelated.
 */
const MUTATIONS = [
    {
        name: 'replay: spend the nonce before verifying, so junk burns a real challenge',
        file: 'src/auth.js',
        from: '    if (!verifySignature({ address: wallet, message: messageForRecord(record), signature })) {',
        to: '    const early = await store.markNonceUsed(record.nonce, now);\n'
            + "    if (!early) return refuse('NONCE_ALREADY_USED', 'used');\n"
            + '    if (!verifySignature({ address: wallet, message: messageForRecord(record), signature })) {',
        expect: 'a stranger cannot burn a legitimate challenge by presenting junk against it',
    },
    {
        name: 'replay: never spend the nonce at all',
        file: 'src/auth.js',
        from: '    const spent = await store.markNonceUsed(record.nonce, now);',
        to: '    const spent = true; // the challenge is never marked used',
        expect: 'the same signature presented twice is refused the second time',
    },
    {
        name: 'replay: make the nonce spend a read followed by a write',
        file: 'src/store.js',
        from: '    markNonceUsed(nonce, usedAt) {\n        const found = this.#nonces.get(String(nonce));\n'
            + '        if (!found || found.usedAt !== null) return false;',
        to: '    async markNonceUsed(nonce, usedAt) {\n        const found = this.#nonces.get(String(nonce));\n'
            + '        if (!found || found.usedAt !== null) return false;\n        await Promise.resolve();',
        expect: 'two identical presentations arriving together: exactly one wins',
    },
    {
        name: 'binding: drop the method',
        file: 'src/auth.js',
        from: '    if (record.method !== presentedMethod',
        to: '    if (false',
        expect: 'WRONG METHOD: a signature issued for GET does not authorise POST',
    },
    {
        name: 'binding: drop the query string, keeping only the pathname',
        file: 'src/auth.js',
        from: "    const presentedPath = String(path ?? '');",
        to: "    const presentedPath = String(path ?? '').split('?')[0];",
        expect: 'WRONG PATH: the query string is part of the binding',
    },
    {
        name: 'binding: drop the body hash',
        file: 'src/auth.js',
        from: '        || record.bodySha256 !== presentedHash) {',
        to: '        || false) {',
        expect: 'WRONG BODY: a signature issued for one body cannot carry a different one',
    },
    {
        name: 'binding: drop the domain, so two services sharing a store accept each other',
        file: 'src/auth.js',
        from: '    if (record.domain !== domain) {',
        to: '    if (false && record.domain !== domain) {',
        expect: 'WRONG DOMAIN: a challenge from another service sharing the store is refused',
    },
    {
        name: 'binding: let a caller-supplied option override the deployment domain and store',
        file: 'src/index.js',
        from: '            ttlMs: defaults.nonceTtlMs,\n            ...options,\n            ...base,',
        to: '            ...base,\n            ttlMs: defaults.nonceTtlMs,\n            ...options,',
        andThen: {
            from: 'verifyAuthChallenge: (options = {}) => verifyAuthChallenge({ ...options, ...base }),',
            to: 'verifyAuthChallenge: (options = {}) => verifyAuthChallenge({ ...base, ...options }),',
        },
        expect: 'a caller-supplied domain cannot replace the one the deployment was built with',
    },
    {
        name: 'binding: hash a value with no canonical form as the word undefined',
        file: 'src/message.js',
        from: "        if (typeof value === 'function' || typeof value === 'symbol') {",
        to: '        if (false) {',
        expect: 'a value with no canonical form is refused rather than hashed as the word undefined',
    },
    {
        name: 'binding: drop the protocol tag from the signed message',
        file: 'src/message.js',
        from: '        PROTOCOL,\n        `Domain: ${domain}`,',
        to: '        `Domain: ${domain}`,',
        expect: 'leads with the protocol tag, so a signature cannot cross into another protocol',
    },
    {
        name: 'expiry: stop checking it',
        file: 'src/auth.js',
        from: "    if (Number(record.expiresAt) <= now) {\n        return refuse('NONCE_EXPIRED'",
        to: "    if (false) {\n        return refuse('NONCE_EXPIRED'",
        expect: 'a challenge past its expiry is refused',
    },
    {
        name: 'identity: stop checking the challenge was issued to this wallet',
        file: 'src/auth.js',
        from: '    if (record.wallet !== wallet) {',
        to: '    if (false) {',
        expect: 'a challenge cannot be presented by the wallet it was not issued to',
    },
    {
        name: 'addresses: check length in characters instead of bytes',
        file: 'src/ed25519.js',
        from: 'const ADDRESS_SHAPE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;',
        to: 'const ADDRESS_SHAPE = /^[1-9A-HJ-NP-Za-km-z]{44}$/;',
        expect: 'round-trips keys with leading zero bytes, which encode to fewer than 44 characters',
    },
    {
        name: 'availability: remove the signature length guard',
        file: 'src/ed25519.js',
        from: 'if (encodedSignature.length > MAX_SIGNATURE_CHARS) return false;',
        to: '// removed by mutation check',
        expect: 'an enormous signature is refused without being decoded',
    },
    {
        name: 'availability: remove the canonical hash depth cap',
        file: 'src/message.js',
        from: '    if (depth > MAX_CANONICAL_DEPTH) {',
        to: '    if (false) {',
        expect: 'a value that refers to itself is stopped by the depth cap, not by the stack',
    },
    {
        name: 'payment: compare amounts as strings instead of decimals',
        file: 'src/payment.js',
        from: 'if (compareDecimal(paid, record.amount) < 0) {',
        to: 'if (paid < record.amount) {',
        expect: 'UNDERPAID: a reported amount below the quote is refused, and 9.9 is not more than 10',
    },
    {
        name: 'payment: stop checking the challenge belongs to this payer',
        file: 'src/payment.js',
        from: '    if (record.payer !== payer) {',
        to: '    if (false) {',
        expect: 'a challenge issued to another wallet is refused before the verifier is called',
    },
    {
        name: 'payment: check the request binding AFTER the already-settled shortcut',
        file: 'src/payment.js',
        from: '    const fingerprinted = fingerprint(request);\n    if (!fingerprinted.ok) return fingerprinted;\n'
            + '    if (fingerprinted.hash !== record.requestSha256) {',
        to: '    if (record.settledAt !== null) {\n'
            + '        return { ok: true, status: 200, receipt: receiptFor(record, { alreadySettled: true }) };\n'
            + '    }\n    const fingerprinted = fingerprint(request);\n    if (!fingerprinted.ok) return fingerprinted;\n'
            + '    if (fingerprinted.hash !== record.requestSha256) {',
        expect: 'a SETTLED challenge cannot be re-presented with a different request',
    },
    {
        name: 'payment: let the payload choose the reference the verifier is asked about',
        file: 'src/payment.js',
        from: '            reference: record.reference,\n            challengeId: record.challengeId,',
        to: '            reference: request?.reference ?? record.reference,\n            challengeId: record.challengeId,',
        expect: 'a payload that names its own destination, asset and reference steers nothing',
    },
    {
        name: 'payment: let the payload choose the destination the verifier is asked about',
        file: 'src/payment.js',
        from: '            payTo: record.payTo,\n            payer: record.payer,',
        to: '            payTo: request?.payTo ?? record.payTo,\n            payer: record.payer,',
        expect: 'a payload that names its own destination, asset and reference steers nothing',
    },
    {
        name: 'idempotency: read a missing settledAt as though the challenge were already credited',
        file: 'src/payment.js',
        from: 'const isSettled = record => record.settledAt !== null && record.settledAt !== undefined;',
        to: 'const isSettled = record => record.settledAt !== null;',
        expect: 'a store that drops null fields does not turn settlement into an exception',
    },
    {
        name: 'idempotency: make settlement a read followed by a write',
        file: 'src/store.js',
        from: '    markPaymentSettled(id, patch) {\n        const found = this.#payments.get(String(id));\n'
            + '        if (!found || found.settledAt !== null) return false;',
        to: '    async markPaymentSettled(id, patch) {\n        const found = this.#payments.get(String(id));\n'
            + '        if (!found || found.settledAt !== null) return false;\n        await Promise.resolve();',
        expect: 'CONCURRENT: two presentations of one payment settle exactly once',
    },
    {
        name: 'idempotency: make the claim mutex a read followed by a write',
        file: 'src/store.js',
        from: '    markPaymentClaimed(id, claimRef, claimedAt) {',
        to: '    async markPaymentClaimed(id, claimRef, claimedAt) {',
        andThen: {
            from: '        if (!found || found.settledAt === null || found.claimedAt !== null) return false;\n'
                + '        found.claimedAt = claimedAt;',
            to: '        if (!found || found.settledAt === null || found.claimedAt !== null) return false;\n'
                + '        await Promise.resolve();\n        found.claimedAt = claimedAt;',
        },
        expect: 'CONCURRENT: three claims on one settled payment, exactly one wins',
    },
];

/** Apply one mutation to a copy of the repository and report what the suite said. */
function run(mutation, workspace) {
    const target = join(workspace, mutation.file);
    const source = readFileSync(target, 'utf8');

    if (!source.includes(mutation.from)) {
        return { status: 'STALE', detail: 'the code this mutation edits has moved' };
    }
    let mutated = source.replace(mutation.from, mutation.to);
    if (mutation.andThen) {
        if (!mutated.includes(mutation.andThen.from)) {
            return { status: 'STALE', detail: 'the second anchor has moved' };
        }
        mutated = mutated.replace(mutation.andThen.from, mutation.andThen.to);
    }
    writeFileSync(target, mutated);

    let output;
    try {
        output = execFileSync('node', ['--test'], { cwd: workspace, encoding: 'utf8', timeout: 180_000 });
    } catch (err) {
        // A failing suite exits non-zero, which is the expected case here.
        output = `${err.stdout || ''}${err.stderr || ''}`;
    } finally {
        writeFileSync(target, source);
    }

    // The NAMED test has to be the one that went red. Counting failures alone
    // would score a mutation as caught when it broke something unrelated.
    const caught = output.includes(`✖ ${mutation.expect}`);
    return { status: caught ? 'CAUGHT' : 'MISSED', detail: caught ? '' : `expected: ${mutation.expect}` };
}

const workspace = mkdtempSync(join(tmpdir(), 'solana-agent-402-mutation-'));
let missed = 0;
try {
    for (const directory of ['src', 'test', 'examples']) {
        cpSync(join(repo, directory), join(workspace, directory), { recursive: true });
    }
    cpSync(join(repo, 'package.json'), join(workspace, 'package.json'));

    console.log(`${MUTATIONS.length} mutations, each against a copy of the repository\n`);
    for (const mutation of MUTATIONS) {
        const { status, detail } = run(mutation, workspace);
        if (status !== 'CAUGHT') missed += 1;
        console.log(`${status.padEnd(7)} ${mutation.name}${detail ? `\n        ${detail}` : ''}`);
    }
} finally {
    rmSync(workspace, { recursive: true, force: true });
}

console.log(`\n${MUTATIONS.length - missed} of ${MUTATIONS.length} caught.`);
process.exitCode = missed === 0 ? 0 : 1;
