/**
 * The store contract.
 *
 * The in-memory store is not the interesting case. The interesting case is the
 * Postgres one somebody writes on a Tuesday where `markNonceUsed` is a SELECT
 * followed by an UPDATE. That store passes every ordinary test and loses the
 * replay defence entirely, silently, and only under load. `checkStoreContract`
 * exists so that store can be held to the same bar as this one, and this file
 * proves the check itself catches the mistake.
 */

import test from 'node:test';
import assert from 'node:assert';

import { MemoryStore, assertStoreShape, checkStoreContract } from '../src/index.js';
import { DuplicateRecordError } from '../src/store.js';

test('the in-memory store', async (t) => {
    await t.test('satisfies every clause of the documented contract', async () => {
        const { ok, results } = await checkStoreContract(() => new MemoryStore());
        const failures = results.filter(r => !r.ok);
        assert.deepStrictEqual(failures, [], failures.map(f => `${f.name}: ${f.detail}`).join('\n'));
        assert.strictEqual(ok, true);
        assert.strictEqual(results.length, 14, 'the contract has fourteen clauses');
    });

    await t.test('hands out copies, so a caller cannot reach in and clear usedAt', async () => {
        const store = new MemoryStore();
        store.putNonce({ nonce: 'n1', issuedAt: 1, expiresAt: 2, usedAt: null });
        store.markNonceUsed('n1', 5);

        const read = store.getNonce('n1');
        read.usedAt = null;
        read.expiresAt = Number.MAX_SAFE_INTEGER;

        assert.strictEqual(store.getNonce('n1').usedAt, 5, 'mutating a read record must not un-spend the real one');
        assert.strictEqual(store.getNonce('n1').expiresAt, 2);
    });

    await t.test('names a duplicate as a duplicate, so a collision is not mistaken for an outage', async () => {
        const store = new MemoryStore();
        store.putNonce({ nonce: 'n1', issuedAt: 1, expiresAt: 2, usedAt: null });
        assert.throws(() => store.putNonce({ nonce: 'n1', issuedAt: 9, expiresAt: 9, usedAt: null }),
            DuplicateRecordError);
    });
});

test('the contract check itself', async (t) => {
    await t.test('catches a read-then-write store, which is the mistake it exists for', async () => {
        // The store below is correct in every way except that it yields to the
        // event loop between reading usedAt and writing it. That is exactly what
        // a SELECT followed by an UPDATE does, and it is invisible until two
        // requests arrive together.
        class RaceyStore extends MemoryStore {
            async markNonceUsed(nonce, usedAt) {
                const found = this.getNonce(nonce);
                if (!found || found.usedAt !== null) return false;
                await Promise.resolve();
                return super.markNonceUsed(nonce, usedAt) || true;
            }
        }

        const { ok, results } = await checkStoreContract(() => new RaceyStore());
        assert.strictEqual(ok, false, 'a read-then-write store must not pass the contract');
        const atomicity = results.find(r => r.name === 'markNonceUsed is atomic under concurrent callers');
        assert.strictEqual(atomicity.ok, false);
        assert.match(atomicity.detail, /read-then-write/);
    });

    await t.test('catches a store that overwrites a nonce instead of refusing it', async () => {
        class OverwritingStore extends MemoryStore {
            putNonce(record) {
                try {
                    super.putNonce(record);
                } catch {
                    // Silently overwriting is how a spent challenge comes back
                    // to life, so the contract has to notice it.
                }
            }
        }
        const { results } = await checkStoreContract(() => new OverwritingStore());
        const duplicate = results.find(r => r.name === 'putNonce refuses a duplicate rather than overwriting');
        assert.strictEqual(duplicate.ok, false);
    });
});

test('store shape validation', async (t) => {
    await t.test('names the missing methods rather than failing later inside verification', async () => {
        // A half-implemented store first shows up as a TypeError in the auth
        // path, which reads in the logs as an outage rather than as the
        // configuration mistake it is.
        assert.throws(() => assertStoreShape({}), /putNonce, getNonce/);
        assert.throws(() => assertStoreShape(null), /store is required/);
        assert.strictEqual(assertStoreShape(new MemoryStore()) instanceof MemoryStore, true);
    });
});
