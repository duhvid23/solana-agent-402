/**
 * A STAND-IN FOR SOLANA. It is not Solana.
 *
 * This file exists so the example runs on a laptop with no RPC, no funded
 * wallet and no network. Every transfer in it is a Map entry that this process
 * wrote to itself, so it proves nothing about any real payment.
 *
 * In a real service, `verifyPayment` is where you talk to a node you trust, and
 * it has to answer these questions before it says ok:
 *
 *   - Is there a confirmed transaction carrying this `reference`?
 *   - Did it move `asset` (the exact mint, not a token with the same symbol)?
 *   - Did it move at least `amount`, in whole units of that mint's decimals,
 *     which you read from the mint account rather than assume?
 *   - Did it land in `payTo`, the token account you control?
 *   - Did it come from `payer`, the wallet that was just proven by the signature?
 *   - Is it final at the commitment you are willing to be wrong at? A transfer
 *     that is merely `processed` can still be dropped, and goods handed over on
 *     a dropped transfer are goods given away.
 *
 * Getting any one of those wrong is how a service credits a payment nobody made.
 * This library cannot check them for you, because only you know which node you
 * trust and how final is final enough for what you are selling.
 */

/** An in-process ledger of make-believe transfers. */
export class FakeChain {
    #transfers = new Map();

    /** Pretend an agent paid. Returns a pretend transaction signature. */
    pay({ reference, payTo, payer, asset, amount }) {
        const txSignature = `fake-tx-${this.#transfers.size + 1}`;
        this.#transfers.set(reference, { reference, payTo, payer, asset, amount, txSignature });
        return txSignature;
    }

    /**
     * The shape `settlePayment` expects of a verifier.
     *
     * Note what it is given and what it is not: the network, asset, amount,
     * destination, payer and reference all arrive from the stored challenge.
     * Nothing the agent sent reaches this function, which is the point.
     */
    verifyPayment = async ({ reference, payTo, payer, asset, amount }) => {
        const transfer = this.#transfers.get(reference);
        if (!transfer) return { ok: false, reason: 'no-transfer-carrying-that-reference' };
        if (transfer.payTo !== payTo) return { ok: false, reason: 'wrong-destination' };
        if (transfer.payer !== payer) return { ok: false, reason: 'wrong-payer' };
        if (transfer.asset !== asset) return { ok: false, reason: 'wrong-mint' };
        // The amount is returned rather than compared here, so settlePayment can
        // apply its own decimal comparison against the quote. A verifier that
        // forgets to compare is the likeliest bug in anyone's integration, so
        // the library holds the line as well.
        return { ok: true, amount: transfer.amount, asset: transfer.asset, txSignature: transfer.txSignature };
    };
}
