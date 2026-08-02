/**
 * Decimal amounts as strings, compared without floats.
 *
 * Money never becomes a Number here. `0.1 + 0.2` is 0.30000000000000004, and an
 * underpayment check written on floats refuses a correct payment about as often
 * as it accepts a short one. Both directions are somebody's afternoon.
 *
 * Nor is an amount converted into base units. That needs the mint's decimals,
 * and the mint account on chain is the only authority on those; a decimals table
 * in a library is a second answer to a question that already has one, and it is
 * wrong the day a token nobody told this file about shows up.
 */

/** A non-negative decimal in whole units. No sign, no exponent, no separators. */
const DECIMAL_SHAPE = /^\d{1,30}(\.\d{1,30})?$/;

/**
 * Normalise an amount to a plain decimal string, or null if it is not one.
 *
 * Numbers are accepted for convenience and converted through `String`, which
 * means 1e21 arrives as "1e+21" and is REFUSED rather than silently parsed as
 * 1. A refusal at quote time is a bug report; a silent misparse is an invoice.
 */
export function normaliseAmount(value) {
    if (typeof value === 'bigint') return value >= 0n ? value.toString() : null;
    const text = typeof value === 'number' ? String(value) : String(value ?? '');
    if (!DECIMAL_SHAPE.test(text)) return null;
    return text;
}

/**
 * Compare two decimal strings. -1, 0 or 1.
 *
 * Digit by digit, because "9.9" > "10" is true as a string comparison and false
 * as an amount, and that single mistake is how a service accepts a payment of
 * nine when it quoted ten.
 */
export function compareDecimal(a, b) {
    const left = normaliseAmount(a);
    const right = normaliseAmount(b);
    if (left === null || right === null) {
        throw new TypeError(`not a decimal amount: ${left === null ? a : b}`);
    }

    const [leftInt, leftFrac = ''] = left.split('.');
    const [rightInt, rightFrac = ''] = right.split('.');

    const l = leftInt.replace(/^0+(?=\d)/, '');
    const r = rightInt.replace(/^0+(?=\d)/, '');
    if (l.length !== r.length) return l.length < r.length ? -1 : 1;
    if (l !== r) return l < r ? -1 : 1;

    // Pad, do not compare ragged. "1.5" and "1.45" have to be lined up on the
    // decimal point before a character comparison means anything.
    const width = Math.max(leftFrac.length, rightFrac.length);
    const lf = leftFrac.padEnd(width, '0');
    const rf = rightFrac.padEnd(width, '0');
    if (lf === rf) return 0;
    return lf < rf ? -1 : 1;
}

/** Is this a decimal amount strictly greater than zero? */
export function isPositiveAmount(value) {
    const text = normaliseAmount(value);
    if (text === null) return false;
    return /[1-9]/.test(text);
}
