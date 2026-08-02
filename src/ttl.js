/**
 * One millisecond parser, used by both halves of the protocol.
 *
 * It lives on its own because two copies of it would eventually disagree, and
 * the thing they would disagree about is whether a challenge expires.
 */

/**
 * A positive finite millisecond count, or the fallback.
 *
 * `Number('2m')` is NaN, and NaN propagates: it lands in `expiresAt`, every
 * comparison against it is false, and a challenge with a NaN expiry never
 * expires at all. One typo in one environment variable would silently remove the
 * expiry from the whole protocol, which is worse than any refusal.
 */
export function positiveMs(value, fallback) {
    const n = Number(value);
    return Number.isFinite(n) && n > 0 ? n : fallback;
}
