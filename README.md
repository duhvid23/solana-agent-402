# solana-agent-402

An agent with a wallet has no session.

You cannot give it a cookie. You cannot give it an OAuth flow, because there is
nobody to click Approve. The obvious substitute is to have it sign something with
its wallet and send the signature, and that is where the trouble starts:

**a signature over a static string is a bearer token with no expiry.** Anyone who
ever sees it, in a log, in a proxy, in a crash dump, in a screenshot, can present
it forever, from any address, against any endpoint on your service. Signing
`"Login to Example"` once means signing every request you will ever make.

The second half of the same problem is money. An agent that wants to buy
something has no checkout page and no card. It needs to be told, in a form a
program can act on, exactly what to pay, in what asset, on what chain, to what
address, and then it needs to prove it paid without that proof being reusable.

This library is those two things and nothing else. It has **no dependencies**, no
database, no framework, and it never touches the network.

It is **not published to npm**. Clone it, or copy `src/` into your project: it is
eleven files, it imports nothing but `node:crypto`, and `npm test` runs on a
fresh clone with no install step at all.

```
git clone <this repository> && cd solana-agent-402 && npm test
```

---

## The shape

**Identity.** The server issues a single-use nonce bound to one request. The
signed message is built by the server from the nonce plus the method, the path
and a SHA-256 of the exact body bytes. The client never chooses the text that
gets verified: it sends a wallet, a nonce and a signature, and the server rebuilds
the message from its own stored record.

```
solana-agent-402/v1
Domain: api.example.com
Wallet: 7bWs9PN5t1nAB4mNcS47rMdgudUAqePmc2fu7SN6efM1
Nonce: 1f4c0e5f...64 hex characters
Method: POST
Path: /v1/summaries
Body-SHA256: 3a7bd3e2...64 hex characters
Issued: 2026-08-02T11:56:19.415Z
Expires: 2026-08-02T11:58:19.415Z
```

Every line is authenticated. A signature for `GET /v1/whoami` cannot be presented
on `POST /v1/transfers`, cannot carry a different body, and cannot be presented
twice.

**Payment.** A priced endpoint answers `402 Payment Required` with a machine
readable challenge naming the CAIP-2 chain, the mint, the amount, the destination
and a reference the server minted for this challenge and no other:

```json
{
  "code": "PAYMENT_REQUIRED",
  "challengeId": "4b1d...",
  "expiresAt": "2026-08-02T12:11:19.415Z",
  "payment": {
    "scheme": "solana-agent-402/transfer",
    "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    "asset": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    "amount": "2.50",
    "payTo": "US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx",
    "payer": "7bWs9PN5t1nAB4mNcS47rMdgudUAqePmc2fu7SN6efM1",
    "reference": "ca1ae8ed...64 hex characters"
  }
}
```

The agent pays, retries, and the payment settles exactly once. Presenting the
same payment again returns the same receipt rather than a second credit.

---

## Use it

### Server

```js
import { MemoryStore, createAgent402 } from 'solana-agent-402';
import { agentAuth, captureRawBody } from 'solana-agent-402/express';

const store = new MemoryStore();     // swap for your database, contract below
const DOMAIN = 'api.example.com';    // identifies THIS service in the signed bytes

const agent = createAgent402({
  store,
  domain: DOMAIN,
  network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
  asset: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  payTo: MY_TREASURY_TOKEN_ACCOUNT,
  verifyPayment: myChainReader,      // yours: this library never reads the chain
});

// The verify hook is the only place Express hands you the raw bytes, and the
// signature is bound to those. Re-serialising req.body gives different bytes.
app.use(express.json({ verify: captureRawBody }));

// 1. Unauthenticated. Hands out the exact bytes to sign for ONE request.
app.post('/v1/auth/challenge', async (req, res) => {
  const challenge = await agent.issueAuthChallenge({
    wallet: req.body.wallet,
    method: req.body.method,
    path: req.body.path,             // the full target, query string included
    bodySha256: req.body.bodySha256,
  });
  res.status(challenge.status).json(challenge);
});

// 2. Everything under /v1 needs a wallet that signed THIS request.
app.use('/v1', agentAuth({ store, domain: DOMAIN }));

// 3. A priced endpoint.
app.post('/v1/summaries', async (req, res) => {
  const challengeId = req.query.challenge;
  const jobId = crypto.randomUUID();   // your own id for the work, used below

  if (!challengeId) {
    const quoted = await agent.issuePaymentChallenge({
      payer: req.agent.wallet,
      amount: '2.50',
      request: req.body,             // the quote is bound to this payload
    });
    return res.status(402).json({ code: 'PAYMENT_REQUIRED', ...quoted.challenge });
  }

  const settled = await agent.settlePayment({
    payer: req.agent.wallet,
    challengeId,
    request: req.body,
  });
  if (!settled.ok) return res.status(settled.status).json(settled);

  // Claim BEFORE delivering. A settled challenge two requests both act on is
  // one payment backing two deliveries.
  const claim = await agent.claimSettlement({ challengeId, claimRef: jobId });
  if (!claim.ok) return respondWithExistingWork(claim.claimRef);

  res.json(await doTheWork(req.body));
});
```

### Agent

```js
import { AgentClient } from './agent.js';   // examples/agent.js, copy it

const agent = new AgentClient({
  baseUrl: 'https://api.example.com',
  address: myWallet.publicKey.toBase58(),
  sign: message => bs58.encode(myWallet.signMessage(Buffer.from(message))),
});

const result = await agent.paidRequest('POST', '/v1/summaries', { url }, {
  pay: async (payment) => {
    // Build and send an SPL transfer of payment.amount of payment.asset to
    // payment.payTo, carrying payment.reference. Return only once it is
    // CONFIRMED: returning early means retrying before the transfer is visible.
  },
});
```

### The verifier is yours

`verifyPayment` is a required argument. There is no default, because a library
that shipped one would be choosing which node to trust on your behalf, and saying
"paid" without asking anybody. Yours has to answer:

- Is there a confirmed transaction carrying this `reference`?
- Did it move `asset`, the exact mint, not a token with the same symbol?
- Did it move at least `amount`, in whole units of that mint's decimals, read
  from the mint account rather than assumed?
- Did it land in `payTo`, an account you control?
- Did it come from `payer`, the wallet the signature just proved?
- Is it final at a commitment you are willing to be wrong at? A transfer that is
  merely `processed` can still be dropped, and goods handed over on a dropped
  transfer are goods given away.

The library holds one line for you: if your verifier reports an `amount`, it is
compared against the quote as a decimal, so a short payment is refused even when
your verifier forgets to check.

---

## Threat model

| Attack | What stops it |
| --- | --- |
| Replay a captured signature | The nonce is single use, spent by one atomic conditional write |
| Present a read signature on a write | The method is inside the signed bytes |
| Present a signature on a different endpoint | The path is inside the signed bytes |
| Escalate through the query string | The path is the full request target, `?admin=1` included |
| Swap the body under a valid signature | SHA-256 of the exact body bytes is inside the signed bytes |
| Send a body the parser did not read | The Express adapter answers 415 rather than hashing it as empty |
| Cross between two services sharing one store | The domain is in the signed bytes and is checked against the verifier's own |
| Slip a `domain` or a `store` into a call through spread caller input | `createAgent402` pins both after the caller's options, so neither can be overridden |
| Collide two payloads that differ only in a value JSON cannot express | A function or a symbol is refused rather than fingerprinted as `undefined` |
| Replay a signature the wallet made for another protocol | The protocol tag is the first line of the message |
| Forge a signature | Ed25519 verification against the wallet's own key, via `node:crypto` |
| Present somebody else's challenge | The record stores the wallet it was issued to |
| Invent a nonce and sign it | The nonce must exist in the store; only the server mints them |
| Burn a legitimate agent's challenge with junk | Verify happens before spend, so only a valid signature consumes a nonce |
| Race two copies of one valid signature | Conditional write; exactly one wins, the loser is refused as a replay |
| Hold a signature and use it tomorrow | Expiry is in the signed bytes and checked as a number against the clock |
| Pay once, be credited twice | `settledAt` conditional write; a second presentation returns the first receipt |
| One payment backing two deliveries | `claimedAt` conditional write, and it names which claim won |
| A store that drops nulls making an unpaid challenge read as credited | A missing `settledAt` counts as unsettled, so the verifier is still asked |
| Fund a cheap quote and present it for an expensive one | The reference and destination are minted per challenge, by the server |
| Change the request after the price was quoted | A canonical hash of the whole payload is stored with the quote |
| Tell the verifier which payment to look at | Every argument to `verifyPayment` comes from the stored record |
| Underpay | Decimal comparison, digit by digit, never a float |
| Present a settled challenge with a different request | The binding is checked before the already-settled shortcut, not after |
| Stall the event loop with a huge signature | Base58 decoding is quadratic, so length is capped before any decode |
| Stall the event loop with a deeply nested payload | The canonical hash caps depth at 64 and refuses rather than overflowing |
| Lock out a wallet whose key starts with a zero byte | Address length is checked in bytes, not characters |

---

## The store

The library holds no database. It needs exactly one thing from whatever holds
your records: a **compare and set**. Both guarantees come from that one operation.

```js
store.putNonce(record)                        // throws on a duplicate nonce
store.getNonce(nonce)                         // record or null
store.markNonceUsed(nonce, usedAt)            // ATOMIC, true only for the winner
store.purgeNonces(issuedBefore)

store.putPayment(record)
store.getPayment(id)
store.markPaymentSettled(id, patch)           // ATOMIC, conditional on settledAt === null
store.markPaymentClaimed(id, claimRef, at)    // ATOMIC, needs settled and unclaimed
store.purgePayments(issuedBefore)
```

In SQL, `markNonceUsed` is one statement:

```sql
UPDATE nonces SET used_at = $2 WHERE nonce = $1 AND used_at IS NULL
```

and the answer is "one row affected". **A read followed by a write passes every
ordinary test and loses the replay defence entirely**, silently, only under load.
So the library ships a conformance check you can point at your own store:

```js
import { checkStoreContract } from 'solana-agent-402';

const { ok, results } = await checkStoreContract(() => new MyPostgresStore());
```

Fourteen clauses, including the three atomicity ones. `test/store.test.js` proves
the check itself catches a read-then-write store and a store that overwrites a
nonce instead of refusing it.

`MemoryStore` is a complete, correct, non-durable implementation. Do not run it
behind more than one process: two processes have two Maps, so a nonce spent in
one is still unspent in the other, and the replay defence is gone without a
single test failing.

---

## Tests

`npm test`. No dependencies, no network, node:test only.

```
ℹ tests 142
ℹ pass 142
ℹ fail 0
```

That is 118 cases in 24 groups, and the runner counts both.

### The tests are checked against the code being wrong

A green suite tells you the tests pass. It does not tell you they would fail if
the code were wrong, which for a security library is the only question worth
asking. So `node tools/mutation-check.js` breaks each defence in the table above
on purpose, one at a time, against a copy of the repository, and requires the
**named** test to go red:

```
23 mutations, each against a copy of the repository

CAUGHT  replay: spend the nonce before verifying, so junk burns a real challenge
CAUGHT  replay: never spend the nonce at all
CAUGHT  replay: make the nonce spend a read followed by a write
CAUGHT  binding: drop the method
CAUGHT  binding: drop the query string, keeping only the pathname
CAUGHT  binding: drop the body hash
CAUGHT  binding: drop the domain, so two services sharing a store accept each other
CAUGHT  binding: let a caller-supplied option override the deployment domain and store
CAUGHT  binding: hash a value with no canonical form as the word undefined
CAUGHT  binding: drop the protocol tag from the signed message
CAUGHT  expiry: stop checking it
CAUGHT  identity: stop checking the challenge was issued to this wallet
CAUGHT  addresses: check length in characters instead of bytes
CAUGHT  availability: remove the signature length guard
CAUGHT  availability: remove the canonical hash depth cap
CAUGHT  payment: compare amounts as strings instead of decimals
CAUGHT  payment: stop checking the challenge belongs to this payer
CAUGHT  payment: check the request binding AFTER the already-settled shortcut
CAUGHT  payment: let the payload choose the reference the verifier is asked about
CAUGHT  payment: let the payload choose the destination the verifier is asked about
CAUGHT  idempotency: read a missing settledAt as though the challenge were already credited
CAUGHT  idempotency: make settlement a read followed by a write
CAUGHT  idempotency: make the claim mutex a read followed by a write

23 of 23 caught.
```

Two of those mutations were MISSED the first time it was run, which is the point
of running it. One test was passing because a two million character all-`1`
signature takes the base58 leading-zero fast path and returned in six
milliseconds whether the length guard existed or not. Another asserted
`RangeError` where a stack overflow is also a `RangeError`. Both assertions are
stronger now, and the comments in those tests say why.

The first row is the plainest one. Replace the single line that spends the nonce
with `const spent = true;` and four named tests go red, including the one that
runs over real HTTP. A replay test that still passed after that would be
decoration.

### The names

Because "well tested" is not evidence and a list is:

**Replay and concurrency**
- the same signature presented twice is refused the second time
- two identical presentations arriving together: exactly one wins
- eight identical presentations arriving together: still exactly one wins
- REPLAY over the wire: the second use of one credential is refused
- CONCURRENT: two presentations of one payment settle exactly once
- CONCURRENT: eight presentations still settle exactly once
- CONCURRENT: three claims on one settled payment, exactly one wins
- markNonceUsed is atomic under concurrent callers *(store contract)*
- markPaymentSettled is atomic under concurrent callers *(store contract)*
- markPaymentClaimed is atomic under concurrent callers *(store contract)*

**The request binding**
- WRONG METHOD: a signature issued for GET does not authorise POST
- WRONG PATH: a signature issued for one path does not authorise another
- WRONG PATH: the query string is part of the binding
- WRONG BODY: a signature issued for one body cannot carry a different one
- WRONG BODY: a body added to a challenge issued for none is refused
- WRONG DOMAIN: a challenge from another service sharing the store is refused
- a caller-supplied domain cannot replace the one the deployment was built with
- a caller-supplied store cannot replace the one the deployment was built with
- a body swapped after signing is refused *(over HTTP)*
- a credential for one endpoint is refused at another *(over HTTP)*
- refuses a body it could not read rather than hashing it as empty
- refuses an unreadable chunked body, which declares no length at all

**Forgery and expiry**
- a valid signature from another key over the right message is refused
- a challenge cannot be presented by the wallet it was not issued to
- UNKNOWN NONCE: a nonce the server never issued is refused
- a program-derived address cannot authenticate, because it cannot sign
- junk in any credential field is a refusal, never a throw
- an enormous signature is refused without being decoded
- a challenge past its expiry is refused
- a challenge is refused at the exact moment it expires, not one tick later
- an expired challenge is not spent by the attempt, so it cannot be spent later either
- expiry is compared as a number, so a record that round-tripped through JSON still expires
- a non-numeric TTL falls back to the default rather than becoming NaN

**Verify before spend**
- a stranger cannot burn a legitimate challenge by presenting junk against it
- a wrong-request presentation does not spend the challenge either

**Payment**
- names the CAIP-2 network, the asset, the exact amount and the destination
- each challenge mints its own reference, so one payment cannot answer two
- every argument comes from the record, not from the caller
- a payload that names its own destination, asset and reference steers nothing
- an amount the caller puts in the request changes nothing
- a SETTLED challenge cannot be re-presented with a different request
- a payload nested past the depth limit is refused, not a stack overflow
- a request that refers to itself is refused rather than recursing forever
- a value with no canonical form is refused rather than hashed as the word undefined
- a store that drops null fields does not turn settlement into an exception
- the request payload is fingerprinted, never stored
- the amount stays a decimal string and is never turned into a float
- UNDERPAID: a reported amount below the quote is refused, and 9.9 is not more than 10
- overpaying is accepted and recorded as what was actually paid
- REQUEST MISMATCH: a different request cannot be presented at this price
- key order in the resent request does not matter, its content does
- a challenge issued to another wallet is refused before the verifier is called
- a verifier that throws is a refusal, not a crash
- an expired quote is refused, and says the money is not lost
- the same proof twice credits once and returns the same receipt
- one payment can be claimed for exactly one delivery
- an unsettled payment cannot be claimed at all
- settling without a verifier throws, because there is no safe default
- another agent cannot settle a challenge issued to this one *(over HTTP)*
- an unpaid challenge presented as if paid is refused with 402, not delivered *(over HTTP)*
- presenting the same payment again returns the same delivery, not a second one *(over HTTP)*

**Primitives**
- matches published vectors, so the alphabet and the order are not merely self-consistent
- the all-zero address is 32 zero bytes, not an empty decode
- round-trips 500 random 32-byte keys
- round-trips keys with leading zero bytes, which encode to fewer than 44 characters
- rejects characters outside the alphabet rather than decoding them as zero
- a path carrying a newline is refused, so no field can forge another
- two different dates do not hash the same
- catches a read-then-write store, which is the mistake it exists for

Run `npm run example` for the whole exchange end to end on one machine, refusals
included.

---

## What is NOT proven

This section is longer than most, on purpose. A README that overclaims is worse
than no README.

**No real wallet has ever signed anything here.** Every signature in the tests
and the examples comes from a `node:crypto` Ed25519 keypair. That is genuinely
what a Solana address is, and the verification is real, but no Phantom, no
Backpack, no Solflare, no Ledger, and no wallet adapter has been near this code.
If your wallet's `signMessage` differs in encoding from `bs58.encode(raw64Bytes)`,
you will find out before this library does.

**No third party has audited it.** It has had one adversarial review pass, which
found the `createAgent402` override hole listed in the threat model and three
smaller defects, all fixed and all now covered by a test and a mutation. A review
pass is not an audit, and nobody with a security practice behind them has looked
at this.

**It has never settled a real payment.** The chain is never read. `verifyPayment`
is yours, and the 402 half is exactly as good as that function: every test in
this repository stubs it, and a stub proves the plumbing around a chain read, not
the chain read.

**Concurrency is proven in one process, against the in-memory store.** The
conditional-write shape is real and the tests catch a read-then-write store. They
say nothing about whether *your* Postgres, Redis or DynamoDB store is atomic.
That is what `checkStoreContract` is for, and it is on you to run it.

**It is not Coinbase's x402.** It shares the status code and the idea of a
machine-readable challenge. The wire format, the scheme name and the signature
scheme are this library's own. A client written for one will not parse the other.

**Ed25519 semantics are inherited from Node and OpenSSL.** Malleability and
small-order-point edge cases have not been independently tested here.

**The base58 implementation is sixty lines and mine.** It matches published
vectors and round-trips, and it has not been differentially fuzzed against a
reference implementation.

**There is no rate limiting.** The challenge endpoint is unauthenticated by
necessity, because it is what an agent calls before it can prove anything, and a
wallet costs nothing to generate. Meter it by IP, upstream, or you have a free
write endpoint.

**Nothing purges automatically.** `purgeAuthChallenges` and
`purgePaymentChallenges` exist and are never called for you. A library that
starts background timers in your process is a library you cannot reason about.
Schedule them or the tables grow forever.

**Only the three credential headers and the request line are authenticated.**
Every other header is outside the signature. If something in a header carries
authority, put it in the path or the body.

**One argument can undo the body binding, and nothing here would notice.**
`verifyAuthChallenge` takes `bodySha256` for callers that hashed a stream
instead of buffering it, and it wins over `body`. Fill it from a header, or from
anything else the client sent, and you have handed the client the binding: every
test in this repository still passes while a signature obtained for one payload
carries any other. Compute it yourself, over the bytes that arrived, or pass
`body` and let the library hash it.

**Clock skew is not handled.** Expiry is compared against the verifier's own
clock. Two minutes of TTL against a server whose clock is three minutes off will
refuse every honest agent.

**No replay protection across a store reset.** Restarting with an empty store
makes every unexpired outstanding challenge unusable, which is safe, and makes
nothing previously spent reusable, because the records are gone with it.

**The mutation check proves coverage, not correctness.** Nineteen deliberate
breakages are nineteen breakages somebody thought of. A bug nobody imagined has
no mutation and no test, and this repository cannot tell you about it.

---

## Layout

```
src/base58.js             encode and decode, no dependency
src/ed25519.js            verification against a base58 address, via node:crypto
src/message.js            the signed message, canonical hashing, request validation
src/decimal.js            money as strings, compared without floats
src/ttl.js                one millisecond parser, so two copies cannot disagree
src/auth.js               issue and verify a request-bound challenge
src/payment.js            the 402 challenge, settlement, and the claim mutex
src/store.js              the store contract and MemoryStore
src/storeContract.js      hold any store to that contract
src/adapters/express.js   optional, imports nothing from Express
examples/server.js        a priced API in node:http, no framework
examples/agent.js         the client half, the file an agent author copies
examples/fake-chain.js    a stand-in for Solana, loudly labelled as one
examples/run.js           the whole exchange end to end, npm run example
tools/mutation-check.js   break each defence, check a named test notices
```

ESM, Node 20 or later. ESM because this is a new library with no legacy
consumers, because `node:test` and the runtime need no transpiler for it, and
because CommonJS callers on Node 20.19 and later can `require()` it anyway.

---

## Licence

MIT.
