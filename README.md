# n8n Nodes Rust Guard

Three nodes for a self-hosted n8n: one verifies the signature on an incoming
webhook or an EdDSA token, one masks personal data and credentials in a prompt
before it reaches a local model, and one calls a self-hosted
[Rust Guard](https://github.com/widentonline/llm-guard-rs) with its credentials
kept out of the workflow.

<p align="center">
  <a href="https://webdirect.dev"><img src="docs/logos/webdirect.png" alt="WebDirect" height="72"></a>
  &nbsp;&nbsp;
  <a href="https://teninvent.ro"><img src="docs/logos/teninvent.png" alt="TEN INVENT" height="72"></a>
</p>

<p align="center">
  Created by <a href="https://webdirect.dev">WebDirect</a> and <a href="https://teninvent.ro">TEN INVENT</a>.<br>
  Contact <a href="mailto:office@webdirect.dev">office@webdirect.dev</a>
  · <a href="mailto:office@teninvent.ro">office@teninvent.ro</a>
</p>

An n8n instance ends up holding the keys to everything it automates. These
three jobs are the ones that should not be done in a Code node, because a
mistake in pasted JavaScript is a mistake nobody reviews: a signature compared
with `===`, a timestamp nobody checked, an API key pasted into a header
expression and then exported with the workflow.

## What they do

### Rust Guard Verify

One node, three operations, all of them local — no call to an authorisation
server, no JWKS fetch, no `kid` to resolve, so nothing an attacker controls can
decide which key is used.

- **HMAC** over the raw body, SHA-256 or SHA-512, compared with
  `crypto.timingSafeEqual`.
- **Ed25519**, a detached signature over the raw body.
- **EdDSA token**, an Ed25519-signed JWT with its claims checked.

Presets for the senders a self-hosted n8n actually receives webhooks from. Each
one is the encoding, the prefix, the string that gets signed and the header
names — no code:

| Sender | Signed string | Encoding | Headers |
| --- | --- | --- | --- |
| GitHub | `{body}`, prefixed `sha256=` | hex | `X-Hub-Signature-256` |
| Stripe | `{timestamp}.{body}` | hex | `Stripe-Signature`, parsed |
| Slack | `v0:{timestamp}:{body}`, prefixed `v0=` | hex | `X-Slack-Signature`, `X-Slack-Request-Timestamp` |
| Shopify | `{body}` | base64 | `X-Shopify-Hmac-Sha256` |
| Discord | `{timestamp}{body}` (Ed25519) | hex | `X-Signature-Ed25519`, `X-Signature-Timestamp` |

Anything else is **Custom**: write the signed string as a template using
`{body}` and `{timestamp}`, pick the encoding and the prefix, and the node
handles a sender it has never heard of. A template containing `{timestamp}`
turns the replay window on, two-sided — a timestamp far in the future is as
suspect as one far in the past.

Two details that are easy to get wrong and are handled here:

- **Stripe sends several `v1` signatures** while an endpoint secret is being
  rotated, one per active secret. Each is tried, so a rotation is invisible to
  the flow rather than a window of failures.
- **A repeated signature header is refused**, not resolved. Taking the first of
  two values lets a sender append a valid-looking one next to a real one.

### Rust Guard Sanitise

Masks what should not reach a model's context, and catches an instruction
addressed to the model rather than to the reader.

- 18 categories over 23 patterns: email, phone, IP, card number, IBAN, AWS key
  id, AWS secret and session token, Google, GitHub, OpenAI, Anthropic, Slack
  and Stripe keys, private key blocks, JWTs and bearer values.
- Card numbers are checked with Luhn **and** against the issuer ranges; IBANs
  with the ISO 13616 mod-97 check. Without those a sixteen-digit order number
  is a card and every `DE89…` string is an account.
- 66 injection phrases, matched case-insensitively, leftmost-longest, plus
  whatever the node is configured with. Chat-template markers
  (`<|im_start|>`, `### system:`) are in the list: a user's text should never
  contain them, so one arriving inside content is an attempt to close the turn
  and open a new one.
- **Chat Messages** mode scans the content of every message, not just the
  user's last. An instruction arriving inside a retrieved document is the shape
  indirect injection takes, and that document is one of those messages.

A masked value is replaced by a stable placeholder — `[REDACTED_EMAIL]`,
`[REDACTED_AWS_KEY]` — and never appears in the report. A finding carries the
category, the group, the severity, the span and the first 16 hex characters of
the SHA-256 of the value: enough to tell "the same key again" from "a different
key", and not enough to recover one. The report is safe to log, which is the
point; a log line holding the key it redacted is the same leak one step later.

An injection phrase is reported and **left where it is**. Rewriting it would
leave a prompt that reads as if the instruction had been accepted and then
lost, so the node stops the flow by default and the decision is the flow's.

### Rust Guard API

An authenticated client for a self-hosted
[`llm-guard-rs`](https://github.com/widentonline/llm-guard-rs) in front of
Ollama or vLLM: a chat completion through the guard, or `/healthz`. The base
URL, the bearer token and the tenant live in an n8n credential, which is the
reason to use it rather than the HTTP Request node — a credential is encrypted
at rest and does not travel in the workflow JSON that gets exported, shared or
committed.

It calls the base URL in that credential and nothing else. No hosted endpoint,
no default host, no telemetry.

### Without n8n

The nodes are thin adapters: they read parameters, call the logic, and write the
result onto an item. Everything that decides a verdict is in `src` and is the
package's entry point, so a service that wants the same answers in its own code
imports it and never loads `n8n-workflow`:

```ts
import { Guard, verifyHmac, PRESETS } from '@widentonline/n8n-nodes-rust-guard';

const guard = new Guard({ groups: ['cloud_credential', 'injection'] });
const { text, injection } = guard.sanitise(prompt);
```

## What they do not do

- **There is no hosted Wident Security API.** An earlier draft of this README
  described one; the third node calls a guard you run yourself instead.
- **EdDSA tokens only.** No RS256, ES256 or HS256. The algorithm is fixed by
  the node and never read from the token, which is the algorithm-confusion bug
  — a token arriving as `HS256` would otherwise verify with the public key as
  the shared secret.
- **No JWKS, no `kid`, no key rotation endpoint.** One public key, from a
  credential.
- **The masker is a port, not a binding.** It is an independent TypeScript
  implementation of the `llm-guard-rs` rule set, with the same category names
  and the same placeholders, so a flow can move between the two. The phrase
  list is generated from the Rust source rather than retyped. It runs one pass
  per pattern where the Rust version runs one over all of them — irrelevant at
  the volume a flow handles, and not a claim to the same throughput.
- **No token budgets.** `llm-guard-rs` charges per-tenant quotas; this does
  not. Use the API node against a guard for that.
- **No streaming** from the API node, and no retries.
- **The credentials are ordinary n8n credentials.** n8n's own HTTP Request node
  can read any credential type an instance holds, this package's included.
- **The sanitiser is not a classifier.** The phrase list is deliberately
  specific and will miss paraphrases: a phrase that fires on ordinary prose
  gets the whole guard turned off, which is worse than a phrase that is
  missing. Add your own.

## Requirements

- n8n 1.80 or newer
- Node.js 20.19 or newer for the package itself. n8n 2.x requires Node 24, so
  in practice the n8n you run decides.

## Install

Published as `@widentonline/n8n-nodes-rust-guard`. The scope is the GitHub
organisation, not a `@wident` one.

From the n8n UI, on a self-hosted instance: **Settings -> Community nodes ->
Install**, and enter the package name:

```
@widentonline/n8n-nodes-rust-guard
```

Or from npm, into the custom extensions directory:

```sh
mkdir -p ~/.n8n/custom
npm --prefix ~/.n8n/custom install @widentonline/n8n-nodes-rust-guard
```

Or from source, which is what you want if you are changing it:

```sh
git clone https://github.com/widentonline/n8n-nodes-rust-guard
cd n8n-nodes-rust-guard
npm install
npm run build
npm link
npm --prefix ~/.n8n/custom link @widentonline/n8n-nodes-rust-guard
```

Restart n8n in every case; community nodes are read at startup.

## Use

```
Webhook (Raw Body on) -> Rust Guard Verify -> Rust Guard Sanitise -> Ollama -> Slack
```

### Verify a signature

**Turn on Raw Body in the Webhook node.** A signature is over the bytes that
arrived. With Raw Body off, n8n hands over a parsed object, and re-serialising
it changes the whitespace and the key order, so the signature will never match
— there is a test in this repository that asserts exactly that failure. With
Raw Body on, the bytes are in the binary property `data`, which is what the
node reads by default.

Pick the sender, leave **Signature Source** on *Headers of This Item*, and the
node reads that sender's own header names, case-insensitively.

The verdict is written to `rustGuard` on the outgoing item:

```json
{ "operation": "hmac", "verified": true }
```

```json
{ "operation": "hmac", "verified": false, "reason": "signature_mismatch" }
```

By default a failure **stops the flow**, so nothing downstream ever sees an
unverified item. Set **On Failure** to *Pass the Item On* to route it with an
IF node instead.

| `reason` | What happened |
| --- | --- |
| `malformed_signature` | Not a signature in the expected encoding, or the wrong length. Checked strictly: `Buffer.from` silently drops what it cannot read, which would turn a corrupt signature into a mismatch. |
| `signature_mismatch` | A signature over different bytes, or made with another key. |
| `timestamp_missing` | The scheme signs a timestamp and none arrived. Checked before the digest. |
| `timestamp_malformed` | Not Unix seconds, Unix milliseconds or an instant `Date` parses. |
| `timestamp_outside_window` | Verified, but older or newer than the replay window. Reported only after the signature matched, so a sender with the wrong key learns nothing about this host's clock. |
| `malformed_public_key` | Not a PEM, nor 32 bytes of hex or base64. |

### Verify an EdDSA token

The public key goes in a credential as PEM, or as the raw 32 bytes in hex or
base64 — Discord publishes its application public key as hex, so no conversion
is needed. A leading `Bearer ` on the token is removed, so the
`Authorization` header goes in as it is.

`exp` is required unless you turn that off: a token with no expiry never stops
being valid. `nbf` and `iat` are honoured, with the configured leeway for clock
skew, and `iss`, `aud` and `sub` are checked when set. An `aud` array is
checked member by member.

On success the claims come through:

```json
{
  "operation": "jwt",
  "verified": true,
  "header": { "alg": "EdDSA", "typ": "JWT" },
  "claims": { "sub": "svc-orders", "exp": 1796299800 }
}
```

Failures: `malformed_token`, `unexpected_algorithm`, `signature_mismatch`,
`missing_expiry`, `expired`, `not_yet_valid`, `issued_in_the_future`,
`issuer_mismatch`, `audience_mismatch`, `subject_mismatch`.

### Sanitise a prompt

The sanitised text goes to `sanitised` (rename it if you like) and the report
to `rustGuard`:

```json
{
  "sanitised": "mail [REDACTED_EMAIL] about [REDACTED_AWS_KEY]",
  "rustGuard": {
    "mode": "text",
    "masked": true,
    "injection": false,
    "findingCount": 2,
    "findings": [
      {
        "category": "email",
        "group": "pii",
        "severity": "medium",
        "start": 5,
        "end": 20,
        "fingerprint": "6c8b1a0f2d4e7a93"
      },
      {
        "category": "aws_access_key_id",
        "group": "cloud_credential",
        "severity": "critical",
        "start": 27,
        "end": 47,
        "fingerprint": "0a19e7b4cc520f6d"
      }
    ]
  }
}
```

**Act On** chooses the families: personal data, cloud credentials, tokens,
prompt injection. A family left out is not looked for at all. **Minimum
Severity** leaves anything milder in the text — an IP address is identifying in
context but is also in every traceroute a developer pastes.

Overlaps are resolved to the most serious reading of each span, then the
longest. So `Authorization: Bearer eyJ…` masks as one bearer token rather than
as the JWT inside it, and `sk-ant-…` reads as an Anthropic key rather than an
OpenAI one.

In **Chat Messages** mode the output is the array with each `content`
sanitised, every other field untouched, and each finding carries the index of
the message it came from.

### Call a self-hosted guard

Set the base URL and, if the guard wants one, a token. The credential's test
button calls `/healthz`, which is the one route the guard answers itself —
everything else it forwards, so it is the only route that tells you the guard
is up rather than telling you about the model behind it.

**Path** defaults to `/v1/chat/completions`. **Extra Body Fields** is merged
into the request, because the guard forwards whatever it does not model, so a
field this node has never heard of reaches the inference server untouched.

## Develop

```sh
npm install
npm run check     # format, lint, build, test
```

The build comes before the tests because one of them reads `dist` the way n8n's
loader does, and a fresh clone has none.

`npm run lint` runs `eslint-plugin-n8n-nodes-base`, which is the only lint that
knows what a node description should look like. Four of its credential rules
are turned off in `eslint.config.mjs`, with the reason beside each: they assume
a credential holds an API token, and an HMAC secret and an Ed25519 public key
are not that.

## Tests

```sh
npm test          # 128 tests
```

They are arranged so that almost nothing needs n8n to run:

- The verifier takes its clock as an argument, so the replay window is tested
  at the boundary rather than by sleeping.
- Every signature in the tests is produced with `crypto.createHmac` or
  `crypto.sign`, following each provider's documented recipe. That is not a
  known-answer test of HMAC or Ed25519 — those primitives are Node's. What it
  tests is the part this package implements: which bytes get signed, which
  prefix comes off, how the digest is encoded, when the window closes.
- The one genuinely independent check: a raw 32-byte key wrapped by this
  package must produce DER byte-identical to what Node exports from the same
  key as PEM. A wrong SPKI header would otherwise verify against keys this
  package built and nothing real.
- The nodes are run through a fake `IExecuteFunctions`, so the parameter names,
  the credential names and the `displayOptions` wiring are covered. Those are
  what a refactor breaks, because nothing but a running n8n reads them.
- One test loads the built `dist` the way n8n's loader does — the paths in the
  `n8n` block of `package.json`, the classes behind them, the icons beside
  them. A wrong path there makes a node that simply never appears.

Beyond the suite, the built package has been loaded by n8n's own
`PackageDirectoryLoader` from `n8n-core` 3.4.2, which is the code n8n runs at
startup. It registers all three nodes and all three credentials with no
loading errors, and every `iconUrl` it rewrites resolves on disk:

```
known node types:       rustGuardVerify, rustGuardSanitise, rustGuardApi
known credential types: rustGuardHmacSecret, rustGuardPublicKey, rustGuardApi
load errors:            []
```

That is not the same as a run inside n8n with a browser in front of it, which
has not been done: n8n 2.x wants Node 24 and this machine has 22.

## Security

A security problem does not go in an issue. Write to
[security@wident.online](mailto:security@wident.online), or use the form at
[wident.online/security](https://wident.online/security#reporting). The key and
the policy are at
[wident.online/.well-known/security.txt](https://wident.online/.well-known/security.txt).
A reply comes within 72 hours, and the advisory is published once a patch
exists.

## License

MIT.
