# n8n Nodes Rust Guard

Three nodes for a self-hosted n8n: one verifies the signature on an incoming webhook, one sanitises a prompt before it reaches a local model, and one calls the Wident Security API with authentication.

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


An n8n instance ends up holding the keys to everything it automates. These three jobs are the ones that should not be done in a Function node, because a mistake in pasted JavaScript is a mistake nobody reviews.

## Features

- **Verify Signature** — HMAC-SHA256 or Ed25519 over the raw body, compared in constant time, with a replay window. The flow stops on a bad signature, so nothing downstream sees an unverified payload.
- **Sanitise Prompt** — masks personal data, cloud credentials and tokens before a prompt leaves the flow for a local model.
- **Security API** — authenticated calls to the Wident Security API, with the credential stored in n8n rather than in a header expression.
- Ed25519 JWT validation inside the flow, with no HTTP round trip to an authorisation server.
- No external telemetry. The nodes call the upstream you configure and nothing else.

## Requirements

- n8n 1.60 or newer
- Node.js 20 or newer

## Install

In n8n: **Settings**, **Community nodes**, **Install**, then `@wident/n8n-nodes-rust-guard`.

On the host:

```sh
npm install @wident/n8n-nodes-rust-guard
```

## Use

```
Webhook -> Verify Signature -> Sanitise Prompt -> Ollama -> Slack
```

## Develop

```sh
npm install
npm run build
npm run lint
```

Link the built package into a local n8n with `npm link` and restart n8n to pick up the nodes.

## Tests

```sh
npm test
```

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
