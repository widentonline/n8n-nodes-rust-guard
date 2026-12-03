import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import { PRESETS, parseStripeSignature, header } from '../src/presets';
import { buildSignedString, checkTimestamp, decodeSignature, verifyHmac } from '../src/verify';

/**
 * Every signature below is produced with `crypto.createHmac`, following the
 * recipe in each provider's own documentation.
 *
 * That is not a known-answer test of HMAC — the primitive is Node's, and these
 * tests would not catch a fault in it. What they do test is the part this
 * package actually implements: which bytes get signed, which prefix comes off
 * the front, how the digest is encoded, and when a timestamp puts the request
 * outside the window. Those are where a verifier goes wrong.
 */
const SECRET = 'it-was-a-dark-and-stormy-night';
const BODY = Buffer.from('{"action":"opened","number":1347}', 'utf8');

function sign(template: string, timestamp?: string, encoding: 'hex' | 'base64' = 'hex'): string {
	return createHmac('sha256', SECRET)
		.update(
			buildSignedString(
				template,
				timestamp === undefined ? { body: BODY } : { body: BODY, timestamp },
			),
		)
		.digest(encoding);
}

function request(overrides: Record<string, unknown> = {}) {
	return {
		body: BODY,
		secret: SECRET,
		algorithm: 'sha256' as const,
		encoding: 'hex' as const,
		prefix: '',
		template: '{body}',
		toleranceSeconds: 300,
		signature: sign('{body}'),
		...overrides,
	};
}

describe('github', () => {
	const preset = PRESETS.github;

	it('accepts a signature written the way GitHub writes it', () => {
		const signature = `sha256=${sign(preset.template)}`;

		expect(verifyHmac(request({ ...preset, signature }))).toEqual({ valid: true });
	});

	it('refuses the same digest without the prefix the preset expects', () => {
		// The prefix is not optional: a sender that stopped sending it is a
		// sender whose scheme changed, and guessing would mask that.
		const signature = sign(preset.template);
		const verdict = verifyHmac(request({ ...preset, signature: `sha512=${signature}` }));

		expect(verdict).toEqual({ valid: false, reason: 'malformed_signature' });
	});

	it('refuses a signature made with another secret', () => {
		const signature = `sha256=${createHmac('sha256', 'not-the-secret').update(BODY).digest('hex')}`;

		expect(verifyHmac(request({ ...preset, signature }))).toEqual({
			valid: false,
			reason: 'signature_mismatch',
		});
	});

	it('refuses a signature over a body that has been re-serialised', () => {
		// The whole reason the node insists on the raw body: same JSON, same
		// meaning, different bytes.
		const reserialised = Buffer.from(JSON.stringify(JSON.parse(BODY.toString('utf8')), null, 2));
		const signature = `sha256=${sign(preset.template)}`;

		expect(verifyHmac(request({ ...preset, signature, body: reserialised }))).toEqual({
			valid: false,
			reason: 'signature_mismatch',
		});
	});

	it('refuses a signature that is not hex at all', () => {
		for (const signature of ['sha256=', 'sha256=zzzz', 'sha256=abc', 'sha256=' + 'a'.repeat(63)]) {
			expect(verifyHmac(request({ ...preset, signature })).valid, signature).toBe(false);
		}
	});
});

describe('shopify', () => {
	it('accepts a base64 digest', () => {
		const preset = PRESETS.shopify;
		const signature = sign(preset.template, undefined, 'base64');

		expect(verifyHmac(request({ ...preset, signature }))).toEqual({ valid: true });
	});

	it('refuses the hex spelling of a correct digest', () => {
		const preset = PRESETS.shopify;

		expect(verifyHmac(request({ ...preset, signature: sign(preset.template) })).valid).toBe(false);
	});
});

describe('slack', () => {
	const preset = PRESETS.slack;
	const now = new Date('2026-12-03T12:00:00Z');
	const timestamp = String(Math.floor(now.getTime() / 1000));

	it('signs the version, the timestamp and the body', () => {
		const signature = `v0=${sign(preset.template, timestamp)}`;
		const verdict = verifyHmac(request({ ...preset, signature, timestamp, now }));

		expect(verdict).toEqual({ valid: true, skewSeconds: 0 });
	});

	it('refuses a replay of a correctly signed request', () => {
		const signature = `v0=${sign(preset.template, timestamp)}`;
		const later = new Date(now.getTime() + 3600 * 1000);

		expect(verifyHmac(request({ ...preset, signature, timestamp, now: later }))).toEqual({
			valid: false,
			reason: 'timestamp_outside_window',
		});
	});

	it('refuses a timestamp from the future as readily as one from the past', () => {
		const signature = `v0=${sign(preset.template, timestamp)}`;
		const earlier = new Date(now.getTime() - 3600 * 1000);

		expect(verifyHmac(request({ ...preset, signature, timestamp, now: earlier }))).toEqual({
			valid: false,
			reason: 'timestamp_outside_window',
		});
	});

	it('refuses a request whose signed string needs a timestamp that never came', () => {
		const signature = `v0=${sign(preset.template, timestamp)}`;

		expect(verifyHmac(request({ ...preset, signature, timestamp: undefined, now }))).toEqual({
			valid: false,
			reason: 'timestamp_missing',
		});
	});

	it('will not take a timestamp the sender did not sign', () => {
		// Moving the timestamp moves the signed string, so a replay that rewrites
		// the header to a fresh value fails on the signature.
		const signature = `v0=${sign(preset.template, timestamp)}`;
		const rewritten = String(Math.floor(now.getTime() / 1000) + 10);

		expect(verifyHmac(request({ ...preset, signature, timestamp: rewritten, now }))).toEqual({
			valid: false,
			reason: 'signature_mismatch',
		});
	});
});

describe('stripe', () => {
	const preset = PRESETS.stripe;
	const now = new Date('2026-12-03T12:00:00Z');
	const timestamp = String(Math.floor(now.getTime() / 1000));

	it('signs the timestamp and the body joined with a dot', () => {
		const signature = sign(preset.template, timestamp);

		expect(verifyHmac(request({ ...preset, signature, timestamp, now }))).toEqual({
			valid: true,
			skewSeconds: 0,
		});
	});

	it('reads the timestamp and every v1 out of one header', () => {
		const parsed = parseStripeSignature('t=1700000000,v1=aaa,v1=bbb,v0=ccc');

		expect(parsed.timestamp).toBe('1700000000');
		expect(parsed.signatures).toEqual(['aaa', 'bbb']);
	});

	it('ignores v0, which is a different scheme over a different string', () => {
		expect(parseStripeSignature('t=1,v0=old').signatures).toEqual([]);
	});

	it('survives a header it cannot parse', () => {
		expect(parseStripeSignature('garbage')).toEqual({ signatures: [] });
	});
});

describe('headers', () => {
	it('reads a name in any case, because not every producer lower-cases', () => {
		expect(header({ 'X-Hub-Signature-256': 'sha256=abc' }, 'x-hub-signature-256')).toBe(
			'sha256=abc',
		);
	});

	it('refuses a header that arrived twice', () => {
		// Taking the first would let a sender append a second, valid-looking
		// value next to a real one.
		expect(header({ 'x-hub-signature-256': ['a', 'b'] }, 'x-hub-signature-256')).toBeUndefined();
		expect(header({ 'x-hub-signature-256': ['a'] }, 'x-hub-signature-256')).toBe('a');
	});

	it('returns nothing for a missing header or a missing object', () => {
		expect(header({}, 'x-hub-signature-256')).toBeUndefined();
		expect(header(undefined, 'x-hub-signature-256')).toBeUndefined();
		expect(header('not an object', 'x-hub-signature-256')).toBeUndefined();
	});
});

describe('signed string', () => {
	it('substitutes both placeholders and keeps everything else literal', () => {
		const built = buildSignedString('v0:{timestamp}:{body}', {
			body: Buffer.from('payload'),
			timestamp: '1700000000',
		});

		expect(built.toString('utf8')).toBe('v0:1700000000:payload');
	});

	it('splices the body in as bytes, not through a string', () => {
		// A body that is not valid UTF-8 must sign as the bytes that arrived; a
		// round trip through a string would turn these into U+FFFD.
		const body = Buffer.from([0xff, 0xfe, 0x00, 0x41]);
		const built = buildSignedString('{body}', { body });

		expect(built.equals(body)).toBe(true);
	});

	it('writes an absent timestamp as nothing rather than "undefined"', () => {
		expect(buildSignedString('{timestamp}.{body}', { body: Buffer.from('x') }).toString()).toBe(
			'.x',
		);
	});

	it('handles a template with no placeholder and one with nothing else', () => {
		expect(buildSignedString('constant', { body: Buffer.from('x') }).toString()).toBe('constant');
		expect(buildSignedString('{body}', { body: Buffer.from('x') }).toString()).toBe('x');
	});
});

describe('timestamps', () => {
	const now = new Date('2026-12-03T12:00:00Z');

	it('reads Unix seconds, Unix milliseconds and ISO 8601 alike', () => {
		for (const spelling of ['1796299200', '1796299200000', '2026-12-03T12:00:00Z']) {
			expect(checkTimestamp(spelling, 300, now), spelling).toEqual({ ok: true, skewSeconds: 0 });
		}
	});

	it('rejects what is not a timestamp', () => {
		for (const spelling of ['', '   ', 'yesterday', 'NaN']) {
			expect(checkTimestamp(spelling, 300, now).ok, spelling).toBe(false);
		}
	});

	it('treats the tolerance as inclusive at the boundary', () => {
		const edge = new Date(now.getTime() + 300_000);

		expect(checkTimestamp('1796299200', 300, edge).ok).toBe(true);
		expect(checkTimestamp('1796299200', 300, new Date(edge.getTime() + 1)).ok).toBe(false);
	});
});

describe('signature decoding', () => {
	it('refuses what a lenient decoder would silently accept', () => {
		// `Buffer.from` drops whatever it cannot read, so each of these would
		// decode to a short buffer and fail as a mismatch rather than as the
		// malformed signature it is.
		expect(decodeSignature('ab!cd', 'hex')).toBeUndefined();
		expect(decodeSignature('abc', 'hex')).toBeUndefined();
		expect(decodeSignature('a', 'base64')).toBeUndefined();
		expect(decodeSignature('ab*cd', 'base64')).toBeUndefined();
		expect(decodeSignature('ab-_', 'base64')).toBeUndefined();
		expect(decodeSignature('ab+/', 'base64url')).toBeUndefined();
		expect(decodeSignature('', 'hex')).toBeUndefined();
	});

	it('decodes each encoding to the same bytes', () => {
		const bytes = Buffer.from([0xfb, 0xff, 0x00, 0x10]);

		expect(decodeSignature(bytes.toString('hex'), 'hex')?.equals(bytes)).toBe(true);
		expect(decodeSignature(bytes.toString('base64'), 'base64')?.equals(bytes)).toBe(true);
		expect(decodeSignature(bytes.toString('base64url'), 'base64url')?.equals(bytes)).toBe(true);
	});
});

describe('algorithms', () => {
	it('verifies SHA-512 and refuses a SHA-256 digest in its place', () => {
		const signature = createHmac('sha512', SECRET).update(BODY).digest('hex');

		expect(verifyHmac(request({ algorithm: 'sha512', signature }))).toEqual({ valid: true });
		expect(verifyHmac(request({ algorithm: 'sha512', signature: sign('{body}') })).valid).toBe(
			false,
		);
	});
});
