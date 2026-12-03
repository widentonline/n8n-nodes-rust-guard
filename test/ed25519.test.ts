import {
	createPublicKey,
	generateKeyPairSync,
	type KeyObject,
	sign as signWith,
} from 'node:crypto';
import { describe, expect, it } from 'vitest';

import { PRESETS } from '../src/presets';
import { buildSignedString, publicKeyFrom, verifyEd25519, verifyJwt } from '../src/verify';

const pair = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('ed25519');

const PEM = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
const RAW = rawBytes(pair.publicKey);
const BODY = Buffer.from('{"type":1}', 'utf8');

/** The 32 key bytes, taken off the end of the DER that Node itself produces. */
function rawBytes(key: KeyObject): Buffer {
	const der = key.export({ type: 'spki', format: 'der' });

	return der.subarray(der.length - 32);
}

function sign(message: Buffer, key = pair.privateKey): string {
	return signWith(null, message, key).toString('hex');
}

function request(overrides: Record<string, unknown> = {}) {
	return {
		body: BODY,
		publicKey: PEM,
		encoding: 'hex' as const,
		prefix: '',
		template: '{body}',
		toleranceSeconds: 300,
		signature: sign(BODY),
		...overrides,
	};
}

describe('key material', () => {
	it('wraps a raw key into the same DER that Node exports from the PEM', () => {
		// The one independent check available offline: my SPKI header plus the 32
		// bytes must be byte-identical to what Node produces for the same key. If
		// the header were wrong, every signature would still verify against keys
		// this package built — and none against a real one.
		const mine = publicKeyFrom(RAW.toString('hex')).export({ type: 'spki', format: 'der' });
		const theirs = createPublicKey(PEM).export({ type: 'spki', format: 'der' });

		expect(mine.equals(theirs)).toBe(true);
	});

	it('takes a key as PEM, hex or base64', () => {
		for (const material of [PEM, RAW.toString('hex'), RAW.toString('base64')]) {
			expect(verifyEd25519(request({ publicKey: material }))).toEqual({ valid: true });
		}
	});

	it('refuses key material that is not a key', () => {
		for (const material of [
			'',
			'not-a-key',
			RAW.toString('hex').slice(0, 60),
			'-----BEGIN PUBLIC KEY-----\nnope\n-----END PUBLIC KEY-----',
		]) {
			expect(verifyEd25519(request({ publicKey: material })), material).toEqual({
				valid: false,
				reason: 'malformed_public_key',
			});
		}
	});
});

describe('detached signatures', () => {
	it('accepts a signature over the body', () => {
		expect(verifyEd25519(request())).toEqual({ valid: true });
	});

	it('refuses a signature made with another key', () => {
		expect(verifyEd25519(request({ signature: sign(BODY, other.privateKey) }))).toEqual({
			valid: false,
			reason: 'signature_mismatch',
		});
	});

	it('refuses a signature over a different body', () => {
		expect(verifyEd25519(request({ signature: sign(Buffer.from('{"type":2}')) }))).toEqual({
			valid: false,
			reason: 'signature_mismatch',
		});
	});

	it('calls a signature of the wrong size malformed, not mismatched', () => {
		// An Ed25519 signature is always 64 bytes. Handing `crypto.verify` fewer
		// makes it throw, so the length is checked first.
		for (const signature of ['', 'ab', 'a'.repeat(126), 'a'.repeat(130)]) {
			expect(verifyEd25519(request({ signature })).valid, signature).toBe(false);
			expect(verifyEd25519(request({ signature })), signature).toEqual({
				valid: false,
				reason: 'malformed_signature',
			});
		}
	});

	it('accepts the same signature base64 when told to expect base64', () => {
		const signature = signWith(null, BODY, pair.privateKey).toString('base64');

		expect(verifyEd25519(request({ signature, encoding: 'base64' }))).toEqual({ valid: true });
	});
});

describe('discord', () => {
	const preset = PRESETS.discord;
	const now = new Date('2026-12-03T12:00:00Z');
	const timestamp = String(Math.floor(now.getTime() / 1000));

	it('signs the timestamp concatenated with the body', () => {
		const signature = sign(buildSignedString(preset.template, { body: BODY, timestamp }));
		const verdict = verifyEd25519(
			request({ ...preset, publicKey: RAW.toString('hex'), signature, timestamp, now }),
		);

		expect(verdict).toEqual({ valid: true, skewSeconds: 0 });
	});

	it('refuses a replay outside the window', () => {
		const signature = sign(buildSignedString(preset.template, { body: BODY, timestamp }));
		const later = new Date(now.getTime() + 1800 * 1000);

		expect(verifyEd25519(request({ ...preset, signature, timestamp, now: later }))).toEqual({
			valid: false,
			reason: 'timestamp_outside_window',
		});
	});

	it('refuses a request with no timestamp before it touches the key', () => {
		expect(verifyEd25519(request({ ...preset, publicKey: 'nonsense', now }))).toEqual({
			valid: false,
			reason: 'timestamp_missing',
		});
	});
});

// ---------------------------------------------------------------------------
// EdDSA tokens
// ---------------------------------------------------------------------------

const SECOND = 1000;
const NOW = new Date('2026-12-03T12:00:00Z');
const EPOCH = Math.floor(NOW.getTime() / SECOND);

function token(
	payload: Record<string, unknown>,
	header: Record<string, unknown> = { alg: 'EdDSA', typ: 'JWT' },
	key = pair.privateKey,
): string {
	const encode = (value: unknown): string =>
		Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');

	const signed = `${encode(header)}.${encode(payload)}`;
	const signature = signWith(null, Buffer.from(signed, 'ascii'), key).toString('base64url');

	return `${signed}.${signature}`;
}

function verify(value: string, overrides: Record<string, unknown> = {}) {
	return verifyJwt({
		token: value,
		publicKey: PEM,
		leewaySeconds: 60,
		now: NOW,
		...overrides,
	});
}

describe('eddsa tokens', () => {
	it('accepts a token and hands back its claims', () => {
		const verdict = verify(token({ sub: 'svc-orders', exp: EPOCH + 600, iss: 'wident' }));

		expect(verdict.valid).toBe(true);
		expect(verdict.valid && verdict.payload['sub']).toBe('svc-orders');
		expect(verdict.valid && verdict.header['alg']).toBe('EdDSA');
	});

	it('refuses a token signed by another key', () => {
		expect(verify(token({ exp: EPOCH + 600 }, { alg: 'EdDSA' }, other.privateKey))).toEqual({
			valid: false,
			reason: 'signature_mismatch',
		});
	});

	it('refuses alg none, whatever the signature says', () => {
		const [head, payload] = token({ exp: EPOCH + 600 }).split('.');
		const unsigned = `${Buffer.from('{"alg":"none"}').toString('base64url')}.${payload}.`;

		expect(verify(unsigned)).toEqual({ valid: false, reason: 'unexpected_algorithm' });
		expect(head).toBeDefined();
	});

	it('refuses a token that asks to be checked as HMAC', () => {
		// The algorithm-confusion bug: a verifier that trusts `alg` would here
		// run HMAC-SHA256 with the public key as the shared secret, which the
		// attacker also has.
		expect(verify(token({ exp: EPOCH + 600 }, { alg: 'HS256' }))).toEqual({
			valid: false,
			reason: 'unexpected_algorithm',
		});
	});

	it('refuses a token whose payload was edited after signing', () => {
		const parts = token({ sub: 'reader', exp: EPOCH + 600 }).split('.');
		const tampered = Buffer.from(JSON.stringify({ sub: 'admin', exp: EPOCH + 600 })).toString(
			'base64url',
		);

		expect(verify(`${parts[0]}.${tampered}.${parts[2]}`)).toEqual({
			valid: false,
			reason: 'signature_mismatch',
		});
	});

	it('refuses an expired token and allows the configured leeway', () => {
		expect(verify(token({ exp: EPOCH - 30 })).valid).toBe(true);
		expect(verify(token({ exp: EPOCH - 30 }), { leewaySeconds: 0 })).toEqual({
			valid: false,
			reason: 'expired',
		});
		expect(verify(token({ exp: EPOCH - 600 }))).toEqual({ valid: false, reason: 'expired' });
	});

	it('refuses a token with no expiry unless that is asked for', () => {
		expect(verify(token({ sub: 'forever' }))).toEqual({ valid: false, reason: 'missing_expiry' });
		expect(verify(token({ sub: 'forever' }), { requireExpiry: false }).valid).toBe(true);
	});

	it('honours nbf and iat', () => {
		expect(verify(token({ exp: EPOCH + 600, nbf: EPOCH + 600 }))).toEqual({
			valid: false,
			reason: 'not_yet_valid',
		});
		expect(verify(token({ exp: EPOCH + 600, iat: EPOCH + 600 }))).toEqual({
			valid: false,
			reason: 'issued_in_the_future',
		});
	});

	it('checks the issuer, the subject and both spellings of the audience', () => {
		const claims = { exp: EPOCH + 600, iss: 'wident', sub: 'svc-orders', aud: ['n8n', 'cli'] };

		expect(
			verify(token(claims), { issuer: 'wident', audience: 'cli', subject: 'svc-orders' }).valid,
		).toBe(true);
		expect(verify(token(claims), { issuer: 'someone-else' })).toEqual({
			valid: false,
			reason: 'issuer_mismatch',
		});
		expect(verify(token(claims), { audience: 'web' })).toEqual({
			valid: false,
			reason: 'audience_mismatch',
		});
		expect(verify(token(claims), { subject: 'svc-billing' })).toEqual({
			valid: false,
			reason: 'subject_mismatch',
		});
		expect(verify(token({ ...claims, aud: 'cli' }), { audience: 'cli' }).valid).toBe(true);
	});

	it('refuses what is not a token at all', () => {
		for (const value of ['', 'one.two', 'a.b.c.d', 'not base64url!.x.y', '..']) {
			expect(verify(value).valid, value).toBe(false);
		}
	});

	it('refuses a header or payload that is not a JSON object', () => {
		const encode = (value: string): string => Buffer.from(value).toString('base64url');

		expect(verify(`${encode('[]')}.${encode('{}')}.${'a'.repeat(86)}`)).toEqual({
			valid: false,
			reason: 'malformed_token',
		});
		expect(verify(`${encode('{"alg":"EdDSA"}')}.${encode('[1,2]')}.${'a'.repeat(86)}`)).toEqual({
			valid: false,
			reason: 'malformed_token',
		});
	});
});
