import { createHmac, createPublicKey, type KeyObject, timingSafeEqual, verify } from 'node:crypto';

import { decodeSegment, decodeSignature, type SignatureEncoding } from './encoding';
import { buildSignedString, checkTimestamp, needsTimestamp } from './signed-string';

export { BODY, TIMESTAMP, buildSignedString, checkTimestamp } from './signed-string';
export { decodeSegment, decodeSignature, type SignatureEncoding } from './encoding';

export type HmacAlgorithm = 'sha256' | 'sha512';

export type FailureReason =
	| 'malformed_signature'
	| 'signature_mismatch'
	| 'timestamp_missing'
	| 'timestamp_malformed'
	| 'timestamp_outside_window'
	| 'malformed_public_key'
	| 'malformed_token'
	| 'unexpected_algorithm'
	| 'missing_expiry'
	| 'expired'
	| 'not_yet_valid'
	| 'issued_in_the_future'
	| 'issuer_mismatch'
	| 'audience_mismatch'
	| 'subject_mismatch';

export type Verdict =
	| { readonly valid: true; readonly skewSeconds?: number }
	| { readonly valid: false; readonly reason: FailureReason };

export interface SignatureRequest {
	/** The bytes that arrived, before any parsing. */
	readonly body: Buffer;
	/** The signature as the sender wrote it, prefix and all. */
	readonly signature: string;
	readonly encoding: SignatureEncoding;
	/** Stripped from the signature before it is decoded, e.g. `sha256=`. */
	readonly prefix?: string;
	/** How the signed string is assembled; see `signed-string`. */
	readonly template: string;
	readonly timestamp?: string;
	readonly toleranceSeconds: number;
	readonly now?: Date;
}

export interface HmacRequest extends SignatureRequest {
	readonly secret: string;
	readonly algorithm: HmacAlgorithm;
}

export interface Ed25519Request extends SignatureRequest {
	/** PEM (SubjectPublicKeyInfo), or the raw 32 bytes in hex or base64. */
	readonly publicKey: string;
}

/**
 * Verifies an HMAC over the signed string.
 *
 * The signature is checked before the timestamp. Both reject the request, but
 * in that order a sender with the wrong key learns nothing about this host's
 * clock, which is the only thing the two orderings differ on.
 */
export function verifyHmac(request: HmacRequest): Verdict {
	const missing = requireTimestamp(request);

	if (missing !== undefined) {
		return missing;
	}

	const expected = createHmac(request.algorithm, request.secret)
		.update(buildSignedString(request.template, signedParts(request)))
		.digest();

	return compareThenWindow(expected, request);
}

/** Verifies a detached Ed25519 signature over the signed string. */
export function verifyEd25519(request: Ed25519Request): Verdict {
	const missing = requireTimestamp(request);

	if (missing !== undefined) {
		return missing;
	}

	let key: KeyObject;

	try {
		key = publicKeyFrom(request.publicKey);
	} catch {
		return { valid: false, reason: 'malformed_public_key' };
	}

	const received = decodeSignature(strip(request.signature, request.prefix), request.encoding);

	// Ed25519 signatures are always 64 bytes. Rejecting the length here keeps
	// `crypto.verify` from throwing on a signature that is merely the wrong
	// size, which is a malformed signature and not a failed one.
	if (received === undefined || received.length !== 64) {
		return { valid: false, reason: 'malformed_signature' };
	}

	const message = buildSignedString(request.template, signedParts(request));

	if (!verify(null, message, key, received)) {
		return { valid: false, reason: 'signature_mismatch' };
	}

	return window(request);
}

export interface JwtRequest {
	readonly token: string;
	/** PEM (SubjectPublicKeyInfo), or the raw 32 bytes in hex or base64. */
	readonly publicKey: string;
	/** Seconds of clock skew allowed on `exp`, `nbf` and `iat`. */
	readonly leewaySeconds: number;
	/** A token with no `exp` is refused unless this is false. */
	readonly requireExpiry?: boolean;
	readonly issuer?: string;
	readonly audience?: string;
	readonly subject?: string;
	readonly now?: Date;
}

export interface JwtClaims {
	readonly [claim: string]: unknown;
}

export type JwtVerdict =
	| { readonly valid: true; readonly header: JwtClaims; readonly payload: JwtClaims }
	| { readonly valid: false; readonly reason: FailureReason };

/**
 * Verifies an EdDSA (Ed25519) JWT locally.
 *
 * The algorithm is fixed, not read from the token. A verifier that trusts the
 * `alg` header is the algorithm-confusion bug: a token arrives saying `none`,
 * or saying `HS256` with the public key as the shared secret, and verifies.
 * Here anything that is not `EdDSA` is refused before the key is touched.
 *
 * No network: there is no JWKS fetch and no `kid` resolution, so a flow cannot
 * be made to verify against a key an attacker chose.
 */
export function verifyJwt(request: JwtRequest): JwtVerdict {
	const parts = request.token.trim().split('.');

	if (parts.length !== 3) {
		return { valid: false, reason: 'malformed_token' };
	}

	const [encodedHeader, encodedPayload, encodedSignature] = parts as [string, string, string];

	const headerBytes = decodeSegment(encodedHeader);
	const payloadBytes = decodeSegment(encodedPayload);
	const signature = decodeSegment(encodedSignature);

	if (headerBytes === undefined || payloadBytes === undefined) {
		return { valid: false, reason: 'malformed_token' };
	}

	const header = parseJson(headerBytes);
	const payload = parseJson(payloadBytes);

	if (header === undefined || payload === undefined) {
		return { valid: false, reason: 'malformed_token' };
	}

	if (header['alg'] !== 'EdDSA') {
		return { valid: false, reason: 'unexpected_algorithm' };
	}

	if (signature === undefined || signature.length !== 64) {
		return { valid: false, reason: 'malformed_signature' };
	}

	let key: KeyObject;

	try {
		key = publicKeyFrom(request.publicKey);
	} catch {
		return { valid: false, reason: 'malformed_public_key' };
	}

	const signed = Buffer.from(`${encodedHeader}.${encodedPayload}`, 'ascii');

	if (!verify(null, signed, key, signature)) {
		return { valid: false, reason: 'signature_mismatch' };
	}

	const claims = checkClaims(payload, request);

	if (claims !== undefined) {
		return { valid: false, reason: claims };
	}

	return { valid: true, header, payload };
}

function checkClaims(payload: JwtClaims, request: JwtRequest): FailureReason | undefined {
	const now = Math.floor((request.now ?? new Date()).getTime() / 1000);
	const leeway = request.leewaySeconds;
	const expiry = numeric(payload['exp']);

	if (expiry === undefined) {
		if (request.requireExpiry !== false) {
			return 'missing_expiry';
		}
	} else if (now > expiry + leeway) {
		return 'expired';
	}

	const notBefore = numeric(payload['nbf']);

	if (notBefore !== undefined && now < notBefore - leeway) {
		return 'not_yet_valid';
	}

	const issuedAt = numeric(payload['iat']);

	if (issuedAt !== undefined && now < issuedAt - leeway) {
		return 'issued_in_the_future';
	}

	if (request.issuer !== undefined && request.issuer !== '' && payload['iss'] !== request.issuer) {
		return 'issuer_mismatch';
	}

	if (
		request.audience !== undefined &&
		request.audience !== '' &&
		!hasAudience(payload['aud'], request.audience)
	) {
		return 'audience_mismatch';
	}

	if (
		request.subject !== undefined &&
		request.subject !== '' &&
		payload['sub'] !== request.subject
	) {
		return 'subject_mismatch';
	}

	return undefined;
}

/** `aud` is a string or an array of them; both forms mean the same thing. */
function hasAudience(claim: unknown, expected: string): boolean {
	if (typeof claim === 'string') {
		return claim === expected;
	}

	return Array.isArray(claim) && claim.includes(expected);
}

function numeric(claim: unknown): number | undefined {
	return typeof claim === 'number' && Number.isFinite(claim) ? claim : undefined;
}

function parseJson(bytes: Buffer): JwtClaims | undefined {
	try {
		const parsed: unknown = JSON.parse(bytes.toString('utf8'));

		if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
			return undefined;
		}

		return parsed as JwtClaims;
	} catch {
		return undefined;
	}
}

/**
 * The DER header of an Ed25519 SubjectPublicKeyInfo. A raw public key is 32
 * bytes and `createPublicKey` will not take it, so the bytes are wrapped in
 * the structure it does take rather than asking every caller to run `openssl`
 * to get a PEM out of a key their provider published as hex.
 */
const ED25519_SPKI_HEADER = Buffer.from('302a300506032b6570032100', 'hex');

export function publicKeyFrom(material: string): KeyObject {
	const value = material.trim();

	if (value.startsWith('-----BEGIN')) {
		return createPublicKey(value);
	}

	const raw = decodeSignature(value, /^[0-9a-fA-F]{64}$/.test(value) ? 'hex' : 'base64');

	if (raw === undefined || raw.length !== 32) {
		throw new Error('an Ed25519 public key is 32 bytes, as PEM, hex or base64');
	}

	return createPublicKey({
		key: Buffer.concat([ED25519_SPKI_HEADER, raw]),
		format: 'der',
		type: 'spki',
	});
}

function signedParts(request: SignatureRequest): { body: Buffer; timestamp?: string } {
	return {
		body: request.body,
		...(request.timestamp === undefined ? {} : { timestamp: request.timestamp }),
	};
}

function strip(signature: string, prefix: string | undefined): string {
	const value = signature.trim();

	if (prefix === undefined || prefix === '' || !value.startsWith(prefix)) {
		return value;
	}

	return value.slice(prefix.length);
}

function compareThenWindow(expected: Buffer, request: SignatureRequest): Verdict {
	const received = decodeSignature(strip(request.signature, request.prefix), request.encoding);

	if (received === undefined) {
		return { valid: false, reason: 'malformed_signature' };
	}

	// `timingSafeEqual` throws on a length mismatch, so the length is checked
	// first. That leaks the digest length, which the algorithm already fixed,
	// and nothing about the bytes.
	if (received.length !== expected.length || !timingSafeEqual(received, expected)) {
		return { valid: false, reason: 'signature_mismatch' };
	}

	return window(request);
}

/**
 * Refuses a request that cannot carry a valid signature for its own scheme.
 *
 * This runs before the digest, unlike the window check below. A scheme that
 * signs a timestamp and arrived without one is malformed input rather than a
 * failed signature, and saying so tells the sender only that the scheme needs
 * a timestamp — which is published. How far this host's clock is from the
 * sender's stays behind a signature that verified.
 */
function requireTimestamp(request: SignatureRequest): Verdict | undefined {
	if (!needsTimestamp(request.template)) {
		return undefined;
	}

	if (request.timestamp === undefined || request.timestamp.trim() === '') {
		return { valid: false, reason: 'timestamp_missing' };
	}

	return undefined;
}

function window(request: SignatureRequest): Verdict {
	if (!needsTimestamp(request.template) || request.timestamp === undefined) {
		return { valid: true };
	}

	const verdict = checkTimestamp(
		request.timestamp,
		request.toleranceSeconds,
		request.now ?? new Date(),
	);

	if (!verdict.ok) {
		return { valid: false, reason: verdict.reason };
	}

	return { valid: true, skewSeconds: verdict.skewSeconds };
}
