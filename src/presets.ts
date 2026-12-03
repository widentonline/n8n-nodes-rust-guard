/**
 * The signing schemes of the providers a self-hosted n8n actually receives
 * webhooks from.
 *
 * Every one of them is HMAC or Ed25519 over the raw body, sometimes with a
 * timestamp mixed in. They differ only in the encoding, a prefix, the order
 * the two values are joined in, and which headers carry them — so a preset is
 * four fields and a pair of header names, not code.
 */

import type { HmacAlgorithm } from './verify';
import type { SignatureEncoding } from './verify/encoding';

export type PresetName = 'github' | 'stripe' | 'slack' | 'shopify' | 'discord' | 'custom';

export interface Preset {
	readonly algorithm: HmacAlgorithm;
	readonly encoding: SignatureEncoding;
	readonly prefix: string;
	readonly template: string;
	readonly signatureHeader: string;
	readonly timestampHeader?: string;
	/** Stripe packs the timestamp and the signature into one header value. */
	readonly combined?: boolean;
}

export const PRESETS: Record<Exclude<PresetName, 'custom'>, Preset> = {
	github: {
		algorithm: 'sha256',
		encoding: 'hex',
		prefix: 'sha256=',
		template: '{body}',
		signatureHeader: 'x-hub-signature-256',
	},
	stripe: {
		algorithm: 'sha256',
		encoding: 'hex',
		prefix: '',
		template: '{timestamp}.{body}',
		signatureHeader: 'stripe-signature',
		combined: true,
	},
	slack: {
		algorithm: 'sha256',
		encoding: 'hex',
		prefix: 'v0=',
		template: 'v0:{timestamp}:{body}',
		signatureHeader: 'x-slack-signature',
		timestampHeader: 'x-slack-request-timestamp',
	},
	shopify: {
		algorithm: 'sha256',
		encoding: 'base64',
		prefix: '',
		template: '{body}',
		signatureHeader: 'x-shopify-hmac-sha256',
	},
	discord: {
		// Unused for an Ed25519 preset; kept so one shape describes both.
		algorithm: 'sha256',
		encoding: 'hex',
		prefix: '',
		template: '{timestamp}{body}',
		signatureHeader: 'x-signature-ed25519',
		timestampHeader: 'x-signature-timestamp',
	},
};

/**
 * Pulls the timestamp and the v1 signature out of a `Stripe-Signature` header.
 *
 * The header is a comma-separated list of `key=value` pairs and may carry
 * several signatures, one per active endpoint secret, during a rotation. Only
 * `v1` is read: `v0` is the old scheme over a different string, and taking
 * whichever came first would make the verdict depend on Stripe's ordering.
 */
export function parseStripeSignature(header: string): {
	timestamp?: string;
	signatures: string[];
} {
	let timestamp: string | undefined;
	const signatures: string[] = [];

	for (const part of header.split(',')) {
		const separator = part.indexOf('=');

		if (separator === -1) {
			continue;
		}

		const key = part.slice(0, separator).trim();
		const value = part.slice(separator + 1).trim();

		if (key === 't') {
			timestamp = value;
		} else if (key === 'v1') {
			signatures.push(value);
		}
	}

	return { ...(timestamp === undefined ? {} : { timestamp }), signatures };
}

/**
 * Reads a header case-insensitively.
 *
 * Node lower-cases incoming header names, so n8n's Webhook node hands over a
 * lower-case object — but a flow that reaches this node through a Code node or
 * an HTTP Request response may not, and a header looked up in the wrong case
 * reads as a missing signature.
 */
export function header(headers: unknown, name: string): string | undefined {
	if (typeof headers !== 'object' || headers === null) {
		return undefined;
	}

	const wanted = name.toLowerCase();

	for (const [key, value] of Object.entries(headers as Record<string, unknown>)) {
		if (key.toLowerCase() !== wanted) {
			continue;
		}

		if (typeof value === 'string') {
			return value;
		}

		// A repeated header arrives as an array. Taking the first would let a
		// sender append a second, valid-looking value; a signature that arrived
		// twice is not one this node will choose between.
		if (Array.isArray(value) && value.length === 1 && typeof value[0] === 'string') {
			return value[0];
		}

		return undefined;
	}

	return undefined;
}
