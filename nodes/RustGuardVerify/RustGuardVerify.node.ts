import {
	type IExecuteFunctions,
	type INodeExecutionData,
	type INodeType,
	type INodeTypeDescription,
	NodeOperationError,
} from 'n8n-workflow';

import { header, parseStripeSignature, PRESETS, type Preset } from '../../src/presets';
import {
	type Ed25519Request,
	type FailureReason,
	type HmacAlgorithm,
	type HmacRequest,
	type JwtVerdict,
	type SignatureEncoding,
	type Verdict,
	verifyEd25519,
	verifyHmac,
	verifyJwt,
} from '../../src/verify';

type Operation = 'hmac' | 'ed25519' | 'jwt';

const SIGNED_STRING_HELP =
	'How the sender assembles what it signs. Use {body} and {timestamp}; anything else is taken literally. A template with {timestamp} in it turns the replay window on.';

export class RustGuardVerify implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'Rust Guard Verify',
		name: 'rustGuardVerify',
		icon: 'file:rustGuardVerify.svg',
		group: ['transform'],
		version: 1,
		subtitle: '={{ $parameter["operation"] }}',
		description: 'Verify a webhook signature or an EdDSA token before the flow acts on it',
		defaults: {
			name: 'Rust Guard Verify',
		},
		inputs: ['main'],
		outputs: ['main'],
		credentials: [
			{
				name: 'rustGuardHmacSecret',
				required: true,
				displayOptions: { show: { operation: ['hmac'] } },
			},
			{
				name: 'rustGuardPublicKey',
				required: true,
				displayOptions: { show: { operation: ['ed25519', 'jwt'] } },
			},
		],
		properties: [
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				default: 'hmac',
				options: [
					{
						name: 'Verify Ed25519 Signature',
						value: 'ed25519',
						description: 'Check a detached Ed25519 signature over the raw body',
						action: 'Verify an ed25519 signature',
					},
					{
						name: 'Verify EdDSA Token',
						value: 'jwt',
						description:
							'Check an Ed25519-signed JWT and its claims, with no call to an authorisation server',
						action: 'Verify an ed dsa token',
					},
					{
						name: 'Verify HMAC Signature',
						value: 'hmac',
						description: 'Check an HMAC-SHA256 or HMAC-SHA512 signature over the raw body',
						action: 'Verify an HMAC signature',
					},
				],
			},

			// ---------------------------------------------------------------
			// Signature operations
			// ---------------------------------------------------------------
			{
				displayName: 'Sender',
				name: 'preset',
				type: 'options',
				default: 'github',
				description:
					'Fills in the encoding, prefix, signed string and header names for a known sender',
				displayOptions: { show: { operation: ['hmac'] } },
				options: [
					{ name: 'Custom', value: 'custom' },
					{ name: 'GitHub', value: 'github' },
					{ name: 'Shopify', value: 'shopify' },
					{ name: 'Slack', value: 'slack' },
					{ name: 'Stripe', value: 'stripe' },
				],
			},
			{
				displayName: 'Sender',
				name: 'presetEd25519',
				type: 'options',
				default: 'discord',
				description: 'Fills in the encoding, signed string and header names for a known sender',
				displayOptions: { show: { operation: ['ed25519'] } },
				options: [
					{ name: 'Custom', value: 'custom' },
					{ name: 'Discord', value: 'discord' },
				],
			},
			{
				displayName:
					'A signature is over the bytes that arrived. Turn on <b>Raw Body</b> in the Webhook node: re-serialising a parsed JSON body changes the whitespace and key order, and the signature will never match.',
				name: 'rawBodyNotice',
				type: 'notice',
				default: '',
				displayOptions: { show: { operation: ['hmac', 'ed25519'] } },
			},
			{
				displayName: 'Body Source',
				name: 'bodySource',
				type: 'options',
				default: 'binary',
				description: 'Where the raw body is on the incoming item',
				displayOptions: { show: { operation: ['hmac', 'ed25519'] } },
				options: [
					{
						name: 'Binary Property',
						value: 'binary',
						description: 'What the Webhook node writes when Raw Body is on',
					},
					{
						name: 'String Field',
						value: 'string',
						description: 'For a body that reached this item as text, unchanged',
					},
				],
			},
			{
				displayName: 'Binary Property',
				name: 'binaryProperty',
				type: 'string',
				default: 'data',
				required: true,
				displayOptions: { show: { operation: ['hmac', 'ed25519'], bodySource: ['binary'] } },
			},
			{
				displayName: 'Body',
				name: 'body',
				type: 'string',
				default: '',
				required: true,
				typeOptions: { rows: 2 },
				placeholder: '{{ $json.rawBody }}',
				description: 'The body exactly as it arrived. Encoded as UTF-8 before it is signed.',
				displayOptions: { show: { operation: ['hmac', 'ed25519'], bodySource: ['string'] } },
			},
			{
				displayName: 'Signature Source',
				name: 'signatureSource',
				type: 'options',
				default: 'headers',
				displayOptions: { show: { operation: ['hmac', 'ed25519'] } },
				options: [
					{
						name: 'Headers of This Item',
						value: 'headers',
						description: "Read the sender's own header names, case-insensitively",
					},
					{ name: 'Fields Below', value: 'fields', description: 'Supply the values yourself' },
				],
			},
			{
				displayName: 'Headers Property',
				name: 'headersProperty',
				type: 'string',
				default: 'headers',
				required: true,
				description: 'Which property of the item holds the request headers',
				displayOptions: {
					show: { operation: ['hmac', 'ed25519'], signatureSource: ['headers'] },
				},
			},
			{
				displayName: 'Signature',
				name: 'signature',
				type: 'string',
				default: '',
				required: true,
				description: 'The signature as the sender wrote it, prefix included',
				displayOptions: { show: { operation: ['hmac', 'ed25519'], signatureSource: ['fields'] } },
			},
			{
				displayName: 'Timestamp',
				name: 'timestamp',
				type: 'string',
				default: '',
				description:
					'Only needed when the signed string carries one. Unix seconds, Unix milliseconds or an ISO 8601 instant.',
				displayOptions: { show: { operation: ['hmac', 'ed25519'], signatureSource: ['fields'] } },
			},

			// Custom scheme. Spelled twice, once per operation: n8n ANDs every
			// condition in a `show` block, and the two operations read their
			// sender from different parameters, so one shared set of fields
			// could only ever be visible when both said "custom".
			{
				displayName: 'Algorithm',
				name: 'algorithm',
				type: 'options',
				default: 'sha256',
				displayOptions: { show: { operation: ['hmac'], preset: ['custom'] } },
				options: [
					{ name: 'SHA-256', value: 'sha256' },
					{ name: 'SHA-512', value: 'sha512' },
				],
			},
			{
				displayName: 'Signature Encoding',
				name: 'encoding',
				type: 'options',
				default: 'hex',
				displayOptions: { show: { operation: ['hmac'], preset: ['custom'] } },
				options: [
					{ name: 'Base64', value: 'base64' },
					{ name: 'Base64url', value: 'base64url' },
					{ name: 'Hex', value: 'hex' },
				],
			},
			{
				displayName: 'Signature Prefix',
				name: 'signaturePrefix',
				type: 'string',
				default: '',
				placeholder: 'sha256=',
				description: 'Removed from the front of the signature before it is decoded',
				displayOptions: { show: { operation: ['hmac'], preset: ['custom'] } },
			},
			{
				displayName: 'Signed String',
				name: 'template',
				type: 'string',
				default: '{body}',
				required: true,
				description: SIGNED_STRING_HELP,
				displayOptions: { show: { operation: ['hmac'], preset: ['custom'] } },
			},
			{
				displayName: 'Signature Encoding',
				name: 'encodingEd25519',
				type: 'options',
				default: 'hex',
				displayOptions: { show: { operation: ['ed25519'], presetEd25519: ['custom'] } },
				options: [
					{ name: 'Base64', value: 'base64' },
					{ name: 'Base64url', value: 'base64url' },
					{ name: 'Hex', value: 'hex' },
				],
			},
			{
				displayName: 'Signature Prefix',
				name: 'signaturePrefixEd25519',
				type: 'string',
				default: '',
				description: 'Removed from the front of the signature before it is decoded',
				displayOptions: { show: { operation: ['ed25519'], presetEd25519: ['custom'] } },
			},
			{
				displayName: 'Signed String',
				name: 'templateEd25519',
				type: 'string',
				default: '{body}',
				required: true,
				description: SIGNED_STRING_HELP,
				displayOptions: { show: { operation: ['ed25519'], presetEd25519: ['custom'] } },
			},

			// ---------------------------------------------------------------
			// Token operation
			// ---------------------------------------------------------------
			{
				displayName: 'Token',
				name: 'token',
				type: 'string',
				typeOptions: { password: true },
				default: '',
				required: true,
				placeholder: '{{ $json.headers.authorization }}',
				description: 'A leading "Bearer " is removed. Only EdDSA tokens are accepted.',
				displayOptions: { show: { operation: ['jwt'] } },
			},

			// ---------------------------------------------------------------
			// Shared
			// ---------------------------------------------------------------
			{
				displayName: 'On Failure',
				name: 'onInvalid',
				type: 'options',
				default: 'error',
				description: 'What to do when verification fails',
				options: [
					{
						name: 'Stop the Flow',
						value: 'error',
						description: 'Nothing downstream sees an unverified item',
					},
					{
						name: 'Pass the Item On',
						value: 'output',
						description: 'Marks it verified false and lets an IF node decide',
					},
				],
			},
			{
				displayName: 'Options',
				name: 'options',
				type: 'collection',
				placeholder: 'Add option',
				default: {},
				options: [
					{
						displayName: 'Allowed Audience',
						name: 'audience',
						type: 'string',
						default: '',
						description:
							'Refuse a token whose aud is not this. Checked against every member of an array aud.',
						displayOptions: { show: { '/operation': ['jwt'] } },
					},
					{
						displayName: 'Expected Issuer',
						name: 'issuer',
						type: 'string',
						default: '',
						description: 'Refuse a token whose iss is not this',
						displayOptions: { show: { '/operation': ['jwt'] } },
					},
					{
						displayName: 'Expected Subject',
						name: 'subject',
						type: 'string',
						default: '',
						description: 'Refuse a token whose sub is not this',
						displayOptions: { show: { '/operation': ['jwt'] } },
					},
					{
						displayName: 'Leeway (Seconds)',
						name: 'leewaySeconds',
						type: 'number',
						default: 60,
						typeOptions: { minValue: 0 },
						description: 'Clock skew allowed on exp, nbf and iat',
						displayOptions: { show: { '/operation': ['jwt'] } },
					},
					{
						displayName: 'Output Property',
						name: 'outputProperty',
						type: 'string',
						default: 'rustGuard',
						description: 'Which property of the outgoing item holds the verdict',
					},
					{
						displayName: 'Replay Window (Seconds)',
						name: 'toleranceSeconds',
						type: 'number',
						default: 300,
						typeOptions: { minValue: 1 },
						description:
							'How far the signed timestamp may be from now, in either direction. Ignored when the signed string carries no timestamp.',
						displayOptions: { show: { '/operation': ['hmac', 'ed25519'] } },
					},
					{
						displayName: 'Require an Expiry',
						name: 'requireExpiry',
						type: 'boolean',
						default: true,
						description:
							'Whether to refuse a token with no exp claim, which never stops being valid',
						displayOptions: { show: { '/operation': ['jwt'] } },
					},
				],
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		const out: INodeExecutionData[] = [];

		for (let index = 0; index < items.length; index += 1) {
			try {
				out.push(await verifyItem.call(this, index));
			} catch (error) {
				if (this.continueOnFail()) {
					out.push({
						json: { error: (error as Error).message },
						pairedItem: { item: index },
					});

					continue;
				}

				throw error;
			}
		}

		return [out];
	}
}

/** The verdict as it is written onto the outgoing item. */
interface Report {
	operation: Operation;
	verified: boolean;
	reason?: FailureReason;
	skewSeconds?: number;
	header?: unknown;
	claims?: unknown;
}

async function verifyItem(this: IExecuteFunctions, index: number): Promise<INodeExecutionData> {
	const operation = this.getNodeParameter('operation', index) as Operation;
	const options = this.getNodeParameter('options', index, {}) as {
		toleranceSeconds?: number;
		leewaySeconds?: number;
		requireExpiry?: boolean;
		issuer?: string;
		audience?: string;
		subject?: string;
		outputProperty?: string;
	};

	const report =
		operation === 'jwt'
			? await token.call(this, index, options)
			: await signature.call(this, index, operation, options);

	const onInvalid = this.getNodeParameter('onInvalid', index) as 'error' | 'output';

	if (!report.verified && onInvalid === 'error') {
		throw new NodeOperationError(
			this.getNode(),
			`Verification failed: ${report.reason ?? 'unknown'}`,
			{
				itemIndex: index,
				description:
					'Nothing was passed on. Set On Failure to "Pass the Item On" to route the item instead of stopping.',
			},
		);
	}

	const property = options.outputProperty ?? 'rustGuard';
	const item = this.getInputData()[index];

	return {
		json: { ...(item?.json ?? {}), [property]: report },
		pairedItem: { item: index },
	};
}

async function signature(
	this: IExecuteFunctions,
	index: number,
	operation: 'hmac' | 'ed25519',
	options: { toleranceSeconds?: number },
): Promise<Report> {
	const presetName = this.getNodeParameter(
		operation === 'hmac' ? 'preset' : 'presetEd25519',
		index,
	) as string;

	const scheme = schemeFor.call(this, index, operation, presetName);
	const body = await rawBody.call(this, index);
	const supplied = await signatureValues.call(this, index, scheme);

	if (supplied.signatures.length === 0) {
		return { operation, verified: false, reason: 'malformed_signature' };
	}

	const secret =
		operation === 'hmac'
			? ((await this.getCredentials('rustGuardHmacSecret')) as { secret: string }).secret
			: ((await this.getCredentials('rustGuardPublicKey')) as { publicKey: string }).publicKey;

	let verdict: Verdict = { valid: false, reason: 'signature_mismatch' };

	for (const candidate of supplied.signatures) {
		const request = {
			body,
			signature: candidate,
			encoding: scheme.encoding,
			prefix: scheme.prefix,
			template: scheme.template,
			toleranceSeconds: options.toleranceSeconds ?? 300,
			...(supplied.timestamp === undefined ? {} : { timestamp: supplied.timestamp }),
		};

		verdict =
			operation === 'hmac'
				? verifyHmac({ ...request, algorithm: scheme.algorithm, secret } satisfies HmacRequest)
				: verifyEd25519({ ...request, publicKey: secret } satisfies Ed25519Request);

		if (verdict.valid) {
			break;
		}
	}

	return toReport(operation, verdict);
}

async function token(
	this: IExecuteFunctions,
	index: number,
	options: {
		leewaySeconds?: number;
		requireExpiry?: boolean;
		issuer?: string;
		audience?: string;
		subject?: string;
	},
): Promise<Report> {
	const raw = (this.getNodeParameter('token', index) as string).trim();
	const bare = /^bearer\s+/i.test(raw) ? raw.replace(/^bearer\s+/i, '') : raw;

	const credentials = (await this.getCredentials('rustGuardPublicKey')) as { publicKey: string };

	const verdict: JwtVerdict = verifyJwt({
		token: bare,
		publicKey: credentials.publicKey,
		leewaySeconds: options.leewaySeconds ?? 60,
		requireExpiry: options.requireExpiry ?? true,
		...(options.issuer === undefined || options.issuer === '' ? {} : { issuer: options.issuer }),
		...(options.audience === undefined || options.audience === ''
			? {}
			: { audience: options.audience }),
		...(options.subject === undefined || options.subject === ''
			? {}
			: { subject: options.subject }),
	});

	if (!verdict.valid) {
		return { operation: 'jwt', verified: false, reason: verdict.reason };
	}

	return { operation: 'jwt', verified: true, header: verdict.header, claims: verdict.payload };
}

function schemeFor(
	this: IExecuteFunctions,
	index: number,
	operation: 'hmac' | 'ed25519',
	presetName: string,
): Preset {
	if (presetName !== 'custom') {
		const preset = PRESETS[presetName as keyof typeof PRESETS];

		if (preset === undefined) {
			throw new NodeOperationError(this.getNode(), `Unknown sender "${presetName}"`, {
				itemIndex: index,
			});
		}

		return preset;
	}

	const suffix = operation === 'hmac' ? '' : 'Ed25519';

	return {
		algorithm:
			operation === 'hmac'
				? (this.getNodeParameter('algorithm', index) as HmacAlgorithm)
				: 'sha256',
		encoding: this.getNodeParameter(`encoding${suffix}`, index) as SignatureEncoding,
		prefix: this.getNodeParameter(`signaturePrefix${suffix}`, index, '') as string,
		template: this.getNodeParameter(`template${suffix}`, index) as string,
		signatureHeader: '',
	};
}

async function rawBody(this: IExecuteFunctions, index: number): Promise<Buffer> {
	const source = this.getNodeParameter('bodySource', index) as 'binary' | 'string';

	if (source === 'string') {
		return Buffer.from(this.getNodeParameter('body', index) as string, 'utf8');
	}

	const property = this.getNodeParameter('binaryProperty', index) as string;

	this.helpers.assertBinaryData(index, property);

	return this.helpers.getBinaryDataBuffer(index, property);
}

/**
 * The signatures to try, and the timestamp they were signed with.
 *
 * Plural because of secret rotation: Stripe sends one `v1` per active endpoint
 * secret, so during a rotation half of them are signed with a secret this node
 * does not hold. An item is verified when any candidate matches, which is what
 * makes a rotation invisible to the flow rather than a window of failures.
 */
interface SuppliedSignature {
	readonly signatures: readonly string[];
	readonly timestamp?: string;
}

async function signatureValues(
	this: IExecuteFunctions,
	index: number,
	scheme: Preset,
): Promise<SuppliedSignature> {
	const source = this.getNodeParameter('signatureSource', index) as 'headers' | 'fields';

	if (source === 'fields') {
		const signature = (this.getNodeParameter('signature', index) as string).trim();
		const timestamp = (this.getNodeParameter('timestamp', index, '') as string).trim();

		return {
			signatures: signature === '' ? [] : [signature],
			...(timestamp === '' ? {} : { timestamp }),
		};
	}

	if (scheme.signatureHeader === '') {
		throw new NodeOperationError(
			this.getNode(),
			'A custom sender has no header names to read, so the signature must come from the fields below',
			{ itemIndex: index },
		);
	}

	const property = this.getNodeParameter('headersProperty', index) as string;
	const headers = (this.getInputData()[index]?.json ?? {})[property];
	const value = header(headers, scheme.signatureHeader);

	if (value === undefined) {
		return { signatures: [] };
	}

	if (scheme.combined === true) {
		const parsed = parseStripeSignature(value);

		return {
			signatures: parsed.signatures,
			...(parsed.timestamp === undefined ? {} : { timestamp: parsed.timestamp }),
		};
	}

	const timestamp =
		scheme.timestampHeader === undefined ? undefined : header(headers, scheme.timestampHeader);

	return {
		signatures: [value],
		...(timestamp === undefined ? {} : { timestamp }),
	};
}

function toReport(operation: Operation, verdict: Verdict): Report {
	if (!verdict.valid) {
		return { operation, verified: false, reason: verdict.reason };
	}

	return {
		operation,
		verified: true,
		...(verdict.skewSeconds === undefined ? {} : { skewSeconds: verdict.skewSeconds }),
	};
}
