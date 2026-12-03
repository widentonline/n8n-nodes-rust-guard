/**
 * The package's entry point, for using the logic without n8n.
 *
 * The nodes are thin adapters: they read parameters, call one of these, and
 * write the result onto an item. Everything that can be wrong about a
 * signature or a prompt is decided here, so a service that wants the same
 * verdicts in its own code — or a test that wants them without a fake
 * `IExecuteFunctions` — imports this and never loads `n8n-workflow`.
 */

export {
	type Category,
	CATEGORIES,
	type Finding,
	fingerprint,
	type Group,
	GROUPS,
	Guard,
	type GuardOptions,
	type GuardResult,
	PHRASES,
	placeholderFor,
	resolve,
	type Severity,
} from './sanitise';

export { cardIssuer, digitsOnly, iban, luhn } from './sanitise/checksum';

export {
	BODY,
	buildSignedString,
	checkTimestamp,
	decodeSegment,
	decodeSignature,
	type Ed25519Request,
	type FailureReason,
	type HmacAlgorithm,
	type HmacRequest,
	type JwtClaims,
	type JwtRequest,
	type JwtVerdict,
	publicKeyFrom,
	type SignatureEncoding,
	type SignatureRequest,
	TIMESTAMP,
	type Verdict,
	verifyEd25519,
	verifyHmac,
	verifyJwt,
} from './verify';

export { header, parseStripeSignature, type Preset, type PresetName, PRESETS } from './presets';
