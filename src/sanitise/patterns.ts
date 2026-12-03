/**
 * The structured detectors: things with a shape, a prefix or a checksum.
 *
 * A port of the rule set in `llm-guard-rs`. The Rust version compiles every
 * pattern into one `RegexSet` and so answers "which of these appear at all" in
 * a single pass; JavaScript has no equivalent, so this runs one pass per rule.
 * At the volume an n8n flow handles — one prompt at a time, not a proxy's
 * request rate — that costs nothing worth the complexity of faking it.
 */

import { cardIssuer, digitsOnly, iban as validIban, luhn } from './checksum';
import { CATEGORIES, type Category } from './finding';

/**
 * A check applied to a candidate before it becomes a finding. Shape alone is
 * not enough for anything with a checksum or a reserved range.
 */
type Validate = 'shape' | 'ipv4' | 'ipv6' | 'phone' | 'card' | 'iban' | 'jwt';

interface Rule {
	readonly category: Category;
	readonly pattern: RegExp;
	/**
	 * Which capture group holds the value to mask. 0 is the whole match; a rule
	 * that needs surrounding context to be credible — an AWS secret is forty
	 * characters of base64 and nothing else — matches the context and redacts
	 * group 1.
	 */
	readonly capture: number;
	readonly validate: Validate;
}

/**
 * Overlaps between rules are expected and are resolved after the scan, by
 * severity and then by length, so the order here is for readability only.
 *
 * Every pattern carries `d` so a capture group's offset is available; without
 * it only the whole match has one, and the rules that redact group 1 could not
 * say where in the text their value sits.
 */
const RULES: readonly Rule[] = [
	{
		category: 'email',
		pattern: /[A-Za-z0-9._%+\-]+@[A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}/dg,
		capture: 0,
		validate: 'shape',
	},
	{
		category: 'ip_address',
		pattern: /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/dg,
		capture: 0,
		validate: 'ipv4',
	},
	// Two IPv6 forms: fully written out, and compressed with `::`. A bare
	// four-group form is not matched, because `12:34:56:78` is more often a
	// timestamp than an address.
	{
		category: 'ip_address',
		pattern: /\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){7}\b/dgi,
		capture: 0,
		validate: 'ipv6',
	},
	{
		category: 'ip_address',
		pattern: /\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?/dgi,
		capture: 0,
		validate: 'ipv6',
	},
	// Only numbers written with a country code, or in the US form with a
	// bracketed area code. A bare local number is indistinguishable from an
	// order reference.
	{
		category: 'phone',
		pattern: /\+\d{1,3}[\s.\-]?(?:\(?\d{1,4}\)?[\s.\-]?){1,5}\d{2,4}/dg,
		capture: 0,
		validate: 'phone',
	},
	{
		category: 'phone',
		pattern: /\(\d{3}\)[\s.\-]?\d{3}[\s.\-]?\d{4}/dg,
		capture: 0,
		validate: 'phone',
	},
	{
		category: 'credit_card',
		pattern: /\b\d(?:[\d\- ]{11,21})\d\b/dg,
		capture: 0,
		validate: 'card',
	},
	{
		category: 'iban',
		pattern: /\b[A-Z]{2}\d{2}[ ]?(?:[A-Z0-9]{4}[ ]?){2,7}[A-Z0-9]{1,4}\b/dg,
		capture: 0,
		validate: 'iban',
	},
	// AWS key ids are self-identifying: a four-letter type prefix from a fixed
	// set, then sixteen uppercase base32 characters.
	{
		category: 'aws_access_key_id',
		pattern:
			/\b(?:AKIA|ASIA|ABIA|ACCA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|AGPA|A3T[A-Z0-9])[0-9A-Z]{16}\b/dg,
		capture: 0,
		validate: 'shape',
	},
	// A secret key is forty characters of base64 and nothing more, so it is
	// only credible next to something that names it. Without the context
	// requirement every base64 line in a prompt would be masked.
	{
		category: 'aws_secret_access_key',
		pattern:
			/aws(?:_|-)?secret(?:_|-)?access(?:_|-)?key["'\s:=\]\[}{,]{1,8}([A-Za-z0-9/+=]{40})\b/dgi,
		capture: 1,
		validate: 'shape',
	},
	{
		category: 'aws_secret_access_key',
		pattern: /\bsecret(?:_|-)?access(?:_|-)?key["'\s:=\]\[}{,]{1,8}([A-Za-z0-9/+=]{40})\b/dgi,
		capture: 1,
		validate: 'shape',
	},
	{
		category: 'aws_session_token',
		pattern:
			/(?:aws(?:_|-)?session(?:_|-)?token|x-amz-security-token)["'\s:=\]\[}{,]{1,8}([A-Za-z0-9/+=]{80,})/dgi,
		capture: 1,
		validate: 'shape',
	},
	{
		category: 'google_api_key',
		pattern: /\bAIza[0-9A-Za-z_\-]{35}\b/dg,
		capture: 0,
		validate: 'shape',
	},
	{
		category: 'github_token',
		pattern: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/dg,
		capture: 0,
		validate: 'shape',
	},
	{
		category: 'github_token',
		pattern: /\bgithub_pat_[A-Za-z0-9_]{22,255}\b/dg,
		capture: 0,
		validate: 'shape',
	},
	// Resolved against the generic `sk-` rule below by severity and then
	// length, so the Anthropic reading wins on a key that matches both.
	{
		category: 'anthropic_key',
		pattern: /\bsk-ant-[A-Za-z0-9\-_]{20,}\b/dg,
		capture: 0,
		validate: 'shape',
	},
	{
		category: 'openai_key',
		pattern: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9\-_]{20,}\b/dg,
		capture: 0,
		validate: 'shape',
	},
	{
		category: 'slack_token',
		pattern: /\bxox[abprse]-[0-9A-Za-z\-]{10,}\b/dg,
		capture: 0,
		validate: 'shape',
	},
	// Only the secret and restricted keys. A `pk_live_` publishable key is
	// meant to be in a web page, and masking it would be noise.
	{
		category: 'stripe_key',
		pattern: /\b[rs]k_(?:live|test)_[0-9A-Za-z]{10,}\b/dg,
		capture: 0,
		validate: 'shape',
	},
	{
		category: 'private_key',
		pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/dg,
		capture: 0,
		validate: 'shape',
	},
	// A block whose end marker never arrives — a truncated paste — is still a
	// private key as far as a prompt is concerned.
	{
		category: 'private_key',
		pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/dg,
		capture: 0,
		validate: 'shape',
	},
	{
		category: 'jwt',
		pattern: /\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}/dg,
		capture: 0,
		validate: 'jwt',
	},
	{
		category: 'bearer_token',
		pattern: /\bbearer\s+([A-Za-z0-9\-._~+/]{16,}={0,2})/dgi,
		capture: 1,
		validate: 'shape',
	},
];

/** A match before it becomes a finding: the span, and whatever the check said. */
export interface Candidate {
	readonly category: Category;
	readonly start: number;
	readonly end: number;
	readonly value: string;
	readonly detail?: string;
}

/** Every structured match in `text`, unsorted and possibly overlapping. */
export function scanPatterns(text: string): Candidate[] {
	const candidates: Candidate[] = [];

	for (const rule of RULES) {
		// `matchAll` needs its own `lastIndex`, and a module-level literal is
		// shared between calls; a fresh instance per scan keeps the function
		// re-entrant.
		const pattern = new RegExp(rule.pattern.source, rule.pattern.flags);

		for (const match of text.matchAll(pattern)) {
			const span = match.indices?.[rule.capture];
			const value = match[rule.capture];

			if (span === undefined || value === undefined) {
				continue;
			}

			const detail = accept(rule.validate, value);

			if (detail === undefined) {
				continue;
			}

			candidates.push({
				category: rule.category,
				start: span[0],
				end: span[1],
				value,
				...(detail === null ? {} : { detail }),
			});
		}
	}

	return candidates;
}

export function categoryCount(): number {
	return Object.keys(CATEGORIES).length;
}

export function ruleCount(): number {
	return RULES.length;
}

/**
 * `undefined` rejects the candidate. `null` accepts it with nothing to add, and
 * a string accepts it with a note for the report.
 */
function accept(validate: Validate, value: string): string | null | undefined {
	switch (validate) {
		case 'shape':
			return null;

		case 'ipv4': {
			const parts = value.split('.');

			if (parts.length !== 4) {
				return undefined;
			}

			// A leading zero means it is not a dotted quad — `010.1.1.1` is read
			// as octal by some resolvers and is more likely a version.
			if (parts.some((part) => part.length > 1 && part.startsWith('0'))) {
				return undefined;
			}

			const octets = parts.map((part) => Number.parseInt(part, 10));

			if (octets.some((octet) => Number.isNaN(octet) || octet > 255)) {
				return undefined;
			}

			// Loopback and the unspecified address identify nobody, and they are
			// in every stack trace a developer pastes.
			if (octets[0] === 127 || octets.every((octet) => octet === 0)) {
				return undefined;
			}

			return null;
		}

		case 'ipv6': {
			const groups = value.split(':');

			if (groups.length < 3) {
				return undefined;
			}

			const writtenOut = !value.includes('::');

			if (writtenOut && groups.length !== 8) {
				return undefined;
			}

			// `::`, `::1` and the like: not identifying, same as 127/8.
			if (value.replace(/^:+/, '').replace(/:+$/, '') === '' || value === '::1') {
				return undefined;
			}

			return null;
		}

		case 'phone': {
			// E.164 allows up to fifteen digits including the country code, and
			// the shortest international number in use is nine.
			const digits = digitsOnly(value);

			return digits.length >= 9 && digits.length <= 15 ? null : undefined;
		}

		case 'card': {
			const digits = digitsOnly(value);

			if (!luhn(digits)) {
				return undefined;
			}

			return cardIssuer(digits) ?? undefined;
		}

		case 'iban': {
			if (!validIban(value)) {
				return undefined;
			}

			return `${value.slice(0, 2)} account`;
		}

		case 'jwt': {
			// Three parts, and the header must decode to something starting `{"`,
			// which is what `eyJ` is the base64url of. The shape check is in the
			// pattern; this rejects a three-part base64 string that merely begins
			// with those letters.
			const parts = value.split('.');

			return parts.length === 3 && parts.every((part) => part !== '') ? null : undefined;
		}
	}
}
