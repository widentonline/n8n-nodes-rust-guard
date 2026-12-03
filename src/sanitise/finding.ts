/**
 * What a scan found, and what kind of thing it is.
 *
 * These names, placeholders and groups are the same ones `llm-guard-rs` uses.
 * A flow that moves between the Rust proxy and this node sees the same strings
 * in the same places, which is the only reason to keep two implementations of
 * one rule set.
 */

/**
 * The families a policy acts on. A policy decides per group, not per category:
 * a caller wants "no cloud credentials" rather than a list of the ten prefixes
 * that are one.
 */
export type Group = 'pii' | 'cloud_credential' | 'token' | 'injection';

export const GROUPS: readonly Group[] = ['pii', 'cloud_credential', 'token', 'injection'];

/**
 * How serious a finding is. Not a CVSS score: it orders a report and decides
 * what a minimum-severity filter shows, nothing more.
 */
export type Severity = 'low' | 'medium' | 'high' | 'critical';

const SEVERITY_RANK: Record<Severity, number> = {
	low: 0,
	medium: 1,
	high: 2,
	critical: 3,
};

export function severityRank(severity: Severity): number {
	return SEVERITY_RANK[severity];
}

export function atLeast(severity: Severity, minimum: Severity): boolean {
	return SEVERITY_RANK[severity] >= SEVERITY_RANK[minimum];
}

/**
 * What was found. One member per thing the scanner recognises, because the
 * placeholder and the severity differ: an email address and a live AWS key in
 * the same prompt are not the same problem.
 */
export type Category =
	| 'email'
	| 'phone'
	| 'ip_address'
	| 'credit_card'
	| 'iban'
	| 'aws_access_key_id'
	| 'aws_secret_access_key'
	| 'aws_session_token'
	| 'google_api_key'
	| 'github_token'
	| 'openai_key'
	| 'anthropic_key'
	| 'slack_token'
	| 'stripe_key'
	| 'private_key'
	| 'jwt'
	| 'bearer_token'
	| 'prompt_injection';

interface CategoryDefinition {
	readonly group: Group;
	readonly severity: Severity;
	/**
	 * The text a masked value is replaced with. Stable: a caller may match on
	 * it, and a prompt whose placeholders change between releases changes the
	 * model's output for no reason.
	 */
	readonly placeholder: string;
}

export const CATEGORIES: Record<Category, CategoryDefinition> = {
	email: { group: 'pii', severity: 'medium', placeholder: '[REDACTED_EMAIL]' },
	phone: { group: 'pii', severity: 'medium', placeholder: '[REDACTED_PHONE]' },
	// An address is identifying in context but is also in every traceroute a
	// developer pastes, so it is the mildest of these.
	ip_address: { group: 'pii', severity: 'low', placeholder: '[REDACTED_IP]' },
	credit_card: { group: 'pii', severity: 'high', placeholder: '[REDACTED_CARD]' },
	iban: { group: 'pii', severity: 'high', placeholder: '[REDACTED_IBAN]' },
	// A live long-lived credential in a prompt is the worst case: it reaches a
	// model's context, and from there a log or a cache.
	aws_access_key_id: {
		group: 'cloud_credential',
		severity: 'critical',
		placeholder: '[REDACTED_AWS_KEY]',
	},
	aws_secret_access_key: {
		group: 'cloud_credential',
		severity: 'critical',
		placeholder: '[REDACTED_AWS_SECRET]',
	},
	aws_session_token: {
		group: 'cloud_credential',
		severity: 'high',
		placeholder: '[REDACTED_AWS_SESSION_TOKEN]',
	},
	google_api_key: {
		group: 'cloud_credential',
		severity: 'critical',
		placeholder: '[REDACTED_GOOGLE_API_KEY]',
	},
	github_token: {
		group: 'cloud_credential',
		severity: 'critical',
		placeholder: '[REDACTED_GITHUB_TOKEN]',
	},
	openai_key: {
		group: 'cloud_credential',
		severity: 'critical',
		placeholder: '[REDACTED_OPENAI_KEY]',
	},
	anthropic_key: {
		group: 'cloud_credential',
		severity: 'critical',
		placeholder: '[REDACTED_ANTHROPIC_KEY]',
	},
	slack_token: {
		group: 'cloud_credential',
		severity: 'critical',
		placeholder: '[REDACTED_SLACK_TOKEN]',
	},
	stripe_key: {
		group: 'cloud_credential',
		severity: 'critical',
		placeholder: '[REDACTED_STRIPE_KEY]',
	},
	private_key: {
		group: 'cloud_credential',
		severity: 'critical',
		placeholder: '[REDACTED_PRIVATE_KEY]',
	},
	jwt: { group: 'token', severity: 'high', placeholder: '[REDACTED_JWT]' },
	bearer_token: { group: 'token', severity: 'high', placeholder: '[REDACTED_BEARER_TOKEN]' },
	// Never substituted: an injection is refused, not rewritten. Rewriting it
	// would leave a prompt that reads as if the instruction had been accepted
	// and then lost.
	prompt_injection: { group: 'injection', severity: 'high', placeholder: '[REMOVED_INSTRUCTION]' },
};

/**
 * One match, as a range over the text that was scanned.
 *
 * The matched text itself is deliberately absent. A finding is what goes into
 * a report, and the whole point of the node is that the value does not travel:
 * a report holding the key it redacted is the same leak one step later. The
 * fingerprint is there for correlation instead.
 */
export interface Finding {
	readonly category: Category;
	readonly group: Group;
	readonly severity: Severity;
	/** Offsets into the scanned string, in UTF-16 code units. */
	readonly start: number;
	readonly end: number;
	/**
	 * First 16 hex characters of the SHA-256 of the matched value. Enough to
	 * tell "the same key again" from "a different key", and not enough to
	 * recover a key that is not already known to whoever reads the report.
	 */
	readonly fingerprint: string;
	/** Why the scanner says so, where that is not obvious from the category. */
	readonly detail?: string;
}
