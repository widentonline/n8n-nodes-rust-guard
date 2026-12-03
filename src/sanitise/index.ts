import { createHash } from 'node:crypto';

import {
	atLeast,
	CATEGORIES,
	type Category,
	type Finding,
	type Group,
	severityRank,
	type Severity,
} from './finding';
import { Phrases } from './literal';
import { type Candidate, scanPatterns } from './patterns';

export {
	CATEGORIES,
	GROUPS,
	type Category,
	type Finding,
	type Group,
	type Severity,
} from './finding';
export { PHRASES } from './phrases';

export interface GuardOptions {
	/** Which families to act on. Anything absent is not scanned for. */
	readonly groups?: readonly Group[];
	/** Findings below this are dropped from the report and left in the text. */
	readonly minimumSeverity?: Severity;
	/** Added to the built-in injection phrase list, lower-cased and trimmed. */
	readonly extraPhrases?: readonly string[];
}

export interface GuardResult {
	/** The text with every reported value replaced by its placeholder. */
	readonly text: string;
	/** True when the text was changed. */
	readonly masked: boolean;
	/**
	 * True when an injection phrase was found. The phrase is not substituted,
	 * so a caller that ignores this flag forwards a prompt that still carries
	 * the instruction.
	 */
	readonly injection: boolean;
	readonly findings: readonly Finding[];
}

const ALL_GROUPS: readonly Group[] = ['pii', 'cloud_credential', 'token', 'injection'];

/**
 * A compiled rule set. Building one compiles the phrase buckets, so build it
 * once per distinct option set and keep it; `scan` holds no state.
 */
export class Guard {
	private readonly groups: ReadonlySet<Group>;

	private readonly minimum: Severity;

	private readonly phrases: Phrases;

	constructor(options: GuardOptions = {}) {
		this.groups = new Set(options.groups ?? ALL_GROUPS);
		this.minimum = options.minimumSeverity ?? 'low';
		this.phrases = new Phrases(options.extraPhrases ?? []);
	}

	get phraseCount(): number {
		return this.phrases.length;
	}

	/** Every finding in `text`, ordered by position and never overlapping. */
	scan(text: string): Finding[] {
		const candidates: Candidate[] = [];

		if (this.groups.has('pii') || this.groups.has('cloud_credential') || this.groups.has('token')) {
			candidates.push(...scanPatterns(text));
		}

		if (this.groups.has('injection')) {
			candidates.push(...this.phrases.scan(text));
		}

		const wanted = candidates.filter((candidate) => {
			const definition = CATEGORIES[candidate.category];

			return this.groups.has(definition.group) && atLeast(definition.severity, this.minimum);
		});

		return resolve(wanted);
	}

	/**
	 * Scans, then replaces each finding with its category's placeholder.
	 *
	 * An injection phrase is reported and left where it is. Rewriting it would
	 * leave a prompt that reads as if the instruction had been accepted and
	 * then lost, so the decision of what to do about it belongs to the caller.
	 */
	sanitise(text: string): GuardResult {
		const findings = this.scan(text);

		let out = '';
		let cursor = 0;
		let masked = false;
		let injection = false;

		for (const finding of findings) {
			if (finding.category === 'prompt_injection') {
				injection = true;
				continue;
			}

			out += text.slice(cursor, finding.start) + CATEGORIES[finding.category].placeholder;
			cursor = finding.end;
			masked = true;
		}

		out += text.slice(cursor);

		return { text: out, masked, injection, findings };
	}
}

/**
 * Reduces a set of possibly overlapping candidates to a disjoint set of
 * findings, ordered by position.
 *
 * Strongest first: higher severity wins, then the longer match, then the
 * earlier one, then the category name so the result does not depend on the
 * order the rules ran in. Taking the longer match on a tie is what makes
 * `Bearer eyJ…` mask the whole token rather than only the JWT inside it.
 */
export function resolve(candidates: readonly Candidate[]): Finding[] {
	const ordered = [...candidates].sort((left, right) => {
		const leftDefinition = CATEGORIES[left.category];
		const rightDefinition = CATEGORIES[right.category];

		return (
			severityRank(rightDefinition.severity) - severityRank(leftDefinition.severity) ||
			right.end - right.start - (left.end - left.start) ||
			left.start - right.start ||
			left.category.localeCompare(right.category)
		);
	});

	const kept: Candidate[] = [];

	for (const candidate of ordered) {
		if (candidate.end <= candidate.start) {
			continue;
		}

		const overlaps = kept.some(
			(existing) => candidate.start < existing.end && existing.start < candidate.end,
		);

		if (!overlaps) {
			kept.push(candidate);
		}
	}

	kept.sort((left, right) => left.start - right.start);

	return kept.map(toFinding);
}

/**
 * First 16 hex characters of the SHA-256 of the value: enough to tell "the
 * same key again" from "a different key", and not enough to recover a key that
 * is not already known to whoever reads the report.
 */
export function fingerprint(value: string): string {
	return createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 16);
}

function toFinding(candidate: Candidate): Finding {
	const definition = CATEGORIES[candidate.category];

	return {
		category: candidate.category,
		group: definition.group,
		severity: definition.severity,
		start: candidate.start,
		end: candidate.end,
		fingerprint: fingerprint(candidate.value),
		...(candidate.detail === undefined ? {} : { detail: candidate.detail }),
	};
}

export function placeholderFor(category: Category): string {
	return CATEGORIES[category].placeholder;
}
