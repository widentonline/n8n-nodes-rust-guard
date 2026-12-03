/**
 * Injection phrases, matched leftmost-longest and case-insensitively.
 *
 * `llm-guard-rs` builds one Aho-Corasick automaton over the whole list, which
 * is the right tool when the list is long and the text is one string. Here the
 * list is bucketed by first character and each bucket is tried longest-first,
 * which gives the same leftmost-longest answer without a dependency: so
 * "ignore all previous instructions" is reported once rather than also as the
 * shorter phrase inside it.
 */

import { PHRASES } from './phrases';
import type { Candidate } from './patterns';

/**
 * Folds A-Z and nothing else.
 *
 * `String.prototype.toLowerCase` is not length-preserving — Turkish dotted
 * capital I lower-cases to two code units — and a span found in a folded copy
 * is reported against the original, so a shift of one would mask the wrong
 * characters. Matching is ASCII-case-insensitive for the same reason it is in
 * `llm-guard-rs`.
 */
function asciiLower(value: string): string {
	let result = '';

	for (let index = 0; index < value.length; index += 1) {
		const code = value.charCodeAt(index);

		result += code >= 65 && code <= 90 ? String.fromCharCode(code + 32) : value[index];
	}

	return result;
}

export class Phrases {
	/** Phrases keyed by their lower-case first character, longest first. */
	private readonly buckets = new Map<string, string[]>();

	private readonly all: string[];

	/**
	 * `extra` is trimmed, lower-cased and de-duplicated against the built-in
	 * list, so a deployment can add a phrase without worrying whether it is
	 * already there.
	 */
	constructor(extra: readonly string[] = []) {
		const seen = new Set<string>();
		const phrases: string[] = [];

		for (const phrase of [...PHRASES, ...extra]) {
			const normalised = asciiLower(phrase.trim());

			if (normalised === '' || seen.has(normalised)) {
				continue;
			}

			seen.add(normalised);
			phrases.push(normalised);
		}

		this.all = phrases;

		for (const phrase of phrases) {
			const first = phrase[0];

			if (first === undefined) {
				continue;
			}

			const bucket = this.buckets.get(first);

			if (bucket === undefined) {
				this.buckets.set(first, [phrase]);
			} else {
				bucket.push(phrase);
			}
		}

		for (const bucket of this.buckets.values()) {
			bucket.sort((left, right) => right.length - left.length);
		}
	}

	get length(): number {
		return this.all.length;
	}

	/**
	 * Every phrase found, as a candidate over the matched span.
	 *
	 * The phrase itself goes in the detail, unlike a masked value: it comes from
	 * the built-in list or from the node's own configuration, so recording it
	 * says which rule fired and discloses nothing.
	 */
	scan(text: string): Candidate[] {
		const lowered = asciiLower(text);
		const found: Candidate[] = [];

		let index = 0;

		while (index < lowered.length) {
			const bucket = this.buckets.get(lowered[index] as string);

			if (bucket === undefined) {
				index += 1;
				continue;
			}

			const match = bucket.find((phrase) => lowered.startsWith(phrase, index));

			if (match === undefined) {
				index += 1;
				continue;
			}

			found.push({
				category: 'prompt_injection',
				start: index,
				end: index + match.length,
				value: text.slice(index, index + match.length),
				detail: match,
			});

			index += match.length;
		}

		return found;
	}
}
