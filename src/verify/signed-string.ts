/**
 * Building the string that was actually signed.
 *
 * Every provider signs the body, and several sign a timestamp alongside it to
 * make a captured request unusable later. They disagree only on how the two
 * are joined: GitHub signs the body alone, Stripe signs `{timestamp}.{body}`,
 * Slack `v0:{timestamp}:{body}`, Discord `{timestamp}{body}`. A template is
 * enough to cover all of them, so a provider this node has never heard of
 * needs configuration rather than code.
 */

export const BODY = '{body}';
export const TIMESTAMP = '{timestamp}';

export interface SignedStringParts {
	readonly body: Buffer;
	readonly timestamp?: string;
}

export function needsTimestamp(template: string): boolean {
	return template.includes(TIMESTAMP);
}

/**
 * Substitutes into `template` and returns the bytes to sign.
 *
 * The body is spliced in as bytes, never through a string, so a body that is
 * not valid UTF-8 — or that holds a lone surrogate — signs as the bytes that
 * arrived rather than as their replacement characters.
 */
export function buildSignedString(template: string, parts: SignedStringParts): Buffer {
	const chunks: Buffer[] = [];
	let rest = template;

	while (rest !== '') {
		const bodyAt = rest.indexOf(BODY);
		const timestampAt = rest.indexOf(TIMESTAMP);

		if (bodyAt === -1 && timestampAt === -1) {
			chunks.push(Buffer.from(rest, 'utf8'));
			break;
		}

		const first =
			bodyAt === -1 ? timestampAt : timestampAt === -1 ? bodyAt : Math.min(bodyAt, timestampAt);

		if (first > 0) {
			chunks.push(Buffer.from(rest.slice(0, first), 'utf8'));
		}

		if (first === bodyAt) {
			chunks.push(parts.body);
			rest = rest.slice(first + BODY.length);
		} else {
			chunks.push(Buffer.from(parts.timestamp ?? '', 'utf8'));
			rest = rest.slice(first + TIMESTAMP.length);
		}
	}

	return Buffer.concat(chunks);
}

export type TimestampVerdict =
	| { readonly ok: true; readonly skewSeconds: number }
	| { readonly ok: false; readonly reason: 'timestamp_malformed' | 'timestamp_outside_window' };

/**
 * Checks a timestamp against a window.
 *
 * Accepts Unix seconds, Unix milliseconds — told apart by magnitude, because a
 * seconds value large enough to be mistaken for milliseconds is in the year
 * 33658 — or anything `Date` parses, which covers the ISO 8601 form. The
 * window is two-sided: a timestamp far in the future is as suspect as one far
 * in the past, and a replay with the clock wound forward is the usual reason
 * to see one.
 */
export function checkTimestamp(
	timestamp: string,
	toleranceSeconds: number,
	now: Date,
): TimestampVerdict {
	const value = timestamp.trim();

	if (value === '') {
		return { ok: false, reason: 'timestamp_malformed' };
	}

	let signedAt: number;

	if (/^\d+$/.test(value)) {
		const number = Number.parseInt(value, 10);

		signedAt = number > 1e11 ? number : number * 1000;
	} else {
		signedAt = Date.parse(value);
	}

	if (!Number.isFinite(signedAt)) {
		return { ok: false, reason: 'timestamp_malformed' };
	}

	const skewSeconds = (now.getTime() - signedAt) / 1000;

	if (Math.abs(skewSeconds) > toleranceSeconds) {
		return { ok: false, reason: 'timestamp_outside_window' };
	}

	return { ok: true, skewSeconds };
}
