/**
 * The checks that turn a digit-shaped match into a real finding.
 *
 * They exist to keep the false-positive rate low enough that masking can be on
 * by default. A sixteen-digit order number is not a card, and a twenty-two
 * character string beginning `DE89` is not an account unless it checks out.
 */

/**
 * The Luhn checksum (ISO/IEC 7812-1). True when `digits` is a well-formed card
 * number.
 */
export function luhn(digits: string): boolean {
	let sum = 0;
	let double = false;
	let length = 0;

	for (let index = digits.length - 1; index >= 0; index -= 1) {
		const code = digits.charCodeAt(index) - 48;

		if (code < 0 || code > 9) {
			return false;
		}

		length += 1;

		if (double) {
			const doubled = code * 2;

			sum += doubled > 9 ? doubled - 9 : doubled;
		} else {
			sum += code;
		}

		double = !double;
	}

	// The shortest issued card number is 13 digits and the longest is 19.
	// Without the bound, "0" passes.
	return length >= 13 && length <= 19 && sum % 10 === 0;
}

/**
 * A card number only counts if its first digits belong to an issuer range.
 * Checked alongside Luhn, because a random Luhn-valid sixteen-digit number
 * occurs once in ten tries.
 */
export function cardIssuer(digits: string): string | undefined {
	if (digits.length < 4) {
		return undefined;
	}

	const two = Number.parseInt(digits.slice(0, 2), 10);
	const four = Number.parseInt(digits.slice(0, 4), 10);
	const three = Math.trunc(four / 10);

	if (digits.startsWith('4')) {
		return 'Visa';
	}

	if ((two >= 51 && two <= 55) || (four >= 2221 && four <= 2720)) {
		return 'Mastercard';
	}

	if (two === 34 || two === 37) {
		return 'American Express';
	}

	if (four === 6011 || two === 65 || (three >= 644 && three <= 649)) {
		return 'Discover';
	}

	if (four >= 3528 && four <= 3589) {
		return 'JCB';
	}

	if (two === 36 || two === 38 || (three >= 300 && three <= 305)) {
		return 'Diners Club';
	}

	if (two === 62) {
		return 'UnionPay';
	}

	return undefined;
}

const UPPER_A = 'A'.charCodeAt(0);
const UPPER_Z = 'Z'.charCodeAt(0);
const DIGIT_ZERO = '0'.charCodeAt(0);
const DIGIT_NINE = '9'.charCodeAt(0);

/**
 * The ISO 13616 mod-97 check. The country prefix and check digits are moved to
 * the end, letters become two-digit numbers, and the result must be 1 mod 97.
 */
export function iban(candidate: string): boolean {
	const compact = candidate.replace(/\s+/g, '');

	if (compact.length < 15 || compact.length > 34) {
		return false;
	}

	if (!/^[A-Za-z0-9]+$/.test(compact)) {
		return false;
	}

	// Two letters, then two digits.
	if (!/^[A-Za-z]{2}\d{2}/.test(compact)) {
		return false;
	}

	const rearranged = compact.slice(4) + compact.slice(0, 4);
	let remainder = 0;

	for (const character of rearranged) {
		const code = character.toUpperCase().charCodeAt(0);

		if (code >= DIGIT_ZERO && code <= DIGIT_NINE) {
			remainder = (remainder * 10 + (code - DIGIT_ZERO)) % 97;
		} else if (code >= UPPER_A && code <= UPPER_Z) {
			// A = 10 … Z = 35, fed in as two decimal digits.
			remainder = (remainder * 100 + (code - UPPER_A + 10)) % 97;
		} else {
			return false;
		}
	}

	return remainder === 1;
}

/** Strips the separators a human types inside a card or account number. */
export function digitsOnly(value: string): string {
	return value.replace(/\D+/g, '');
}
