/**
 * Decoding a signature off the wire, strictly.
 *
 * `Buffer.from` never throws: it skips whatever it cannot read, so a signature
 * with a character missing decodes to a shorter buffer rather than an error,
 * and a comparison against it fails for the wrong reason. Each decoder here
 * rejects anything that is not exactly the encoding it was told to expect, so
 * a caller can tell "this is not a signature" from "this is the wrong
 * signature".
 */

export type SignatureEncoding = 'hex' | 'base64' | 'base64url';

const HEX = /^[0-9a-fA-F]+$/;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
const BASE64URL = /^[A-Za-z0-9\-_]+={0,2}$/;

export function decodeSignature(
	signature: string,
	encoding: SignatureEncoding,
): Buffer | undefined {
	const value = signature.trim();

	if (value === '') {
		return undefined;
	}

	switch (encoding) {
		case 'hex':
			if (value.length % 2 !== 0 || !HEX.test(value)) {
				return undefined;
			}

			return Buffer.from(value, 'hex');

		case 'base64':
			if (!BASE64.test(value) || !isBase64Length(value)) {
				return undefined;
			}

			return Buffer.from(value, 'base64');

		case 'base64url':
			if (!BASE64URL.test(value) || !isBase64Length(value)) {
				return undefined;
			}

			return Buffer.from(value, 'base64url');
	}
}

/** Base64 is four characters to three bytes; a length of 1 mod 4 cannot occur. */
function isBase64Length(value: string): boolean {
	const unpadded = value.replace(/=+$/, '').length;

	return unpadded % 4 !== 1;
}

/** Decodes a base64url segment of a JWT, which never carries padding. */
export function decodeSegment(segment: string): Buffer | undefined {
	if (segment === '' || !BASE64URL.test(segment) || segment.includes('=')) {
		return undefined;
	}

	return Buffer.from(segment, 'base64url');
}
