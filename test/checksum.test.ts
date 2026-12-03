import { describe, expect, it } from 'vitest';

import { cardIssuer, digitsOnly, iban, luhn } from '../src/sanitise/checksum';

describe('luhn', () => {
	it('accepts the card numbers the networks publish for testing', () => {
		for (const number of [
			'4242424242424242',
			'4000056655665556',
			'5555555555554444',
			'2223003122003222',
			'378282246310005',
			'6011111111111117',
			'3566002020360505',
			'6200000000000005',
		]) {
			expect(luhn(number), number).toBe(true);
			expect(cardIssuer(number), number).toBeDefined();
		}
	});

	it('rejects a number that is only card-shaped', () => {
		// One digit changed in a valid number.
		expect(luhn('4242424242424243')).toBe(false);
		// An order number of the right length.
		expect(luhn('1234567890123456')).toBe(false);
		// Too short and too long.
		expect(luhn('424242424242')).toBe(false);
		expect(luhn('42424242424242424242')).toBe(false);
		expect(luhn('0')).toBe(false);
		expect(luhn('')).toBe(false);
		// Separators are the caller's to strip.
		expect(luhn('4242-4242-4242-4242')).toBe(false);
	});

	it('requires an issuer range as well as the checksum', () => {
		// Luhn-valid and the right length, but in no issuer's range, so it is far
		// more likely to be an identifier that happens to check out.
		expect(luhn('9999999999999995')).toBe(true);
		expect(cardIssuer('9999999999999995')).toBeUndefined();
	});

	it('names the issuer', () => {
		expect(cardIssuer('4242424242424242')).toBe('Visa');
		expect(cardIssuer('5555555555554444')).toBe('Mastercard');
		expect(cardIssuer('378282246310005')).toBe('American Express');
		expect(cardIssuer('6011111111111117')).toBe('Discover');
		expect(cardIssuer('3566002020360505')).toBe('JCB');
		expect(cardIssuer('6200000000000005')).toBe('UnionPay');
	});
});

describe('iban', () => {
	it('accepts the examples the registry publishes', () => {
		for (const account of [
			'GB82WEST12345698765432',
			'DE89370400440532013000',
			'FR1420041010050500013M02606',
			'RO49AAAA1B31007593840000',
			'NL91ABNA0417164300',
			'BE68539007547034',
		]) {
			expect(iban(account), account).toBe(true);
		}
	});

	it('rejects a wrong check digit and the wrong shape', () => {
		expect(iban('GB82WEST12345698765431')).toBe(false);
		expect(iban('DE89370400440532013001')).toBe(false);
		expect(iban('1234370400440532013000')).toBe(false);
		expect(iban('DEXX370400440532013000')).toBe(false);
		expect(iban('DE89')).toBe(false);
		expect(iban('DE89-3704-0044-0532-0130-00')).toBe(false);
	});

	it('ignores the spaces a human types', () => {
		expect(iban('DE89 3704 0044 0532 0130 00')).toBe(true);
	});
});

describe('digitsOnly', () => {
	it('strips the separators in a written number', () => {
		expect(digitsOnly('4242-4242 4242.4242')).toBe('4242424242424242');
	});
});
