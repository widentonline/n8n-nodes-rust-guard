import n8nNodesBase from 'eslint-plugin-n8n-nodes-base';
import tsParser from '@typescript-eslint/parser';
import * as jsoncParser from 'jsonc-eslint-parser';

/**
 * `eslint-plugin-n8n-nodes-base` is the only lint that knows what a node
 * description is supposed to look like: alphabetised options, sentence-case
 * actions, a description that is not the display name again. Without it a node
 * loads and still looks wrong in the panel, so it runs over everything here.
 *
 * Four of its credential rules assume a credential holds an API token, and
 * two of these do not. They are turned off below rather than obeyed, because
 * obeying them means calling an HMAC secret and an Ed25519 public key "API"
 * in the interface a user reads.
 */
const NOT_AN_API_CREDENTIAL = {
	// A credential named `rustGuardHmacSecretApi` describes nothing that exists:
	// there is no Rust Guard API behind an HMAC secret, only a sender's secret.
	'n8n-nodes-base/cred-class-name-unsuffixed': 'off',
	'n8n-nodes-base/cred-class-field-name-unsuffixed': 'off',
	'n8n-nodes-base/cred-class-field-display-name-missing-api': 'off',
	'n8n-nodes-base/cred-filename-against-convention': 'off',
};

/**
 * The rule wants the n8n-docs slug a first-party credential uses, which is
 * what its autofix produces. A community package has no page on docs.n8n.io,
 * so the value is the README section — a URL the sibling rule
 * `cred-class-field-documentation-url-not-http-url` requires.
 */
const DOCUMENTATION_IS_A_URL = {
	'n8n-nodes-base/cred-class-field-documentation-url-miscased': 'off',
};

export default [
	{
		ignores: ['dist/**', 'node_modules/**'],
	},
	{
		files: ['package.json'],
		languageOptions: { parser: jsoncParser },
		plugins: { 'n8n-nodes-base': n8nNodesBase },
		rules: n8nNodesBase.configs.community.rules,
	},
	{
		files: ['credentials/**/*.ts'],
		languageOptions: {
			parser: tsParser,
			parserOptions: { project: './tsconfig.json' },
		},
		plugins: { 'n8n-nodes-base': n8nNodesBase },
		rules: {
			...n8nNodesBase.configs.credentials.rules,
			...DOCUMENTATION_IS_A_URL,
		},
	},
	{
		files: ['credentials/RustGuardHmacSecret.credentials.ts'],
		rules: NOT_AN_API_CREDENTIAL,
	},
	{
		files: ['credentials/RustGuardPublicKey.credentials.ts'],
		rules: {
			...NOT_AN_API_CREDENTIAL,
			// A public key is public. Masking it in the interface would only make
			// it harder to check that the right one is configured.
			'n8n-nodes-base/cred-class-field-type-options-password-missing': 'off',
		},
	},
	{
		files: ['nodes/**/*.ts'],
		languageOptions: {
			parser: tsParser,
			parserOptions: { project: './tsconfig.json' },
		},
		plugins: { 'n8n-nodes-base': n8nNodesBase },
		rules: {
			...n8nNodesBase.configs.nodes.rules,
			// Same reason as above: the two credentials this node takes are a
			// secret and a public key, not an API.
			'n8n-nodes-base/node-class-description-credentials-name-unsuffixed': 'off',
		},
	},
];
