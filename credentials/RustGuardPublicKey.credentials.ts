import type { ICredentialType, INodeProperties } from 'n8n-workflow';

/**
 * An Ed25519 public key, for a detached signature or an EdDSA token.
 *
 * A public key is not a secret, but it is a trust anchor: whoever can change
 * it decides which signatures verify. Keeping it in a credential means it is
 * set once by whoever administers the instance rather than per workflow, where
 * an editor could swap it without the change showing up as a credential edit.
 */
export class RustGuardPublicKey implements ICredentialType {
	name = 'rustGuardPublicKey';

	displayName = 'Rust Guard Ed25519 Public Key';

	documentationUrl = 'https://github.com/widentonline/n8n-nodes-rust-guard#verify-a-signature';

	properties: INodeProperties[] = [
		{
			displayName: 'Public Key',
			name: 'publicKey',
			type: 'string',
			typeOptions: { rows: 4 },
			default: '',
			required: true,
			placeholder: '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA...\n-----END PUBLIC KEY-----',
			description:
				'PEM (SubjectPublicKeyInfo), or the raw 32 bytes in hex or base64. Discord publishes its application public key as hex, so either form works without conversion.',
		},
	];
}
