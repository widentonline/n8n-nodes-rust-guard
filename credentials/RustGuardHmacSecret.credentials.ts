import type { ICredentialType, INodeProperties } from 'n8n-workflow';

/**
 * The shared secret a sender signs its webhooks with.
 *
 * It lives in a credential rather than in a header expression on the node so
 * that it is encrypted at rest, is not in the workflow JSON that gets exported
 * or committed, and does not appear in an execution's saved parameters.
 */
export class RustGuardHmacSecret implements ICredentialType {
	name = 'rustGuardHmacSecret';

	displayName = 'Rust Guard HMAC Secret';

	documentationUrl = 'https://github.com/widentonline/n8n-nodes-rust-guard#verify-a-signature';

	properties: INodeProperties[] = [
		{
			displayName: 'Secret',
			name: 'secret',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			required: true,
			description:
				"The signing secret the sender was given: GitHub's webhook secret, Stripe's endpoint secret, Slack's signing secret",
		},
	];
}
