import type {
	IAuthenticateGeneric,
	ICredentialTestRequest,
	ICredentialType,
	INodeProperties,
} from 'n8n-workflow';

/**
 * A self-hosted Rust Guard service: the `llm-guard-rs` proxy in front of
 * Ollama or vLLM.
 *
 * There is no hosted endpoint and no default host. The base URL is whatever
 * the instance was configured with, which is the only address the node ever
 * calls.
 */
export class RustGuardApi implements ICredentialType {
	name = 'rustGuardApi';

	displayName = 'Rust Guard API';

	documentationUrl =
		'https://github.com/widentonline/n8n-nodes-rust-guard#call-a-self-hosted-guard';

	properties: INodeProperties[] = [
		{
			displayName: 'Base URL',
			name: 'baseUrl',
			type: 'string',
			default: 'http://127.0.0.1:8080',
			required: true,
			placeholder: 'http://127.0.0.1:8080',
			description: 'Where the guard listens. No trailing path.',
		},
		{
			displayName: 'API Token',
			name: 'token',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			description:
				'Sent as a bearer token. Leave empty for a guard on a loopback address that requires none.',
		},
		{
			displayName: 'Tenant',
			name: 'tenant',
			type: 'string',
			default: '',
			description:
				'Sent as X-Tenant-Id, which the guard charges its token budget against. Leave empty for a single-tenant deployment.',
		},
	];

	/**
	 * Declared rather than coded, so the headers are added by n8n and the token
	 * never passes through this package. An empty token or tenant yields an
	 * empty header value, which the guard treats as absent.
	 */
	authenticate: IAuthenticateGeneric = {
		type: 'generic',
		properties: {
			headers: {
				Authorization: '={{ $credentials.token ? "Bearer " + $credentials.token : undefined }}',
				'X-Tenant-Id': '={{ $credentials.tenant || undefined }}',
			},
		},
	};

	/**
	 * `/healthz` is the one route the guard answers itself; everything else it
	 * forwards to the model. So it is the only route that tells you the guard
	 * is up rather than telling you about the model behind it.
	 */
	test: ICredentialTestRequest = {
		request: {
			baseURL: '={{ $credentials.baseUrl.replace(/\\/$/, "") }}',
			url: '/healthz',
			method: 'GET',
		},
	};
}
