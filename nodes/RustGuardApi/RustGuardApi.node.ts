import {
	type IDataObject,
	type IExecuteFunctions,
	type IHttpRequestOptions,
	type INodeExecutionData,
	type INodeType,
	type INodeTypeDescription,
	NodeOperationError,
} from 'n8n-workflow';

/**
 * Calls a self-hosted Rust Guard service: the `llm-guard-rs` proxy sitting in
 * front of Ollama or vLLM.
 *
 * The guard answers `/healthz` itself and forwards everything else to the
 * model, masking on the way through. So this node is a thin, authenticated
 * client for an OpenAI-shaped endpoint — the reason to use it rather than the
 * HTTP Request node is that the base URL and the token live in a credential
 * instead of in a header expression on the node, where an export or a shared
 * workflow carries them along.
 *
 * It calls the base URL from that credential and nothing else. There is no
 * hosted endpoint, no default host and no telemetry.
 */
export class RustGuardApi implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'Rust Guard API',
		name: 'rustGuardApi',
		icon: 'file:rustGuardApi.svg',
		group: ['transform'],
		version: 1,
		subtitle: '={{ $parameter["operation"] }}',
		description: 'Send a prompt through a self-hosted Rust Guard to a local model',
		defaults: {
			name: 'Rust Guard API',
		},
		inputs: ['main'],
		outputs: ['main'],
		credentials: [{ name: 'rustGuardApi', required: true }],
		properties: [
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				default: 'chatCompletion',
				options: [
					{
						name: 'Chat Completion',
						value: 'chatCompletion',
						description: 'Send messages through the guard to the model behind it',
						action: 'Send a chat completion through the guard',
					},
					{
						name: 'Health',
						value: 'health',
						description: 'Ask the guard whether it is up. The only route it answers itself.',
						action: 'Check the guard',
					},
				],
			},
			{
				displayName: 'Model',
				name: 'model',
				type: 'string',
				default: '',
				required: true,
				placeholder: 'llama3.1:8b',
				description: 'Whatever the inference server behind the guard calls it',
				displayOptions: { show: { operation: ['chatCompletion'] } },
			},
			{
				displayName: 'Messages',
				name: 'messages',
				type: 'json',
				default: '[\n  {\n    "role": "user",\n    "content": ""\n  }\n]',
				required: true,
				displayOptions: { show: { operation: ['chatCompletion'] } },
			},
			{
				displayName: 'Options',
				name: 'options',
				type: 'collection',
				placeholder: 'Add option',
				default: {},
				displayOptions: { show: { operation: ['chatCompletion'] } },
				options: [
					{
						displayName: 'Extra Body Fields',
						name: 'extraBody',
						type: 'json',
						default: '{}',
						description:
							'Merged into the request body. The guard forwards anything it does not model, so a field this node has never heard of reaches the inference server untouched.',
					},
					{
						displayName: 'Max Tokens',
						name: 'max_tokens',
						type: 'number',
						default: 1024,
						typeOptions: { minValue: 1 },
					},
					{
						displayName: 'Path',
						name: 'path',
						type: 'string',
						default: '/v1/chat/completions',
						description:
							'The route on the guard. Change it for an inference server that is not OpenAI-shaped.',
					},
					{
						displayName: 'Temperature',
						name: 'temperature',
						type: 'number',
						default: 0.2,
						typeOptions: { minValue: 0, maxValue: 2, numberPrecision: 2 },
					},
					{
						displayName: 'Timeout (Ms)',
						name: 'timeout',
						type: 'number',
						default: 120000,
						typeOptions: { minValue: 1000 },
						description: 'A local model on CPU is slow; the default allows two minutes',
					},
				],
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		const out: INodeExecutionData[] = [];

		const credentials = (await this.getCredentials('rustGuardApi')) as { baseUrl: string };
		const baseUrl = credentials.baseUrl.replace(/\/+$/, '');

		for (let index = 0; index < items.length; index += 1) {
			try {
				const operation = this.getNodeParameter('operation', index) as 'chatCompletion' | 'health';

				const request: IHttpRequestOptions =
					operation === 'health'
						? { method: 'GET', url: `${baseUrl}/healthz`, json: false, timeout: 10000 }
						: chatCompletion.call(this, index, baseUrl);

				const response: unknown = await this.helpers.httpRequestWithAuthentication.call(
					this,
					'rustGuardApi',
					request,
				);

				out.push({
					json:
						operation === 'health'
							? { healthy: true, body: typeof response === 'string' ? response : '' }
							: (response as IDataObject),
					pairedItem: { item: index },
				});
			} catch (error) {
				if (this.continueOnFail()) {
					out.push({
						json: { error: (error as Error).message },
						pairedItem: { item: index },
					});

					continue;
				}

				throw error;
			}
		}

		return [out];
	}
}

function chatCompletion(
	this: IExecuteFunctions,
	index: number,
	baseUrl: string,
): IHttpRequestOptions {
	const options = this.getNodeParameter('options', index, {}) as {
		path?: string;
		temperature?: number;
		max_tokens?: number;
		timeout?: number;
		extraBody?: string | IDataObject;
	};

	const body: IDataObject = {
		model: this.getNodeParameter('model', index) as string,
		messages: asJson.call(this, this.getNodeParameter('messages', index), index, 'Messages'),
		...(options.temperature === undefined ? {} : { temperature: options.temperature }),
		...(options.max_tokens === undefined ? {} : { max_tokens: options.max_tokens }),
	};

	if (options.extraBody !== undefined) {
		const extra = asJson.call(this, options.extraBody, index, 'Extra Body Fields');

		if (Array.isArray(extra)) {
			throw new NodeOperationError(this.getNode(), 'Extra Body Fields must be an object', {
				itemIndex: index,
			});
		}

		Object.assign(body, extra);
	}

	const path = options.path ?? '/v1/chat/completions';

	return {
		method: 'POST',
		url: `${baseUrl}${path.startsWith('/') ? path : `/${path}`}`,
		body,
		json: true,
		timeout: options.timeout ?? 120000,
	};
}

function asJson(
	this: IExecuteFunctions,
	raw: unknown,
	index: number,
	field: string,
): IDataObject | IDataObject[] {
	if (typeof raw !== 'string') {
		return raw as IDataObject | IDataObject[];
	}

	try {
		return JSON.parse(raw) as IDataObject | IDataObject[];
	} catch {
		throw new NodeOperationError(this.getNode(), `${field} is not valid JSON`, {
			itemIndex: index,
		});
	}
}
