import type {
	IExecuteFunctions,
	IHttpRequestOptions,
	INode,
	INodeExecutionData,
	INodeType,
} from 'n8n-workflow';

/**
 * Just enough of `IExecuteFunctions` to run a node's `execute` outside n8n.
 *
 * The alternative is to test only the pure functions in `src`, which would
 * leave the parameter names, the credential names and the `displayOptions`
 * wiring untested — and those are exactly what a refactor breaks, because
 * nothing but a running n8n reads them.
 */
export interface Call {
	readonly parameters: Record<string, unknown>;
	readonly items?: INodeExecutionData[];
	readonly credentials?: Record<string, Record<string, unknown>>;
	readonly binary?: Record<string, Buffer>;
	readonly continueOnFail?: boolean;
	readonly http?: (options: IHttpRequestOptions) => unknown;
}

export interface Recorded {
	readonly credentialsType: string;
	readonly options: IHttpRequestOptions;
}

export async function run(
	node: INodeType,
	call: Call,
): Promise<{ items: INodeExecutionData[]; requests: Recorded[] }> {
	const items: INodeExecutionData[] = call.items ?? [{ json: {} }];
	const requests: Recorded[] = [];

	const fake = {
		getInputData: () => items,

		getNodeParameter: (name: string, _index: number, fallback?: unknown) => {
			if (name in call.parameters) {
				return call.parameters[name];
			}

			if (fallback !== undefined) {
				return fallback;
			}

			// n8n throws for a parameter the node asks for and the workflow has
			// not set. Mimicking that is the point: a node reading a name that no
			// property declares should fail the test, not read `undefined`.
			throw new Error(`the node asked for an unset parameter: ${name}`);
		},

		getCredentials: async (type: string) => {
			const credentials = call.credentials?.[type];

			if (credentials === undefined) {
				throw new Error(`the node asked for credentials it was not given: ${type}`);
			}

			return credentials;
		},

		getNode: (): INode =>
			({
				id: 'test',
				name: 'Test',
				type: 'test',
				typeVersion: 1,
				position: [0, 0],
				parameters: {},
			}) as INode,

		continueOnFail: () => call.continueOnFail ?? false,

		helpers: {
			assertBinaryData: (_index: number, property: string) => {
				if (call.binary?.[property] === undefined) {
					throw new Error(`no binary property "${property}" on the item`);
				}

				return { data: '', mimeType: 'application/octet-stream' };
			},

			getBinaryDataBuffer: async (_index: number, property: string) => {
				const buffer = call.binary?.[property];

				if (buffer === undefined) {
					throw new Error(`no binary property "${property}" on the item`);
				}

				return buffer;
			},

			httpRequestWithAuthentication: async function (
				credentialsType: string,
				options: IHttpRequestOptions,
			) {
				requests.push({ credentialsType, options });

				return call.http?.(options);
			},
		},
	} as unknown as IExecuteFunctions;

	const out = await node.execute?.call(fake);

	return { items: out?.[0] ?? [], requests };
}
