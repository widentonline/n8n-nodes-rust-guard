import {
	type IDataObject,
	type IExecuteFunctions,
	type INodeExecutionData,
	type INodeType,
	type INodeTypeDescription,
	NodeOperationError,
} from 'n8n-workflow';

import { type Finding, type Group, Guard, type Severity } from '../../src/sanitise';

/**
 * One message of an OpenAI-shaped array. Only `content` matters here; every
 * other field is carried through untouched, because a flow downstream reads
 * `role` and `name` and a sanitiser that dropped them would break it.
 */
type ChatMessage = IDataObject;

/**
 * A finding as it is reported. In messages mode the span is relative to one
 * message, so the message's position travels with it: without that, two
 * findings at offset 40 would be indistinguishable.
 */
type ReportedFinding = Finding & { readonly message?: number };

interface Sanitised {
	readonly value: string | IDataObject[];
	readonly masked: boolean;
	readonly findings: readonly ReportedFinding[];
}

export class RustGuardSanitise implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'Rust Guard Sanitise',
		name: 'rustGuardSanitise',
		icon: 'file:rustGuardSanitise.svg',
		group: ['transform'],
		version: 1,
		subtitle: '={{ $parameter["mode"] }}',
		description:
			'Mask personal data, cloud credentials and tokens in a prompt, and catch an instruction aimed at the model',
		defaults: {
			name: 'Rust Guard Sanitise',
		},
		inputs: ['main'],
		outputs: ['main'],
		properties: [
			{
				displayName: 'Mode',
				name: 'mode',
				type: 'options',
				noDataExpression: true,
				default: 'text',
				options: [
					{
						name: 'Text',
						value: 'text',
						description: 'Scan one string',
					},
					{
						name: 'Chat Messages',
						value: 'messages',
						description:
							'Scan the content of every message in an OpenAI-shaped array, not only the last one',
					},
				],
			},
			{
				displayName: 'Text',
				name: 'text',
				type: 'string',
				default: '',
				required: true,
				typeOptions: { rows: 4 },
				placeholder: '{{ $json.prompt }}',
				displayOptions: { show: { mode: ['text'] } },
			},
			{
				displayName: 'Messages',
				name: 'messages',
				type: 'json',
				default: '',
				required: true,
				placeholder: '{{ $json.messages }}',
				description:
					"An array of objects each carrying a string content. A retrieved document arrives as one of these, which is where indirect injection comes from, so every message is scanned and not just the user's own.",
				displayOptions: { show: { mode: ['messages'] } },
			},
			{
				displayName: 'Act On',
				name: 'groups',
				type: 'multiOptions',
				default: ['pii', 'cloud_credential', 'token', 'injection'],
				description: 'Families to scan for. Anything left out is not looked for at all.',
				options: [
					{
						name: 'Cloud Credentials',
						value: 'cloud_credential',
						description:
							'AWS keys, GitHub, Slack, Stripe, Google and model-provider keys, private key blocks',
					},
					{
						name: 'Personal Data',
						value: 'pii',
						description: 'Email addresses, phone numbers, IP addresses, card numbers, IBANs',
					},
					{
						name: 'Prompt Injection',
						value: 'injection',
						description: 'Instructions addressed to the model rather than to the reader',
					},
					{
						name: 'Tokens',
						value: 'token',
						description: 'JWTs and Authorization bearer values',
					},
				],
			},
			{
				displayName: 'On Injection',
				name: 'onInjection',
				type: 'options',
				default: 'error',
				description:
					'An injection phrase is reported but never substituted: rewriting it would leave a prompt that reads as if the instruction had been accepted and then lost',
				displayOptions: { show: { groups: ['injection'] } },
				options: [
					{
						name: 'Stop the Flow',
						value: 'error',
						description: 'The prompt never reaches the model',
					},
					{
						name: 'Pass the Item On',
						value: 'output',
						description: 'Marks it and lets an IF node decide',
					},
				],
			},
			{
				displayName: 'Options',
				name: 'options',
				type: 'collection',
				placeholder: 'Add option',
				default: {},
				options: [
					{
						displayName: 'Extra Injection Phrases',
						name: 'extraPhrases',
						type: 'string',
						default: '',
						typeOptions: { rows: 3 },
						description:
							'One phrase per line, added to the built-in list. Matched case-insensitively as a substring, so keep them specific: a phrase that appears in ordinary prose gets the whole guard turned off.',
					},
					{
						displayName: 'Include Findings',
						name: 'includeFindings',
						type: 'boolean',
						default: true,
						description:
							'Whether to list what was found. A finding carries the category, the span and a fingerprint — never the value, so the report is safe to log.',
					},
					{
						displayName: 'Minimum Severity',
						name: 'minimumSeverity',
						type: 'options',
						default: 'low',
						description: 'Anything below this is reported nowhere and left in the text',
						options: [
							{ name: 'Critical', value: 'critical' },
							{ name: 'High', value: 'high' },
							{ name: 'Low', value: 'low' },
							{ name: 'Medium', value: 'medium' },
						],
					},
					{
						displayName: 'Output Property',
						name: 'outputProperty',
						type: 'string',
						default: 'sanitised',
						description:
							'Which property of the outgoing item holds the sanitised text or messages. The report always goes to rustGuard.',
					},
				],
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		const out: INodeExecutionData[] = [];

		// One Guard per node run, not per item: building it compiles the phrase
		// buckets, and the options are the same for every item.
		const options = this.getNodeParameter('options', 0, {}) as {
			extraPhrases?: string;
			includeFindings?: boolean;
			minimumSeverity?: Severity;
			outputProperty?: string;
		};

		const guard = new Guard({
			groups: this.getNodeParameter('groups', 0) as Group[],
			minimumSeverity: options.minimumSeverity ?? 'low',
			extraPhrases: (options.extraPhrases ?? '')
				.split('\n')
				.map((phrase) => phrase.trim())
				.filter((phrase) => phrase !== ''),
		});

		const mode = this.getNodeParameter('mode', 0) as 'text' | 'messages';
		const property = options.outputProperty ?? 'sanitised';
		const includeFindings = options.includeFindings ?? true;

		for (let index = 0; index < items.length; index += 1) {
			try {
				const result =
					mode === 'text'
						? sanitiseText.call(this, guard, index)
						: sanitiseMessages.call(this, guard, index);

				const injection = result.findings.some(
					(finding) => finding.category === 'prompt_injection',
				);

				if (
					injection &&
					(this.getNodeParameter('onInjection', index, 'error') as string) === 'error'
				) {
					throw new NodeOperationError(
						this.getNode(),
						'The prompt carries an instruction aimed at the model',
						{
							itemIndex: index,
							description: `Matched: ${result.findings
								.filter((finding) => finding.category === 'prompt_injection')
								.map((finding) => finding.detail ?? 'a built-in phrase')
								.join(', ')}. Nothing was passed on.`,
						},
					);
				}

				out.push({
					json: {
						...(items[index]?.json ?? {}),
						[property]: result.value,
						rustGuard: {
							mode,
							masked: result.masked,
							injection,
							findingCount: result.findings.length,
							...(includeFindings ? { findings: result.findings as unknown as IDataObject[] } : {}),
						},
					},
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

function sanitiseText(this: IExecuteFunctions, guard: Guard, index: number): Sanitised {
	const result = guard.sanitise(this.getNodeParameter('text', index) as string);

	return { value: result.text, masked: result.masked, findings: result.findings };
}

/**
 * Sanitises every message's content, reporting the findings of all of them
 * together.
 *
 * Every message is scanned, not only the last: an instruction arriving inside a
 * retrieved document is the shape indirect injection takes, and that document
 * is one of these messages rather than anything the user typed.
 */
function sanitiseMessages(this: IExecuteFunctions, guard: Guard, index: number): Sanitised {
	const messages = parseMessages.call(this, this.getNodeParameter('messages', index), index);

	const sanitised: ChatMessage[] = [];
	const findings: ReportedFinding[] = [];
	let masked = false;

	messages.forEach((message, position) => {
		const content = message['content'];

		if (typeof content !== 'string') {
			sanitised.push(message);

			return;
		}

		const result = guard.sanitise(content);

		masked = masked || result.masked;

		for (const finding of result.findings) {
			findings.push({ ...finding, message: position });
		}

		sanitised.push({ ...message, content: result.text });
	});

	return { value: sanitised, masked, findings };
}

function parseMessages(this: IExecuteFunctions, raw: unknown, index: number): ChatMessage[] {
	const value: unknown = typeof raw === 'string' ? tryParse.call(this, raw, index) : raw;

	if (!Array.isArray(value)) {
		throw new NodeOperationError(this.getNode(), 'Messages must be an array of objects', {
			itemIndex: index,
		});
	}

	return value.map((message: unknown, position: number) => {
		if (typeof message !== 'object' || message === null || Array.isArray(message)) {
			throw new NodeOperationError(this.getNode(), `Message ${position} is not an object`, {
				itemIndex: index,
			});
		}

		return message as ChatMessage;
	});
}

function tryParse(this: IExecuteFunctions, raw: string, index: number): unknown {
	try {
		return JSON.parse(raw);
	} catch {
		throw new NodeOperationError(this.getNode(), 'Messages is not valid JSON', {
			itemIndex: index,
		});
	}
}
