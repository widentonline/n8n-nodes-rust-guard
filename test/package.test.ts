import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';

const root = fileURLToPath(new URL('..', import.meta.url));
const require = createRequire(import.meta.url);

interface Manifest {
	readonly main: string;
	readonly types: string;
	readonly files: string[];
	readonly n8n: { n8nNodesApiVersion: number; nodes: string[]; credentials: string[] };
	readonly peerDependencies: Record<string, string>;
	readonly keywords: string[];
	readonly publishConfig?: { access?: string };
}

const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as Manifest;

/**
 * n8n does not read `src` or the TypeScript. It reads the `n8n` block of
 * `package.json`, requires each path in it from `dist`, and `new`s the class it
 * finds. A path that is wrong there makes a node that simply never appears, and
 * nothing in the other tests would say so — they import the TypeScript
 * directly.
 */
describe('as n8n loads it', () => {
	beforeAll(() => {
		if (!existsSync(join(root, 'dist'))) {
			throw new Error('run `npm run build` before this test: it reads dist, as n8n does');
		}
	});

	it('has an entry point that exists and loads without n8n-workflow', () => {
		// A `main` pointing at a file that is not there is broken for anything
		// that requires the package rather than loading it as an n8n extension.
		expect(existsSync(join(root, manifest.main))).toBe(true);
		expect(existsSync(join(root, manifest.types))).toBe(true);

		const loaded = require(join(root, manifest.main)) as Record<string, unknown>;

		for (const name of ['Guard', 'verifyHmac', 'verifyEd25519', 'verifyJwt', 'PRESETS', 'luhn']) {
			expect(typeof loaded[name], name).not.toBe('undefined');
		}

		// n8n supplies `n8n-workflow` itself, so a consumer of the library must
		// not need it; nothing reachable from here may pull it in.
		expect(Object.keys(require.cache).some((path) => path.includes('n8n-workflow'))).toBe(false);
	});

	it('ships no source map pointing at sources it does not ship', () => {
		for (const path of [...manifest.n8n.nodes, manifest.main]) {
			expect(existsSync(join(root, `${path}.map`)), `${path}.map`).toBe(false);
		}
	});

	it('publishes a scoped package as public', () => {
		// A scoped package defaults to restricted, and publishing restricted
		// needs a paid plan, so the publish would fail rather than go private.
		expect(manifest.publishConfig?.access).toBe('public');
	});

	it('is discoverable as a community node package', () => {
		expect(manifest.keywords).toContain('n8n-community-node-package');
		expect(manifest.n8n.n8nNodesApiVersion).toBe(1);
		// n8n supplies `n8n-workflow` itself; bundling a copy gives two
		// incompatible sets of classes in one process.
		expect(Object.keys(manifest.peerDependencies)).toEqual(['n8n-workflow']);
	});

	it('publishes everything the n8n block points at', () => {
		for (const path of [...manifest.n8n.nodes, ...manifest.n8n.credentials]) {
			expect(path.startsWith('dist/'), path).toBe(true);
			expect(
				manifest.files.some((included) => path.startsWith(`${included}/`)),
				`${path} is outside the published files`,
			).toBe(true);
		}
	});

	it('requires and instantiates every node from dist', () => {
		for (const path of manifest.n8n.nodes) {
			const loaded = require(join(root, path)) as Record<string, new () => unknown>;
			const [name] = Object.keys(loaded);

			expect(name, path).toBeDefined();

			const node = new loaded[name!]!() as {
				description: { name: string; displayName: string; version: number; icon?: string };
				execute?: unknown;
			};

			expect(node.description.name, path).toBeTruthy();
			expect(node.description.displayName, path).toBeTruthy();
			expect(node.description.version, path).toBe(1);
			expect(typeof node.execute, path).toBe('function');

			// The icon is resolved relative to the compiled file, so it has to
			// have been copied into dist alongside it.
			const icon = node.description.icon;

			expect(typeof icon).toBe('string');
			expect(
				existsSync(join(root, path, '..', String(icon).slice('file:'.length))),
				`${icon} next to ${path}`,
			).toBe(true);
		}
	});

	it('requires and instantiates every credential from dist', () => {
		const names: string[] = [];

		for (const path of manifest.n8n.credentials) {
			const loaded = require(join(root, path)) as Record<string, new () => unknown>;
			const [exported] = Object.keys(loaded);

			expect(exported, path).toBeDefined();

			const credential = new loaded[exported!]!() as {
				name: string;
				displayName: string;
				properties: unknown[];
			};

			expect(credential.displayName, path).toBeTruthy();
			expect(credential.properties.length, path).toBeGreaterThan(0);
			names.push(credential.name);
		}

		expect(new Set(names).size).toBe(names.length);
		expect(names).toEqual(['rustGuardHmacSecret', 'rustGuardPublicKey', 'rustGuardApi']);
	});

	it('names in dist the credentials the compiled nodes ask for', () => {
		const declared = new Set(
			manifest.n8n.credentials.map((path) => {
				const loaded = require(join(root, path)) as Record<string, new () => { name: string }>;

				return new loaded[Object.keys(loaded)[0]!]!().name;
			}),
		);

		for (const path of manifest.n8n.nodes) {
			const loaded = require(join(root, path)) as Record<
				string,
				new () => { description: { credentials?: Array<{ name: string }> } }
			>;
			const node = new loaded[Object.keys(loaded)[0]!]!();

			for (const credential of node.description.credentials ?? []) {
				expect(declared, `${path} wants ${credential.name}`).toContain(credential.name);
			}
		}
	});
});
