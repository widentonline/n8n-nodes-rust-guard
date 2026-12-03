import { cpSync, globSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// tsc copies nothing that is not TypeScript, and n8n resolves a node's `icon`
// relative to the compiled file. So the SVGs are copied into `dist` beside the
// JavaScript they belong to, keeping the same relative path.
const root = dirname(fileURLToPath(new URL('../package.json', import.meta.url)));

for (const icon of globSync('{nodes,credentials}/**/*.svg', { cwd: root })) {
	cpSync(join(root, icon), join(root, 'dist', icon));
}
