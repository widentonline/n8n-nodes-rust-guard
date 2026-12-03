import { rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

// `rm -rf dist` without depending on a shell, so the build behaves the same
// on a Windows host running n8n as it does here.
rmSync(fileURLToPath(new URL('../dist', import.meta.url)), {
	recursive: true,
	force: true,
});
