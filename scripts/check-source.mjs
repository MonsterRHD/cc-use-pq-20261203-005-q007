import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';

for (const folder of ['bin', 'src', 'examples', 'test', 'scripts']) {
  const files = readdirSync(folder, { recursive: true }).filter((file) => file.endsWith('.mjs'));
  for (const file of files) {
    const result = spawnSync(process.execPath, ['--check', join(folder, file)], { stdio: 'inherit' });
    if (result.error) throw result.error;
    if (result.status !== 0) process.exit(result.status || 1);
  }
}
