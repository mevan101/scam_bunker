// Dev launcher: passes --env-file=.env only when .env exists.
// Node's --watch + --env-file-if-exists=.env crashes with ENOENT when .env is missing, leaving an orphan server.
'use strict';
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const root = path.resolve(__dirname, '..');
const envFile = path.join(root, '.env');
const args = [
  '--watch-path=server.js',
  '--watch-path=server',
  '--watch-path=public/shared',
];
if (fs.existsSync(envFile)) args.push('--env-file=.env');
args.push('server.js', '--dev', ...process.argv.slice(2));

const child = spawn(process.execPath, args, { cwd: root, stdio: 'inherit' });

for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(sig, () => {
    if (!child.killed) child.kill(sig);
  });
}

child.on('exit', (code, signal) => {
  if (signal) process.kill(process.pid, signal);
  process.exit(code ?? 0);
});
