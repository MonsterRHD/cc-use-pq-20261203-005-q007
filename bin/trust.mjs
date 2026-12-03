import { commands, TerminalTrust } from '../src/application.mjs';
import { readInput } from '../src/contracts/json-input.mjs';
import { ContractError, requireThat, text, utc } from '../src/contracts/value.mjs';

function parseArguments(args) {
  let database = 'terminal-trust.sqlite';
  let at = Date.now();
  const seen = new Set();
  const options = new Set(['--db', '--at']);
  const remaining = [...args];
  while (options.has(remaining[0])) {
    const option = remaining.shift();
    requireThat(!seen.has(option), 'invalid_arguments', '参数不能重复');
    seen.add(option);
    const value = remaining.shift();
    if (option === '--db') database = text(value, '--db', 1024);
    else at = utc(value, '--at');
  }
  const command = remaining.shift();
  requireThat(remaining.length === 0 && Object.hasOwn(commands, command),
    'unknown_command', '使用 --help 查看支持的命令');
  return { database, at, command };
}

function help() {
  process.stdout.write('用法  node bin/trust.mjs [--db 路径] [--at UTC 时间] 命令 < 请求.json\n\n');
  for (const [command, purpose] of Object.entries(commands)) {
    process.stdout.write(`  ${command.padEnd(21)} ${purpose}\n`);
  }
}

async function main(args) {
  if (args.length === 0 || (args.length === 1 && args[0] === '--help')) {
    help();
    return;
  }
  const options = parseArguments(args);
  const request = await readInput(process.stdin);
  const app = new TerminalTrust(options.database);
  try {
    console.log(JSON.stringify(app.execute(options.command, request, options.at)));
  } finally {
    app.close();
  }
}

try {
  await main(process.argv.slice(2));
} catch (error) {
  const safe = error instanceof ContractError;
  console.error(JSON.stringify({
    error: safe ? error.code : 'storage_failure',
    message: safe ? error.message : '无法完成本地处理',
  }));
  process.exitCode = safe ? 2 : 1;
}
