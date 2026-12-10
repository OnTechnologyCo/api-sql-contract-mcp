import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import readline from 'node:readline';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const proc = spawn(process.execPath, [path.join(__dirname, 'src', 'server.js')], { stdio: ['pipe', 'pipe', 'pipe'] });
const rl = readline.createInterface({ input: proc.stdout });
const pending = new Map();

rl.on('line', (line) => {
  const msg = JSON.parse(line);
  if (msg.id !== undefined && pending.has(msg.id)) {
    const resolve = pending.get(msg.id);
    pending.delete(msg.id);
    resolve(msg);
  }
});

function rpc(id, method, params = {}) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Timeout on ${method}`)), 10000);
    pending.set(id, (res) => { clearTimeout(timer); resolve(res); });
    proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
  });
}

try {
  const init = await rpc(1, 'initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } });
  assert.equal(init.result.serverInfo.name, 'api-sql-contract-mcp');

  const list = await rpc(2, 'tools/list');
  assert.equal(list.result.tools.length, 5);
  console.log('TEST 1 (MCP initialize + tools/list 5 contract tools): PASS');

  const sql = await rpc(3, 'tools/call', {
    name: 'audit_sql_migration',
    arguments: { sql: 'DELETE FROM users;\nALTER TABLE orders ADD COLUMN tenant_id INT NOT NULL;\nCREATE INDEX idx_orders ON orders(tenant_id);\n' }
  });
  const sqlData = JSON.parse(sql.result.content[0].text);
  assert.equal(sqlData.findingCount, 3);
  assert.equal(sqlData.grade, 'D');
  console.log('TEST 2 (audit_sql_migration lock & safety checks): PASS | findings=', sqlData.findingCount, 'score=', sqlData.score);

  const diff = await rpc(4, 'tools/call', {
    name: 'diff_api_breaking_changes',
    arguments: {
      beforeJson: JSON.stringify({ openapi: '3.1.0', paths: { '/v1/users': { get: { parameters: [] } }, '/v1/legacy': { delete: {} } } }),
      afterJson: JSON.stringify({ openapi: '3.1.0', paths: { '/v1/users': { get: { parameters: [{ name: 'org_id', required: true }] } } } })
    }
  });
  const diffData = JSON.parse(diff.result.content[0].text);
  assert.equal(diffData.isBreaking, true);
  assert.equal(diffData.breakingCount, 2);
  console.log('TEST 3 (diff_api_breaking_changes): PASS | breakingCount=', diffData.breakingCount);
} finally {
  proc.kill();
}
