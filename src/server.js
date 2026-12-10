#!/usr/bin/env node
import readline from 'node:readline';
import {
  auditSqlMigration,
  auditOpenApiSpec,
  auditGraphqlSchema,
  auditJsonSchema,
  diffApiBreakingChanges
} from './analyzers.js';

const SERVER_INFO = {
  name: 'api-sql-contract-mcp',
  version: '1.0.0'
};

const TOOL_DEFINITIONS = [
  {
    name: 'audit_sql_migration',
    description: '100% offline SQL migration safety & lock-hazard auditor (DROP/TRUNCATE, DELETE/UPDATE without WHERE, NOT NULL without DEFAULT, non-concurrent indexes).',
    inputSchema: {
      type: 'object',
      properties: { sql: { type: 'string', description: 'Raw SQL migration script.' } },
      required: ['sql']
    }
  },
  {
    name: 'audit_openapi_spec',
    description: '100% offline OpenAPI 3.x JSON security & contract quality auditor (securitySchemes, HTTPS servers, operationId, 4xx/5xx error responses).',
    inputSchema: {
      type: 'object',
      properties: { specJson: { type: 'string', description: 'OpenAPI 3.x specification as JSON string.' } },
      required: ['specJson']
    }
  },
  {
    name: 'audit_graphql_schema',
    description: '100% offline GraphQL SDL schema auditor (unbounded lists without pagination, mutations without auth directives, deprecated reasons).',
    inputSchema: {
      type: 'object',
      properties: { sdl: { type: 'string', description: 'Raw GraphQL SDL schema text.' } },
      required: ['sdl']
    }
  },
  {
    name: 'audit_json_schema',
    description: '100% offline JSON Schema strictness & DoS-protection auditor (additionalProperties, maxLength, maxItems, $schema dialect).',
    inputSchema: {
      type: 'object',
      properties: { schemaJson: { type: 'string', description: 'JSON Schema as JSON string.' } },
      required: ['schemaJson']
    }
  },
  {
    name: 'diff_api_breaking_changes',
    description: 'Compare two OpenAPI JSON specs (beforeJson vs afterJson) offline and detect breaking API changes (removed paths/methods, newly required parameters).',
    inputSchema: {
      type: 'object',
      properties: {
        beforeJson: { type: 'string', description: 'Previous OpenAPI JSON specification.' },
        afterJson: { type: 'string', description: 'New OpenAPI JSON specification.' }
      },
      required: ['beforeJson', 'afterJson']
    }
  }
];

function executeTool(name, args = {}) {
  if (name === 'audit_sql_migration') return auditSqlMigration(args.sql);
  if (name === 'audit_openapi_spec') return auditOpenApiSpec(args.specJson);
  if (name === 'audit_graphql_schema') return auditGraphqlSchema(args.sdl);
  if (name === 'audit_json_schema') return auditJsonSchema(args.schemaJson);
  if (name === 'diff_api_breaking_changes') return diffApiBreakingChanges(args.beforeJson, args.afterJson);
  throw new Error(`Unknown tool: ${name}`);
}

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function handleRequest(req) {
  const { id, method, params } = req;
  if (method === 'initialize') {
    return send({
      jsonrpc: '2.0',
      id,
      result: { protocolVersion: '2024-11-05', capabilities: { tools: {} }, serverInfo: SERVER_INFO }
    });
  }
  if (method === 'notifications/initialized') return;
  if (method === 'ping') return send({ jsonrpc: '2.0', id, result: {} });
  if (method === 'tools/list') return send({ jsonrpc: '2.0', id, result: { tools: TOOL_DEFINITIONS } });
  if (method === 'tools/call') {
    try {
      const data = executeTool(params?.name, params?.arguments || {});
      return send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }] } });
    } catch (err) {
      return send({ jsonrpc: '2.0', id, result: { isError: true, content: [{ type: 'text', text: String(err?.message || err) }] } });
    }
  }
  if (id !== undefined) {
    send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
  }
}

const rl = readline.createInterface({ input: process.stdin, terminal: false });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    handleRequest(JSON.parse(trimmed));
  } catch (err) {
    send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: `Parse error: ${err?.message || String(err)}` } });
  }
});
