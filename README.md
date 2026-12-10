# api-sql-contract-mcp — 100% Offline SQL, OpenAPI, GraphQL & JSON Schema Contract Audit MCP Server

Zero-dependency, **100% offline (zero network calls)** Node.js 20+ **Model Context Protocol (MCP)** server (`2024-11-05` `stdio` JSON-RPC 2.0) that gives **Claude Desktop, Cursor, Windsurf, and VS Code** 5 deterministic backend & database contract audit tools — catching production migration locks, missing API auth, unbounded GraphQL queries, and OpenAPI breaking changes before merge.

## Included MCP Tools (5)
| Tool | What It Audits |
|---|---|
| `audit_sql_migration` | Destructive `DROP`/`TRUNCATE`, `DELETE`/`UPDATE` without `WHERE`, `ADD COLUMN NOT NULL` without `DEFAULT`, `CREATE INDEX` without `CONCURRENTLY`, `SELECT *` |
| `audit_openapi_spec` | OpenAPI 3.x version, non-HTTPS production servers, missing `securitySchemes`, missing `operationId`, missing `4xx`/`5xx` error responses |
| `audit_graphql_schema` | Unbounded list fields without pagination args, `Mutation` without auth directives, `@deprecated` without reason |
| `audit_json_schema` | Missing `$schema` dialect, omitted `additionalProperties`, unbounded `string` (`maxLength`) and `array` (`maxItems`) |
| `diff_api_breaking_changes` | Compares `beforeJson` vs `afterJson` OpenAPI specs to flag removed paths, removed HTTP methods, and newly added required parameters |

## Quick Start
```bash
git clone https://github.com/OnTechnologyCo/api-sql-contract-mcp.git
cd api-sql-contract-mcp
node test_mcp.mjs   # Runs 3/3 stdio MCP JSON-RPC E2E tests
```

## Claude Desktop / Cursor Config
```json
{
  "mcpServers": {
    "api-sql-contract": {
      "command": "node",
      "args": ["/absolute/path/to/api-sql-contract-mcp/src/server.js"]
    }
  }
}
```

## Related MCP & DevSecOps Tools
- **100% Offline IaC Security Audit MCP:** [devsecops-audit-mcp](https://github.com/OnTechnologyCo/devsecops-audit-mcp)
- **6-in-1 Live Market Intel MCP:** [market-intel-mcp](https://github.com/OnTechnologyCo/market-intel-mcp)
- **CI/CD Supply-Chain Action:** [kev-osv-gate-action](https://github.com/OnTechnologyCo/kev-osv-gate-action)

## License
MIT © OnTechnologyCo
