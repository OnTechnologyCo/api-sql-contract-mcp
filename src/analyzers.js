function finding(ruleId, severity, title, remediation, line = 1) {
  return { ruleId, severity, title, remediation, line };
}

function summarize(target, findings) {
  let penalty = 0;
  for (const f of findings) {
    if (f.severity === 'CRITICAL') penalty += 30;
    else if (f.severity === 'HIGH') penalty += 20;
    else if (f.severity === 'MEDIUM') penalty += 10;
    else penalty += 5;
  }
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { target, score, grade, findingCount: findings.length, findings };
}

export function auditSqlMigration(sql = '') {
  const lines = String(sql).split(/\r?\n/);
  const findings = [];

  lines.forEach((raw, idx) => {
    const line = raw.trim();
    const ln = idx + 1;
    if (!line || line.startsWith('--')) return;
    if (/\b(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE)\b/i.test(line)) {
      findings.push(finding('SQL-001', 'CRITICAL', 'Destructive DDL statement (DROP/TRUNCATE)', 'Guard with explicit backup/archive plan or soft-delete migration.', ln));
    }
    if (/\b(DELETE\s+FROM|UPDATE\s+\S+\s+SET)\b/i.test(line) && !/\bWHERE\b/i.test(line)) {
      findings.push(finding('SQL-002', 'CRITICAL', 'DELETE or UPDATE statement without WHERE clause', 'Add a deterministic WHERE predicate to prevent full-table mutation.', ln));
    }
    if (/\bALTER\s+TABLE\b.*\bADD\s+(?:COLUMN\s+)?\S+.*\bNOT\s+NULL\b/i.test(line) && !/\bDEFAULT\b/i.test(line)) {
      findings.push(finding('SQL-003', 'HIGH', 'ALTER TABLE ADD COLUMN NOT NULL without DEFAULT', 'Provide a DEFAULT value or add nullable first, backfill, then set NOT NULL.', ln));
    }
    if (/\bCREATE\s+(?:UNIQUE\s+)?INDEX\b/i.test(line) && !/\bCONCURRENTLY\b/i.test(line)) {
      findings.push(finding('SQL-004', 'MEDIUM', 'CREATE INDEX without CONCURRENTLY (table write-lock hazard)', 'Use CREATE INDEX CONCURRENTLY for zero-downtime Postgres migrations.', ln));
    }
    if (/\bSELECT\s+\*\b/i.test(line)) {
      findings.push(finding('SQL-005', 'LOW', 'SELECT * detected', 'Enumerate explicit columns to prevent schema drift bugs.', ln));
    }
  });

  return summarize('sql_migration', findings);
}

export function auditOpenApiSpec(rawSpec = '') {
  const findings = [];
  let spec = null;
  try {
    spec = typeof rawSpec === 'string' ? JSON.parse(rawSpec) : rawSpec;
  } catch {
    return summarize('openapi', [
      finding('OAPI-000', 'HIGH', 'Invalid JSON OpenAPI document', 'Provide valid JSON OpenAPI 3.x specification.', 1)
    ]);
  }

  if (!spec.openapi || !/^3\./.test(String(spec.openapi))) {
    findings.push(finding('OAPI-001', 'MEDIUM', 'OpenAPI version is missing or not 3.x', 'Upgrade to OpenAPI 3.0.3 or 3.1.0.', 1));
  }
  const servers = Array.isArray(spec.servers) ? spec.servers : [];
  if (servers.some((s) => /^http:\/\//i.test(String(s.url || '')) && !/localhost|127\.0\.0\.1/.test(String(s.url || '')))) {
    findings.push(finding('OAPI-002', 'HIGH', 'Non-HTTPS server URL in OpenAPI servers list', 'Enforce https:// for all production server URLs.', 1));
  }
  const hasSecSchemes = Boolean(spec.components?.securitySchemes && Object.keys(spec.components.securitySchemes).length > 0);
  if (!hasSecSchemes) {
    findings.push(finding('OAPI-003', 'HIGH', 'No securitySchemes defined in components', 'Define bearerAuth/oauth2/apiKey in components.securitySchemes.', 1));
  }

  const paths = spec.paths || {};
  const methods = ['get', 'post', 'put', 'patch', 'delete'];
  for (const [p, ops] of Object.entries(paths)) {
    for (const m of methods) {
      const op = ops?.[m];
      if (!op) continue;
      if (!op.operationId) {
        findings.push(finding('OAPI-004', 'LOW', `Missing operationId on ${m.toUpperCase()} ${p}`, 'Add unique operationId for SDK & MCP tool generation.', 1));
      }
      const respKeys = Object.keys(op.responses || {});
      if (!respKeys.some((k) => /^[45]\d\d$|^default$/i.test(k))) {
        findings.push(finding('OAPI-005', 'MEDIUM', `Missing 4xx/5xx error response on ${m.toUpperCase()} ${p}`, 'Document 400/401/404/500 error schemas.', 1));
      }
    }
  }

  return summarize('openapi', findings);
}

export function auditGraphqlSchema(sdl = '') {
  const lines = String(sdl).split(/\r?\n/);
  const findings = [];
  const text = String(sdl);

  lines.forEach((raw, idx) => {
    const line = raw.trim();
    const ln = idx + 1;
    if (/^[a-zA-Z0-9_]+\s*:\s*\[[^\]]+\]/.test(line) && !/\(/.test(line)) {
      findings.push(finding('GQL-001', 'HIGH', `Unbounded list field without pagination arguments: ${line.slice(0, 50)}`, 'Add limit/first/after cursor pagination arguments to prevent DoS.', ln));
    }
    if (/@deprecated\b/.test(line) && !/@deprecated\s*\(\s*reason\s*:/.test(line)) {
      findings.push(finding('GQL-002', 'LOW', '@deprecated directive missing explicit reason', 'Provide @deprecated(reason: "Use replacementField").', ln));
    }
  });

  if (/type\s+Mutation\s*\{/i.test(text) && !/@auth|@requiresAuth|@hasRole|@authenticated/i.test(text)) {
    findings.push(finding('GQL-003', 'HIGH', 'Mutation type defined without explicit authorization directives', 'Annotate mutations with @auth / @hasRole directives.', 1));
  }

  return summarize('graphql', findings);
}

export function auditJsonSchema(rawSchema = '') {
  let schema;
  try {
    schema = typeof rawSchema === 'string' ? JSON.parse(rawSchema) : rawSchema;
  } catch {
    return summarize('json_schema', [
      finding('JSCH-000', 'HIGH', 'Invalid JSON Schema document', 'Provide valid JSON.', 1)
    ]);
  }
  const findings = [];
  if (!schema.$schema) {
    findings.push(finding('JSCH-001', 'LOW', 'Missing $schema dialect URI', 'Add "$schema": "https://json-schema.org/draft/2020-12/schema".', 1));
  }
  if (schema.type === 'object' && schema.additionalProperties === undefined) {
    findings.push(finding('JSCH-002', 'MEDIUM', 'Root object omits additionalProperties', 'Set "additionalProperties": false for strict payload validation.', 1));
  }
  for (const [k, prop] of Object.entries(schema.properties || {})) {
    if (prop?.type === 'string' && prop.maxLength === undefined && !prop.enum && !prop.format) {
      findings.push(finding('JSCH-003', 'MEDIUM', `Unbounded string property "${k}" missing maxLength`, 'Add maxLength to prevent oversized payload abuse.', 1));
    }
    if (prop?.type === 'array' && prop.maxItems === undefined) {
      findings.push(finding('JSCH-004', 'MEDIUM', `Unbounded array property "${k}" missing maxItems`, 'Add maxItems to bound memory consumption.', 1));
    }
  }
  return summarize('json_schema', findings);
}

export function diffApiBreakingChanges(beforeRaw, afterRaw) {
  const before = typeof beforeRaw === 'string' ? JSON.parse(beforeRaw) : beforeRaw;
  const after = typeof afterRaw === 'string' ? JSON.parse(afterRaw) : afterRaw;
  const breakingChanges = [];
  const methods = ['get', 'post', 'put', 'patch', 'delete'];

  for (const [p, ops] of Object.entries(before.paths || {})) {
    if (!after.paths?.[p]) {
      breakingChanges.push({ type: 'PATH_REMOVED', path: p, severity: 'CRITICAL', detail: `Endpoint path ${p} was removed.` });
      continue;
    }
    for (const m of methods) {
      if (ops?.[m] && !after.paths[p]?.[m]) {
        breakingChanges.push({ type: 'METHOD_REMOVED', path: p, method: m.toUpperCase(), severity: 'CRITICAL', detail: `${m.toUpperCase()} ${p} was removed.` });
        continue;
      }
      if (ops?.[m] && after.paths[p]?.[m]) {
        const beforeReq = new Set((ops[m].parameters || []).filter((x) => x.required).map((x) => x.name));
        for (const param of (after.paths[p][m].parameters || [])) {
          if (param.required && !beforeReq.has(param.name)) {
            breakingChanges.push({
              type: 'REQUIRED_PARAM_ADDED',
              path: p,
              method: m.toUpperCase(),
              severity: 'HIGH',
              detail: `New required parameter "${param.name}" added to ${m.toUpperCase()} ${p}.`
            });
          }
        }
      }
    }
  }

  return {
    isBreaking: breakingChanges.length > 0,
    breakingCount: breakingChanges.length,
    breakingChanges
  };
}
