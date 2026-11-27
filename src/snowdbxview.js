'use strict';
// Offline parser & security auditor for databricks.yml, snowflake.yml, connections.toml and bundle.yml.

const SECRET_KEY_RE = /(password|passwd|token|pat|secret|private[_-]?key|passphrase|client[_-]?secret|api[_-]?key)/i;
const PLACEHOLDER_RE = /^(\$\{?[^}]+\}?|<%.*%>|changeme|example|placeholder|<[^>]+>|\*+|""|''|null|undefined)$/i;
const DAPI_PAT_RE = /\bdapi[0-9a-f]{20,}\b/i;
const PRIV_ROLE_RE = /^(ACCOUNTADMIN|SECURITYADMIN|ORGADMIN)$/i;

function detectFormat(fileName, text) {
  const lower = String(fileName || '').toLowerCase();
  if (lower.endsWith('.toml') || lower === 'connections.toml') return { id: 'connections-toml', format: 'Snowflake Connections TOML' };
  if (lower.startsWith('snowflake.')) return { id: 'snowflake-yaml', format: 'Snowflake Project YAML' };
  if (lower.startsWith('databricks.') || lower === 'bundle.yml' || lower === 'bundle.yaml') return { id: 'databricks-bundle', format: 'Databricks Asset Bundle' };
  if (/^\s*\[[^\]]+\]\s*$/m.test(text)) return { id: 'connections-toml', format: 'Snowflake Connections TOML' };
  if (/^\s*definition_version\s*:/m.test(text)) return { id: 'snowflake-yaml', format: 'Snowflake Project YAML' };
  return { id: 'databricks-bundle', format: 'Databricks Asset Bundle' };
}

function makeCollector(fileName, fmt, totalLines) {
  const rows = [];
  const targetItems = [];
  const resourceItems = [];
  const hygieneItems = [];
  const findings = [];

  function addFinding(rule, severity, target, message, line) {
    const f = { rule, severity, target, message, line: line || 1 };
    findings.push(f);
    return f;
  }

  function addRow({ line, kind, badge, scope, name, value, raw, attrs, rowFindings = [] }) {
    const errorCount = rowFindings.filter((f) => f.severity === 'error').length;
    const warningCount = rowFindings.filter((f) => f.severity === 'warning').length;
    const risk = errorCount > 0 ? 'high' : warningCount > 0 ? 'medium' : 'low';
    const security = errorCount > 0 ? 'error' : warningCount > 0 ? 'warning' : 'ok';
    rows.push({
      index: rows.length,
      line: line || 1,
      kind,
      badge,
      scope,
      name,
      value,
      security,
      risk,
      errorCount,
      warningCount,
      raw: raw || '',
      attrs: attrs || {},
      findings: rowFindings,
    });
  }

  function addHygiene(line, check, target, status, detail) {
    hygieneItems.push({ line: line || 1, check, target, status, detail });
  }

  function finish() {
    const findingErrors = findings.filter((f) => f.severity === 'error').length;
    const findingWarnings = findings.filter((f) => f.severity === 'warning').length;
    return {
      fileName,
      meta: fmt,
      totalLines,
      rows,
      targetItems,
      resourceItems,
      hygieneItems,
      findings,
      stats: {
        rowCount: rows.length,
        targetCount: targetItems.length,
        resourceCount: resourceItems.length,
        hygieneCount: hygieneItems.length,
        findingErrors,
        findingWarnings,
      },
    };
  }

  return { addFinding, addRow, addHygiene, targetItems, resourceItems, finish };
}

function parseConnectionsToml(text, c) {
  const lines = text.split(/\r?\n/);
  let profile = 'root';
  const profiles = new Map();

  const ensureProfile = (name, lineNo) => {
    if (!profiles.has(name)) {
      profiles.set(name, { line: lineNo, name, account: '', user: '', role: '', warehouse: '', authenticator: '', findings: [] });
    }
    return profiles.get(name);
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const lineNo = i + 1;
    const trimmed = raw.replace(/#.*$/, '').trim();
    if (!trimmed) continue;

    const secM = trimmed.match(/^\[([^\]]+)\]$/);
    if (secM) {
      profile = secM[1].trim();
      ensureProfile(profile, lineNo);
      c.addRow({ line: lineNo, kind: 'target', badge: 'PROFILE', scope: 'connections.toml', name: profile, value: 'Snowflake connection', raw, attrs: { profile } });
      continue;
    }

    const kvM = trimmed.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
    if (kvM) {
      const key = kvM[1].trim();
      const val = kvM[2].trim().replace(/^['"]|['"]$/g, '');
      const p = ensureProfile(profile, lineNo);
      if (key === 'account') p.account = val;
      if (key === 'user') p.user = val;
      if (key === 'role') p.role = val;
      if (key === 'warehouse') p.warehouse = val;
      if (key === 'authenticator') p.authenticator = val;

      const rf = [];
      if ((SECRET_KEY_RE.test(key) && !PLACEHOLDER_RE.test(val) && !/private_key_file|private_key_path/i.test(key)) || DAPI_PAT_RE.test(val)) {
        rf.push(c.addFinding('SF001', 'error', `${profile}.${key}`, `Plaintext credential "${key}" in Snowflake profile [${profile}]; use key-pair auth or externalbrowser/OAuth.`, lineNo));
        c.addHygiene(lineNo, 'plaintext-credential', `${profile}.${key}`, 'error', 'Plaintext password/token detected in connections.toml.');
      }
      if (key === 'role' && PRIV_ROLE_RE.test(val)) {
        rf.push(c.addFinding('SF002', 'warning', `${profile}.role`, `Profile [${profile}] defaults to privileged role "${val}"; use a least-privilege role.`, lineNo));
        c.addHygiene(lineNo, 'privileged-role', `${profile}.role=${val}`, 'warning', `Default role ${val} is overly broad.`);
      }
      if (key === 'insecure_mode' && /^true$/i.test(val)) {
        rf.push(c.addFinding('SF003', 'error', `${profile}.insecure_mode`, `Profile [${profile}] enables insecure_mode = true (disables OCSP/TLS checks).`, lineNo));
        c.addHygiene(lineNo, 'insecure-mode', `${profile}.insecure_mode`, 'error', 'TLS/OCSP verification disabled.');
      }
      p.findings.push(...rf);

      const redacted = rf.some((x) => x.rule === 'SF001');
      c.addRow({
        line: lineNo,
        kind: rf.length ? 'hygiene' : 'setting',
        badge: redacted ? 'SECRET' : key.toUpperCase().slice(0, 8),
        scope: profile,
        name: key,
        value: redacted ? '*** (redacted)' : val,
        raw: redacted ? `${key} = "*** (redacted)"` : raw,
        attrs: { profile, key, redacted },
        rowFindings: rf,
      });
    }
  }

  for (const p of profiles.values()) {
    const status = p.findings.some((f) => f.severity === 'error') ? 'error' : p.findings.some((f) => f.severity === 'warning') ? 'warning' : 'ok';
    c.targetItems.push({
      line: p.line,
      scope: 'snowflake',
      name: p.name,
      target: p.account || '(no account)',
      status,
      detail: `user=${p.user || '-'}, role=${p.role || '-'}, auth=${p.authenticator || 'password'}`,
    });
  }
}

function parseYamlDataCloud(text, fmt, c) {
  const lines = text.split(/\r?\n/);
  let topSection = 'root';
  let subSection = '';
  let itemName = '';
  const targetMeta = new Map();

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const lineNo = i + 1;
    const stripped = raw.replace(/#.*$/, '');
    const trimmed = stripped.trim();
    if (!trimmed) continue;

    const indent = raw.search(/\S/);
    const kvM = trimmed.match(/^-?\s*([A-Za-z0-9_.-]+)\s*:\s*(.*)$/);
    if (!kvM) continue;
    const key = kvM[1].trim();
    const val = kvM[2].trim().replace(/^['"]|['"]$/g, '');

    if (indent === 0) {
      topSection = key;
      subSection = '';
      itemName = '';
      if (val) {
        c.addRow({ line: lineNo, kind: 'setting', badge: key.toUpperCase().slice(0, 8), scope: fmt.id, name: key, value: val, raw, attrs: { key, value: val } });
      }
      continue;
    }

    if (indent === 2 && !val) {
      subSection = key;
      itemName = '';
      if (topSection === 'targets') {
        targetMeta.set(key, { line: lineNo, name: key, mode: '', host: '', hasServicePrincipal: false, findings: [] });
        c.addRow({ line: lineNo, kind: 'target', badge: 'TARGET', scope: 'targets', name: key, value: 'bundle target', raw, attrs: { target: key } });
      } else if (topSection === 'entities') {
        c.resourceItems.push({ line: lineNo, group: 'snowflake', name: key, target: 'entity', status: 'ok', detail: 'Snowflake CLI entity' });
        c.addRow({ line: lineNo, kind: 'resource', badge: 'ENTITY', scope: 'entities', name: key, value: 'snowflake entity', raw, attrs: { entity: key } });
      } else if (topSection === 'variables') {
        c.addRow({ line: lineNo, kind: 'setting', badge: 'VAR', scope: 'variables', name: key, value: 'bundle variable', raw, attrs: { variable: key } });
      }
      continue;
    }

    if (indent === 4 && !val && topSection === 'resources') {
      itemName = key;
      c.resourceItems.push({ line: lineNo, group: subSection || 'resource', name: key, target: topSection, status: 'ok', detail: `Databricks ${subSection || 'resource'}` });
      c.addRow({ line: lineNo, kind: 'resource', badge: (subSection || 'RES').toUpperCase().slice(0, 8), scope: `resources.${subSection}`, name: key, value: subSection || 'resource', raw, attrs: { group: subSection, name: key } });
      continue;
    }

    const rf = [];
    const scope = [topSection, subSection, itemName].filter(Boolean).join('.');

    if ((SECRET_KEY_RE.test(key) && val && !PLACEHOLDER_RE.test(val)) || DAPI_PAT_RE.test(val)) {
      rf.push(c.addFinding('DBX001', 'error', `${scope}.${key}`, `Plaintext secret or Databricks PAT detected in "${key}"; use secrets scope or environment variables.`, lineNo));
      c.addHygiene(lineNo, 'plaintext-secret', `${scope}.${key}`, 'error', 'Plaintext token/password detected.');
    }

    if (key === 'host' && /^http:\/\//i.test(val)) {
      rf.push(c.addFinding('DBX002', 'error', `${scope}.host`, `Workspace host "${val}" uses plaintext HTTP instead of HTTPS.`, lineNo));
      c.addHygiene(lineNo, 'https-host', val, 'error', 'Non-HTTPS workspace URL.');
    }

    if (key === 'role' && PRIV_ROLE_RE.test(val)) {
      rf.push(c.addFinding('SF002', 'warning', `${scope}.role`, `Privileged Snowflake role "${val}" configured in ${scope}; prefer a scoped role.`, lineNo));
      c.addHygiene(lineNo, 'privileged-role', `${scope}.${val}`, 'warning', `Privileged role ${val}.`);
    }

    if (key === 'spark_version' && /latest/i.test(val)) {
      rf.push(c.addFinding('DBX003', 'warning', `${scope}.spark_version`, `Cluster spark_version "${val}" is floating; pin an LTS runtime version.`, lineNo));
      c.addHygiene(lineNo, 'unpinned-runtime', val, 'warning', 'Pin Databricks Runtime LTS version.');
    }

    if (topSection === 'targets' && subSection && targetMeta.has(subSection)) {
      const tm = targetMeta.get(subSection);
      if (key === 'mode') {
        tm.mode = val;
        if (/^(prod|production)$/i.test(subSection) && val === 'development') {
          rf.push(c.addFinding('DBX004', 'error', `targets.${subSection}.mode`, `Production target "${subSection}" is set to mode: development.`, lineNo));
          c.addHygiene(lineNo, 'prod-dev-mode', `targets.${subSection}`, 'error', 'Prod target uses development mode.');
        }
      }
      if (key === 'host') tm.host = val;
      if (key === 'service_principal_name' && val) tm.hasServicePrincipal = true;
      tm.findings.push(...rf);
    }

    const redacted = rf.some((x) => x.rule === 'DBX001');
    if (val || rf.length) {
      c.addRow({
        line: lineNo,
        kind: rf.length ? 'hygiene' : (topSection === 'resources' || topSection === 'entities' ? 'resource' : 'setting'),
        badge: redacted ? 'SECRET' : key.toUpperCase().slice(0, 8),
        scope: scope || fmt.id,
        name: key,
        value: redacted ? '*** (redacted)' : val,
        raw: redacted ? `${key}: *** (redacted)` : raw,
        attrs: { scope, key, redacted },
        rowFindings: rf,
      });
    }
  }

  for (const tm of targetMeta.values()) {
    if (/^(prod|production)$/i.test(tm.name) && !tm.hasServicePrincipal) {
      const f = c.addFinding('DBX005', 'warning', `targets.${tm.name}`, `Production target "${tm.name}" does not set run_as.service_principal_name.`, tm.line);
      tm.findings.push(f);
      c.addHygiene(tm.line, 'prod-service-principal', `targets.${tm.name}`, 'warning', 'Missing run_as.service_principal_name on prod target.');
    }
    const status = tm.findings.some((f) => f.severity === 'error') ? 'error' : tm.findings.some((f) => f.severity === 'warning') ? 'warning' : 'ok';
    c.targetItems.push({
      line: tm.line,
      scope: 'databricks',
      name: tm.name,
      target: tm.host || '(workspace default)',
      status,
      detail: `mode=${tm.mode || 'default'}, service_principal=${tm.hasServicePrincipal ? 'yes' : 'no'}`,
    });
  }
}

function parseDataCloudConfig(buf, fileName = 'databricks.yml') {
  const text = Buffer.isBuffer(buf) ? buf.toString('utf8') : String(buf || '');
  const totalLines = text ? text.split(/\r?\n/).length : 0;
  const fmt = detectFormat(fileName, text);
  const c = makeCollector(fileName, fmt, totalLines);

  if (fmt.id === 'connections-toml') {
    parseConnectionsToml(text, c);
  } else {
    parseYamlDataCloud(text, fmt, c);
  }

  return c.finish();
}

function buildAuditMarkdown(entries) {
  const lines = ['# Snowflake & Databricks Security Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  lines.push(`- Files audited: **${entries.length}**`);
  lines.push(`- Total errors: **${totalErrors}**`);
  lines.push(`- Total warnings: **${totalWarnings}**`, '');
  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName} (${p.meta.format})`, '');
    lines.push(`- Entries: ${p.stats.rowCount} | Targets/Profiles: ${p.stats.targetCount} | Resources: ${p.stats.resourceCount} | Findings: ${p.findings.length}`);
    if (!p.findings.length) {
      lines.push('- Status: OK (no static findings)', '');
    } else {
      lines.push('', '| Line | Severity | Rule | Target | Message |', '| --- | --- | --- | --- | --- |');
      for (const f of p.findings) {
        lines.push(`| ${f.line} | ${f.severity.toUpperCase()} | \`${f.rule}\` | \`${f.target}\` | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      lines.push('');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const keyOf = (r) => `${r.kind}:${r.scope}:${r.name}`;
  const leftMap = new Map(leftParsed.rows.map((r) => [keyOf(r), r]));
  const rightMap = new Map(rightParsed.rows.map((r) => [keyOf(r), r]));
  const added = [];
  const removed = [];
  const changed = [];
  for (const [k, r] of rightMap) {
    if (!leftMap.has(k)) added.push(r);
    else if (leftMap.get(k).value !== r.value) changed.push({ left: leftMap.get(k), right: r });
  }
  for (const [k, r] of leftMap) {
    if (!rightMap.has(k)) removed.push(r);
  }
  const lines = [
    `# Snowflake & Databricks Config Diff: ${leftName} vs ${rightName}`,
    '',
    `- Left: **${leftName}** (${leftParsed.meta.format}, ${leftParsed.stats.rowCount} entries, ${leftParsed.findings.length} findings)`,
    `- Right: **${rightName}** (${rightParsed.meta.format}, ${rightParsed.stats.rowCount} entries, ${rightParsed.findings.length} findings)`,
    `- Added: **${added.length}** | Removed: **${removed.length}** | Changed: **${changed.length}**`,
    '',
  ];
  if (added.length) {
    lines.push('## Added Entries', '');
    added.forEach((r) => lines.push(`- \`${r.scope}\` **${r.name}**: \`${r.value}\``));
    lines.push('');
  }
  if (removed.length) {
    lines.push('## Removed Entries', '');
    removed.forEach((r) => lines.push(`- \`${r.scope}\` **${r.name}**: \`${r.value}\``));
    lines.push('');
  }
  if (changed.length) {
    lines.push('## Changed Entries', '');
    changed.forEach((x) => lines.push(`- \`${x.left.scope}\` **${x.left.name}**: \`${x.left.value}\` -> \`${x.right.value}\``));
    lines.push('');
  }
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = ['line', 'kind', 'badge', 'scope', 'name', 'value', 'security', 'errors', 'warnings'];
  const out = [header.join(',')];
  for (const r of parsed.rows) {
    out.push([r.line, r.kind, r.badge, r.scope, r.name, r.value, r.security, r.errorCount, r.warningCount].map(csvCell).join(','));
  }
  return `${out.join('\n')}\n`;
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Snowflake & Databricks Inventory: ${fileName}`,
    '',
    `- Format: **${parsed.meta.format}**`,
    `- Lines: **${parsed.totalLines}**`,
    `- Entries: **${parsed.stats.rowCount}** | Targets/Profiles: **${parsed.stats.targetCount}** | Resources: **${parsed.stats.resourceCount}** | Findings: **${parsed.findings.length}**`,
    '',
    '| Line | Type | Scope | Entry | Value | Status |',
    '| --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.line} | ${r.badge} | \`${r.scope}\` | \`${r.name}\` | \`${String(r.value).replace(/\|/g, '\\|')}\` | ${r.security} |`);
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parseDataCloudConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
