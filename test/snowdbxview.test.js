'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseDataCloudConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/snowdbxview');
const { SnowDbxViewModel } = require('../src/view');
const { editorHtml } = require('../src/html');

const sampleDbx = fs.readFileSync(path.join(__dirname, '..', 'samples', 'databricks.yml'));
const sampleToml = fs.readFileSync(path.join(__dirname, '..', 'samples', 'connections.toml'));

test('parses databricks.yml and detects PAT leak, HTTP host, floating runtime and prod dev mode', () => {
  const parsed = parseDataCloudConfig(sampleDbx, 'databricks.yml');
  assert.equal(parsed.meta.id, 'databricks-bundle');
  assert.equal(parsed.stats.targetCount, 2);
  assert.equal(parsed.stats.resourceCount, 2);
  assert.ok(parsed.findings.some((f) => f.rule === 'DBX001' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'DBX002' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'DBX003'));
  assert.ok(parsed.findings.some((f) => f.rule === 'DBX004' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'DBX005'));
});

test('parses connections.toml and detects plaintext password and ACCOUNTADMIN role', () => {
  const parsed = parseDataCloudConfig(sampleToml, 'connections.toml');
  assert.equal(parsed.meta.id, 'connections-toml');
  assert.equal(parsed.stats.targetCount, 2);
  assert.ok(parsed.findings.some((f) => f.rule === 'SF001' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'SF002' && f.severity === 'warning'));
});

test('view model filters and paginates entries', () => {
  const parsed = parseDataCloudConfig(sampleDbx, 'databricks.yml');
  const vm = new SnowDbxViewModel(parsed, 'databricks.yml', sampleDbx.length);
  assert.ok(vm.totalCount() >= 8);
  const fCount = vm.setFilter({ kind: 'findings', text: '' });
  assert.ok(fCount >= 3);
  assert.equal(vm.rows(0, 10).length, fCount);
  assert.ok(vm.detail(0));
});

test('audit, diff and inventory generators produce valid Markdown and CSV', () => {
  const p1 = parseDataCloudConfig(sampleDbx, 'databricks.yml');
  const p2 = parseDataCloudConfig(sampleToml, 'connections.toml');
  const audit = buildAuditMarkdown([{ fileName: 'databricks.yml', parsed: p1 }, { fileName: 'connections.toml', parsed: p2 }]);
  assert.match(audit, /Snowflake & Databricks Security Audit/);
  const diff = buildDiffMarkdown('databricks.yml', p1, 'connections.toml', p2);
  assert.match(diff, /Snowflake & Databricks Config Diff/);
  const csv = buildInventoryCsv(p1);
  assert.match(csv, /^line,kind,badge,scope,name,value,security,errors,warnings/);
  const md = buildInventoryMarkdown(p1, 'databricks.yml');
  assert.match(md, /Snowflake & Databricks Inventory/);
});

test('editorHtml sets strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-webview:', script: 'a.js', styleUri: 'a.css', title: 'databricks.yml', nonce: 'testnonce' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /nonce-testnonce/);
});
