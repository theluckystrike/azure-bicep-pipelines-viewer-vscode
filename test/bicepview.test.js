'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  parseAzureConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/bicepview');
const { AzureViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const SAMPLES = path.join(__dirname, '..', 'samples');

test('parses main.bicep with storage, TLS, NSG and unsecured secret param findings', () => {
  const buf = fs.readFileSync(path.join(SAMPLES, 'main.bicep'));
  const parsed = parseAzureConfig(buf, 'main.bicep');
  assert.equal(parsed.meta.format, 'Azure Bicep Template');
  assert.equal(parsed.resourceItems.length, 3);
  const rules = parsed.findings.map((f) => f.rule);
  assert.ok(rules.includes('UNSECURED_SECRET_PARAM'));
  assert.ok(rules.includes('PUBLIC_BLOB_ACCESS'));
  assert.ok(rules.includes('WEAK_TLS_VERSION'));
  assert.ok(rules.includes('OPEN_FIREWALL_RULE'));
});

test('parses azure-pipelines.yml stages, tasks, wildcard trigger, floating vmImage and hardcoded secret', () => {
  const buf = fs.readFileSync(path.join(SAMPLES, 'azure-pipelines.yml'));
  const parsed = parseAzureConfig(buf, 'azure-pipelines.yml');
  assert.equal(parsed.meta.format, 'Azure Pipelines YAML');
  assert.ok(parsed.stageItems.length >= 5);
  const rules = parsed.findings.map((f) => f.rule);
  assert.ok(rules.includes('WILDCARD_TRIGGER'));
  assert.ok(rules.includes('UNPINNED_VM_IMAGE'));
  assert.ok(rules.includes('HARDCODED_PIPELINE_SECRET'));
});

test('parses azuredeploy.json ARM template', () => {
  const arm = JSON.stringify({
    $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#',
    contentVersion: '1.0.0.0',
    parameters: { sqlPassword: { type: 'string', defaultValue: 'plain123' } },
    resources: [{ type: 'Microsoft.Storage/storageAccounts', apiVersion: '2023-01-01', name: 'st01', properties: { allowBlobPublicAccess: true } }],
  });
  const parsed = parseAzureConfig(arm, 'azuredeploy.json');
  assert.equal(parsed.meta.format, 'Azure ARM Template');
  assert.ok(parsed.findings.some((f) => f.rule === 'UNSECURED_SECRET_PARAM'));
  assert.ok(parsed.findings.some((f) => f.rule === 'PUBLIC_BLOB_ACCESS'));
});

test('view model filters, paginates and builds markdown/csv outputs', () => {
  const buf = fs.readFileSync(path.join(SAMPLES, 'main.bicep'));
  const parsed = parseAzureConfig(buf, 'main.bicep');
  const vm = new AzureViewModel(parsed, 'main.bicep', buf.length);
  assert.ok(vm.summary().rowCount > 0);
  const fCount = vm.setFilter({ kind: 'findings', text: '' });
  assert.ok(fCount >= 3);
  assert.ok(vm.detail(1));
  const audit = buildAuditMarkdown([{ fileName: 'main.bicep', parsed }]);
  assert.ok(audit.includes('PUBLIC_BLOB_ACCESS'));
  const csv = buildInventoryCsv(parsed);
  assert.ok(csv.includes('storage'));
  const invMd = buildInventoryMarkdown(parsed, 'main.bicep');
  assert.ok(invMd.includes('# Azure Config Inventory'));
  const diff = buildDiffMarkdown('a', parsed, 'b', parseAzureConfig("targetScope = 'subscription'\n", 'main.bicep'));
  assert.ok(diff.includes('Azure Config Diff'));
});

test('editorHtml enforces strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'main.bicep', nonce: 'xyz789' });
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(csp('vscode-webview://test', 'xyz789').includes("script-src 'nonce-xyz789'"));
});
