'use strict';
// Offline static parser & auditor for *.bicep, *.bicepparam, azure-pipelines.yml and azuredeploy.json.
// Zero network, zero subprocesses, zero cloud calls.

function detectFormat(fileName, text) {
  const base = String(fileName || '').toLowerCase();
  if (base.endsWith('.bicepparam')) return 'Azure Bicep Parameters';
  if (base.endsWith('.bicep')) return 'Azure Bicep Template';
  if (base.includes('azure-pipelines') || base.endsWith('.yml') || base.endsWith('.yaml')) return 'Azure Pipelines YAML';
  if (base.endsWith('.json')) return 'Azure ARM Template';
  if (/^\s*resource\s+\w+\s+'/m.test(text) || /^\s*param\s+\w+\s+/m.test(text)) return 'Azure Bicep Template';
  if (/^\s*using\s+'/m.test(text)) return 'Azure Bicep Parameters';
  if (/^\s*(stages|jobs|steps|pool|trigger)\s*:/m.test(text)) return 'Azure Pipelines YAML';
  if (/"\$schema"\s*:.*deploymentTemplate/i.test(text)) return 'Azure ARM Template';
  return 'Azure IaC Config';
}

const SECRET_NAME_RE = /(password|secret|token|apikey|api_key|connectionstring|connstr|privatekey|accesskey|sas)/i;

function checkSecurityLine(line, lineNo, target, ctx, rowFindings) {
  let status = 'ok';
  if (/allowBlobPublicAccess['"]?\s*[:=]\s*true/i.test(line)) {
    const f = { line: lineNo, severity: 'error', rule: 'PUBLIC_BLOB_ACCESS', target, message: 'allowBlobPublicAccess is true; public anonymous blob reads are enabled.' };
    ctx.findings.push(f); rowFindings.push(f); status = 'error';
    ctx.hygieneItems.push({ line: lineNo, check: 'Storage Public Access', target, status: 'error', detail: f.message });
  }
  if (/publicNetworkAccess['"]?\s*[:=]\s*['"]?Enabled['"]?/i.test(line)) {
    const f = { line: lineNo, severity: 'warning', rule: 'PUBLIC_NETWORK_ACCESS', target, message: 'publicNetworkAccess is Enabled; restrict via Private Endpoint or firewall rules.' };
    ctx.findings.push(f); rowFindings.push(f); if (status === 'ok') status = 'warning';
    ctx.hygieneItems.push({ line: lineNo, check: 'Network Exposure', target, status: 'warning', detail: f.message });
  }
  if (/minimumTlsVersion['"]?\s*[:=]\s*['"]?(TLS1_0|TLS1_1|1\.0|1\.1)['"]?/i.test(line) || /supportsHttpsTrafficOnly['"]?\s*[:=]\s*false/i.test(line)) {
    const f = { line: lineNo, severity: 'error', rule: 'WEAK_TLS_VERSION', target, message: 'Weak TLS configuration (< TLS 1.2 or supportsHttpsTrafficOnly: false).' };
    ctx.findings.push(f); rowFindings.push(f); status = 'error';
    ctx.hygieneItems.push({ line: lineNo, check: 'Transport TLS', target, status: 'error', detail: f.message });
  }
  if (/httpsOnly['"]?\s*[:=]\s*false/i.test(line) || /ftpsState['"]?\s*[:=]\s*['"]?AllAllowed['"]?/i.test(line)) {
    const f = { line: lineNo, severity: 'warning', rule: 'HTTP_ONLY_OR_FTP', target, message: 'Plaintext HTTP or unencrypted FTP (ftpsState: AllAllowed) enabled.' };
    ctx.findings.push(f); rowFindings.push(f); if (status === 'ok') status = 'warning';
    ctx.hygieneItems.push({ line: lineNo, check: 'App Service Transport', target, status: 'warning', detail: f.message });
  }
  if (/sourceAddressPrefix['"]?\s*[:=]\s*['"]?(\*|0\.0\.0\.0\/0|Internet)['"]?/i.test(line)) {
    const f = { line: lineNo, severity: 'error', rule: 'OPEN_FIREWALL_RULE', target, message: 'Firewall/NSG rule allows inbound traffic from * / 0.0.0.0/0 / Internet.' };
    ctx.findings.push(f); rowFindings.push(f); status = 'error';
    ctx.hygieneItems.push({ line: lineNo, check: 'Firewall / NSG', target, status: 'error', detail: f.message });
  }
  return status;
}

function parseBicep(lines, ctx) {
  let prevSecure = false;
  let currentBlock = null;

  const flushBlock = () => {
    if (!currentBlock) return;
    const status = currentBlock.findings.some((f) => f.severity === 'error')
      ? 'error'
      : currentBlock.findings.some((f) => f.severity === 'warning') ? 'warning' : 'ok';
    ctx.resourceItems.push({
      line: currentBlock.line,
      scope: currentBlock.kind === 'module' ? 'module' : 'resource',
      name: currentBlock.name,
      type: currentBlock.type,
      apiVersion: currentBlock.apiVersion || '-',
      status,
      detail: currentBlock.findings.length ? currentBlock.findings.map((f) => f.rule).join(', ') : 'No static issues',
    });
    ctx.rows.push({
      index: ctx.rows.length + 1,
      line: currentBlock.line,
      name: currentBlock.name,
      scope: currentBlock.kind,
      kind: 'resource',
      value: `${currentBlock.type}${currentBlock.apiVersion ? '@' + currentBlock.apiVersion : ''}`,
      security: status,
      badge: currentBlock.kind.toUpperCase(),
      risk: status,
      errorCount: currentBlock.findings.filter((x) => x.severity === 'error').length,
      warningCount: currentBlock.findings.filter((x) => x.severity === 'warning').length,
      findings: currentBlock.findings,
      raw: currentBlock.rawLines.join('\n'),
      attrs: { symbolicName: currentBlock.name, azureType: currentBlock.type, apiVersion: currentBlock.apiVersion || '-' },
    });
    currentBlock = null;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    const lineNo = i + 1;
    if (!trimmed || trimmed.startsWith('//')) continue;

    if (/^@secure\s*\(\s*\)/.test(trimmed)) {
      prevSecure = true;
      continue;
    }

    const resM = raw.match(/^\s*resource\s+([A-Za-z_][A-Za-z0-9_]*)\s+'([^'@]+)(?:@([^']+))?'/);
    if (resM) {
      flushBlock();
      prevSecure = false;
      currentBlock = { kind: 'resource', line: lineNo, name: resM[1], type: resM[2], apiVersion: resM[3] || '', findings: [], rawLines: [raw] };
      continue;
    }

    const modM = raw.match(/^\s*module\s+([A-Za-z_][A-Za-z0-9_]*)\s+'([^']+)'/);
    if (modM) {
      flushBlock();
      prevSecure = false;
      currentBlock = { kind: 'module', line: lineNo, name: modM[1], type: modM[2], apiVersion: '', findings: [], rawLines: [raw] };
      continue;
    }

    const paramM = raw.match(/^\s*param\s+([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z0-9_]+)(?:\s*=\s*(.+))?$/);
    if (paramM) {
      flushBlock();
      const name = paramM[1];
      const ptype = paramM[2];
      const defVal = (paramM[3] || '').trim();
      const rowFindings = [];
      let status = 'ok';
      if (SECRET_NAME_RE.test(name) && (!prevSecure || (defVal && /^['"][^'"]+['"]$/.test(defVal)))) {
        const msg = !prevSecure
          ? `Parameter "${name}" looks like a secret but is missing the @secure() decorator.`
          : `Secret parameter "${name}" has a hardcoded literal default value.`;
        const f = { line: lineNo, severity: 'error', rule: 'UNSECURED_SECRET_PARAM', target: name, message: msg };
        ctx.findings.push(f); rowFindings.push(f); status = 'error';
        ctx.hygieneItems.push({ line: lineNo, check: 'Secret Parameter', target: name, status: 'error', detail: msg });
      }
      ctx.rows.push({
        index: ctx.rows.length + 1, line: lineNo, name, scope: 'param', kind: 'setting',
        value: `${ptype}${prevSecure ? ' (@secure)' : ''}${defVal ? ' = ' + (SECRET_NAME_RE.test(name) ? '***' : defVal) : ''}`,
        security: status, badge: prevSecure ? 'SECURE PARAM' : 'PARAM', risk: status,
        errorCount: rowFindings.length, warningCount: 0, findings: rowFindings, raw,
        attrs: { parameter: name, type: ptype, secure: prevSecure, hasDefault: !!defVal },
      });
      prevSecure = false;
      continue;
    }

    const scopeM = raw.match(/^\s*(targetScope|using)\s*=?\s*'([^']+)'/);
    if (scopeM) {
      flushBlock();
      ctx.rows.push({
        index: ctx.rows.length + 1, line: lineNo, name: scopeM[1], scope: 'bicep', kind: 'setting',
        value: scopeM[2], security: 'ok', badge: 'SCOPE', risk: 'ok',
        errorCount: 0, warningCount: 0, findings: [], raw, attrs: { directive: scopeM[1], value: scopeM[2] },
      });
      prevSecure = false;
      continue;
    }

    const outM = raw.match(/^\s*output\s+([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z0-9_]+)\s*=\s*(.+)$/);
    if (outM) {
      flushBlock();
      ctx.rows.push({
        index: ctx.rows.length + 1, line: lineNo, name: outM[1], scope: 'output', kind: 'setting',
        value: `${outM[2]} = ${outM[3].trim()}`, security: 'ok', badge: 'OUTPUT', risk: 'ok',
        errorCount: 0, warningCount: 0, findings: [], raw, attrs: { output: outM[1], type: outM[2] },
      });
      prevSecure = false;
      continue;
    }

    if (currentBlock) {
      currentBlock.rawLines.push(raw);
      checkSecurityLine(raw, lineNo, currentBlock.name, ctx, currentBlock.findings);
    }
    prevSecure = false;
  }
  flushBlock();
}

function parseAzurePipelines(lines, ctx) {
  let inVars = false;
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    const lineNo = i + 1;
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (/^variables\s*:/.test(raw)) { inVars = true; continue; }
    if (/^[a-zA-Z0-9_-]+\s*:/.test(raw) && !/^variables\s*:/.test(raw)) inVars = false;

    const trigM = raw.match(/^(trigger|pr)\s*:\s*(.*)$/);
    if (trigM) {
      const val = trigM[2].trim();
      const rowFindings = [];
      let status = 'ok';
      if (/\*/.test(val)) {
        const f = { line: lineNo, severity: 'warning', rule: 'WILDCARD_TRIGGER', target: trigM[1], message: `Wildcard ${trigM[1]} "${val}" runs pipeline on all branches without filtering.` };
        ctx.findings.push(f); rowFindings.push(f); status = 'warning';
        ctx.hygieneItems.push({ line: lineNo, check: 'Pipeline Trigger', target: trigM[1], status: 'warning', detail: f.message });
      }
      ctx.rows.push({
        index: ctx.rows.length + 1, line: lineNo, name: trigM[1], scope: 'pipeline', kind: 'setting',
        value: val || '(block)', security: status, badge: 'TRIGGER', risk: status,
        errorCount: 0, warningCount: rowFindings.length, findings: rowFindings, raw, attrs: { directive: trigM[1], value: val },
      });
      continue;
    }

    const vmM = raw.match(/^\s*vmImage\s*:\s*["']?([^"'#]+?)["']?\s*$/);
    if (vmM) {
      const img = vmM[1].trim();
      const rowFindings = [];
      let status = 'ok';
      if (/-latest$/i.test(img)) {
        const f = { line: lineNo, severity: 'warning', rule: 'UNPINNED_VM_IMAGE', target: 'vmImage', message: `Floating VM image "${img}" can break builds when Microsoft rolls runner versions.` };
        ctx.findings.push(f); rowFindings.push(f); status = 'warning';
        ctx.hygieneItems.push({ line: lineNo, check: 'Runner Pinning', target: 'vmImage', status: 'warning', detail: f.message });
      }
      ctx.rows.push({
        index: ctx.rows.length + 1, line: lineNo, name: 'vmImage', scope: 'pool', kind: 'hygiene',
        value: img, security: status, badge: 'POOL', risk: status,
        errorCount: 0, warningCount: rowFindings.length, findings: rowFindings, raw, attrs: { vmImage: img },
      });
      continue;
    }

    const stageM = raw.match(/^\s*-\s+(stage|job|deployment)\s*:\s*["']?([^"'#]+?)["']?\s*$/);
    if (stageM) {
      ctx.stageItems.push({ line: lineNo, group: stageM[1], name: stageM[2].trim(), target: 'Azure Pipelines', status: 'ok', detail: `Pipeline ${stageM[1]}` });
      ctx.rows.push({
        index: ctx.rows.length + 1, line: lineNo, name: stageM[2].trim(), scope: stageM[1], kind: 'stage',
        value: stageM[1], security: 'ok', badge: stageM[1].toUpperCase(), risk: 'ok',
        errorCount: 0, warningCount: 0, findings: [], raw, attrs: { kind: stageM[1], name: stageM[2].trim() },
      });
      continue;
    }

    const taskM = raw.match(/^\s*-\s+task\s*:\s*["']?([^"'#]+?)["']?\s*$/);
    if (taskM) {
      const task = taskM[1].trim();
      const rowFindings = [];
      let status = 'ok';
      if (/@0\b/.test(task)) {
        const f = { line: lineNo, severity: 'warning', rule: 'UNPINNED_VM_IMAGE', target: task, message: `Preview task version "${task}" (@0) is unpinned for production pipelines.` };
        ctx.findings.push(f); rowFindings.push(f); status = 'warning';
      }
      ctx.stageItems.push({ line: lineNo, group: 'task', name: task, target: 'step', status, detail: 'Pipeline task step' });
      ctx.rows.push({
        index: ctx.rows.length + 1, line: lineNo, name: task, scope: 'task', kind: 'stage',
        value: task, security: status, badge: 'TASK', risk: status,
        errorCount: 0, warningCount: rowFindings.length, findings: rowFindings, raw, attrs: { task },
      });
      continue;
    }

    if (inVars) {
      const kvM = raw.match(/^\s+([A-Za-z0-9_.-]+)\s*:\s*["']?([^"'#]+?)["']?\s*$/);
      if (kvM && kvM[1] !== 'name' && kvM[1] !== 'value' && kvM[1] !== 'group') {
        const k = kvM[1];
        const v = kvM[2].trim();
        const rowFindings = [];
        let status = 'ok';
        if (SECRET_NAME_RE.test(k) && v && !/^\$\(/.test(v)) {
          const f = { line: lineNo, severity: 'error', rule: 'HARDCODED_PIPELINE_SECRET', target: k, message: `Hardcoded secret in pipeline variable "${k}"; store in Key Vault or secret variable group.` };
          ctx.findings.push(f); rowFindings.push(f); status = 'error';
          ctx.hygieneItems.push({ line: lineNo, check: 'Pipeline Secret', target: k, status: 'error', detail: f.message });
        }
        ctx.rows.push({
          index: ctx.rows.length + 1, line: lineNo, name: k, scope: 'variables', kind: status === 'error' ? 'hygiene' : 'setting',
          value: status === 'error' ? '*** (redacted literal)' : v, security: status, badge: status === 'error' ? 'SECRET' : 'VAR', risk: status,
          errorCount: rowFindings.length, warningCount: 0, findings: rowFindings, raw, attrs: { variable: k },
        });
      }
    }
  }
}

function parseArmJson(text, ctx) {
  let obj;
  try { obj = JSON.parse(text); } catch (e) { throw new Error(`Invalid ARM JSON: ${e.message}`); }
  const params = obj.parameters && typeof obj.parameters === 'object' ? obj.parameters : {};
  for (const [k, v] of Object.entries(params)) {
    const ptype = (v && v.type) || 'string';
    const rowFindings = [];
    let status = 'ok';
    if (SECRET_NAME_RE.test(k) && (!/^secure/i.test(ptype) || (v && v.defaultValue))) {
      const f = { line: 1, severity: 'error', rule: 'UNSECURED_SECRET_PARAM', target: k, message: `ARM parameter "${k}" should use securestring without a hardcoded defaultValue.` };
      ctx.findings.push(f); rowFindings.push(f); status = 'error';
      ctx.hygieneItems.push({ line: 1, check: 'ARM Secret Parameter', target: k, status: 'error', detail: f.message });
    }
    ctx.rows.push({
      index: ctx.rows.length + 1, line: 1, name: k, scope: 'parameters', kind: 'setting',
      value: ptype, security: status, badge: 'PARAM', risk: status,
      errorCount: rowFindings.length, warningCount: 0, findings: rowFindings, raw: JSON.stringify(v, null, 2), attrs: { parameter: k, type: ptype },
    });
  }
  const resources = Array.isArray(obj.resources) ? obj.resources : [];
  for (const r of resources) {
    const name = String(r.name || r.type || 'resource');
    const rawStr = JSON.stringify(r, null, 2);
    const rowFindings = [];
    for (const ln of rawStr.split('\n')) checkSecurityLine(ln, 1, name, ctx, rowFindings);
    const status = rowFindings.some((f) => f.severity === 'error') ? 'error' : rowFindings.length ? 'warning' : 'ok';
    ctx.resourceItems.push({ line: 1, scope: 'ARM', name, type: r.type || '-', apiVersion: r.apiVersion || '-', status, detail: rowFindings.length ? rowFindings.map((f) => f.rule).join(', ') : 'No static issues' });
    ctx.rows.push({
      index: ctx.rows.length + 1, line: 1, name, scope: 'resource', kind: 'resource',
      value: `${r.type || '-'}@${r.apiVersion || '-'}`, security: status, badge: 'RESOURCE', risk: status,
      errorCount: rowFindings.filter((x) => x.severity === 'error').length,
      warningCount: rowFindings.filter((x) => x.severity === 'warning').length,
      findings: rowFindings, raw: rawStr, attrs: { name, type: r.type || '-', apiVersion: r.apiVersion || '-' },
    });
  }
}

function parseAzureConfig(bufOrStr, fileName = 'main.bicep') {
  const text = Buffer.isBuffer(bufOrStr) ? bufOrStr.toString('utf8') : String(bufOrStr || '');
  const lines = text.split(/\r?\n/);
  const format = detectFormat(fileName, text);
  const ctx = { rows: [], resourceItems: [], stageItems: [], hygieneItems: [], findings: [] };

  if (format === 'Azure Bicep Template' || format === 'Azure Bicep Parameters') parseBicep(lines, ctx);
  else if (format === 'Azure Pipelines YAML') parseAzurePipelines(lines, ctx);
  else if (format === 'Azure ARM Template') parseArmJson(text, ctx);
  else parseBicep(lines, ctx);

  const findingErrors = ctx.findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = ctx.findings.filter((f) => f.severity === 'warning').length;
  return {
    meta: { format, fileName },
    totalLines: lines.length,
    rows: ctx.rows,
    resourceItems: ctx.resourceItems,
    stageItems: ctx.stageItems,
    hygieneItems: ctx.hygieneItems,
    findings: ctx.findings,
    stats: {
      rowCount: ctx.rows.length,
      resourceCount: ctx.resourceItems.length,
      stageCount: ctx.stageItems.length,
      hygieneCount: ctx.hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const head = ['line', 'kind', 'scope', 'name', 'value', 'status', 'errors', 'warnings'].join(',');
  const body = parsed.rows.map((r) => [r.line, r.kind, r.scope, r.name, r.value, r.security, r.errorCount, r.warningCount].map(csvCell).join(','));
  return [head, ...body].join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const s = parsed.stats;
  const out = [
    `# Azure Config Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Entries: ${s.rowCount} | Resources: ${s.resourceCount} | Stages & Tasks: ${s.stageCount} | Hygiene checks: ${s.hygieneCount}`,
    `- Static Findings: ${s.findingErrors} errors, ${s.findingWarnings} warnings`,
    '',
    '| Line | Type | Scope | Entry | Value | Status |',
    '| ---: | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | ${r.badge} | \`${r.scope}\` | \`${r.name}\` | \`${String(r.value).replace(/\|/g, '\\|')}\` | ${r.security} |`);
  }
  return out.join('\n') + '\n';
}

function buildAuditMarkdown(entries) {
  const totalErr = entries.reduce((a, e) => a + e.parsed.stats.findingErrors, 0);
  const totalWarn = entries.reduce((a, e) => a + e.parsed.stats.findingWarnings, 0);
  const out = [
    '# Azure IaC & Pipelines Security Audit',
    '',
    `- Files audited: ${entries.length}`,
    `- Total errors: ${totalErr} | Total warnings: ${totalWarn}`,
    '',
  ];
  for (const e of entries) {
    out.push(`## ${e.fileName} (${e.parsed.meta.format})`);
    out.push('');
    if (!e.parsed.findings.length) {
      out.push('No static security findings detected.');
    } else {
      out.push('| Line | Severity | Rule | Target | Message |');
      out.push('| ---: | --- | --- | --- | --- |');
      for (const f of e.parsed.findings) {
        out.push(`| ${f.line} | ${f.severity.toUpperCase()} | \`${f.rule}\` | \`${f.target}\` | ${f.message} |`);
      }
    }
    out.push('');
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const lMap = new Map(leftParsed.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const rMap = new Map(rightParsed.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const added = [];
  const removed = [];
  const changed = [];
  for (const [k, r] of rMap) {
    if (!lMap.has(k)) added.push(r);
    else if (lMap.get(k).value !== r.value) changed.push({ left: lMap.get(k), right: r });
  }
  for (const [k, l] of lMap) {
    if (!rMap.has(k)) removed.push(l);
  }
  const out = [
    `# Azure Config Diff: ${leftName} vs ${rightName}`,
    '',
    `- Added entries: ${added.length}`,
    `- Removed entries: ${removed.length}`,
    `- Changed entries: ${changed.length}`,
    `- Findings delta: ${leftParsed.findings.length} -> ${rightParsed.findings.length}`,
    '',
  ];
  if (changed.length) {
    out.push('## Changed', '', '| Entry | Left | Right |', '| --- | --- | --- |');
    for (const c of changed) out.push(`| \`${c.left.name}\` | \`${c.left.value}\` | \`${c.right.value}\` |`);
    out.push('');
  }
  if (added.length) {
    out.push('## Added', '', ...added.map((a) => `- \`${a.name}\`: \`${a.value}\``), '');
  }
  if (removed.length) {
    out.push('## Removed', '', ...removed.map((r) => `- \`${r.name}\`: \`${r.value}\``), '');
  }
  return out.join('\n');
}

module.exports = {
  parseAzureConfig,
  detectFormat,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
