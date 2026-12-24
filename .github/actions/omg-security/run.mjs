#!/usr/bin/env node
/**
 * OMG Security GitHub Action Runner (Zero-dependency Node 24 ESM)
 * - Auto-discovers or targets manifests across npm, PyPI, Cargo, Go, RubyGems, Packagist, Maven
 * - Audits concurrently via https://security.getomg.dev/api/v1/manifest/audit
 * - Emits SARIF 2.1.0 for GitHub Code Scanning
 * - Posts/updates a single sticky PR comment with advisory citations & fix guidance
 * - Optionally opens/updates a Conventional-Commits remediation PR with full citations
 */

import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, join, posix, relative, sep } from 'node:path';

const API_URL = (process.env.OMG_API_URL || 'https://security.getomg.dev').replace(/\/+$/u, '');

const API_KEY = (process.env.OMG_API_KEY || '').trim();

const MANIFESTS_INPUT = (process.env.OMG_MANIFESTS || 'auto').trim();

const BASELINE_PATH = (process.env.OMG_BASELINE || '').trim();

const FAIL_ON_FINDINGS = (process.env.OMG_FAIL_ON_FINDINGS || 'true').toLowerCase() === 'true';

const SARIF_FILE = (process.env.OMG_SARIF_FILE || '').trim();

const COMMENT_ON_PR = (process.env.OMG_COMMENT_ON_PR || 'true').toLowerCase() === 'true';

const AUTO_PR = (process.env.OMG_AUTO_PR || 'false').toLowerCase() === 'true';

const COMMIT_PREFIX = (process.env.OMG_COMMIT_PREFIX || 'fix(security)').trim();

const PR_BRANCH = (process.env.OMG_PR_BRANCH || 'omg-security/remediate').trim();

const BASE_BRANCH = (process.env.OMG_BASE_BRANCH || process.env.GITHUB_REF_NAME || 'main').trim();

const GITHUB_TOKEN = (process.env.GITHUB_TOKEN || '').trim();

const GITHUB_REPO = (process.env.GITHUB_REPOSITORY || '').trim();

const GITHUB_EVENT_PATH = (process.env.GITHUB_EVENT_PATH || '').trim();

const GITHUB_OUTPUT = (process.env.GITHUB_OUTPUT || '').trim();

const GITHUB_STEP_SUMMARY = (process.env.GITHUB_STEP_SUMMARY || '').trim();

const SUPPORTED_MANIFEST_NAMES = new Set([
  'package.json',
  'requirements.txt',
  'Cargo.toml',
  'go.mod',
  'Gemfile',
  'composer.json',
  'pom.xml',
]);

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'target',
  'dist',
  'build',
  '.svelte-kit',
  '.astro',
  '.next',
  'vendor',
  '__pycache__',
  '.venv',
  'venv',
  'colab-experiments',
  'fixtures',
  '__fixtures__',
]);

function toPosixPath(p) {
  return p.split(sep).join(posix.sep);
}

function discoverManifests(rootDir, maxDepth = 3) {
  const found = [];

  function walk(dir, depth) {
    if (depth > maxDepth) return;
    let entries;

    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name) && !entry.name.startsWith('.')) {
          walk(join(dir, entry.name), depth + 1);
        }
      } else if (entry.isFile() && SUPPORTED_MANIFEST_NAMES.has(entry.name)) {
        const rel = toPosixPath(relative(rootDir, join(dir, entry.name)));
        found.push(rel);
      }
    }
  }

  walk(rootDir, 0);

  return found.sort();
}

function loadBaseline(path) {
  if (!path || !existsSync(path)) return new Set();

  try {
    const raw = JSON.parse(readFileSync(path, 'utf8'));
    const list = Array.isArray(raw) ? raw : Array.isArray(raw.ignored_ids) ? raw.ignored_ids : [];

    return new Set(list.map(String));
  } catch {
    return new Set();
  }
}

function advisoryUrl(id) {
  if (!id) return `${API_URL}/threats`;

  if (id.startsWith('CVE-')) return `${API_URL}/cves/${encodeURIComponent(id)}`;

  if (id.startsWith('MAL-') || id.startsWith('GHSA-') || id.startsWith('RUSTSEC-') || id.startsWith('PYSEC-')) {
    return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
  }

  return `${API_URL}/threats`;
}

function packageUrl(ecosystem, name) {
  const qs = new URLSearchParams({ ecosystem: String(ecosystem || 'npm'), name: String(name || '') });

  return `${API_URL}/package?${qs.toString()}`;
}

function normalizeSeverity(sev, isMalware) {
  if (isMalware) return 'critical';
  const s = String(sev || 'medium').toLowerCase();

  if (s.includes('crit')) return 'critical';

  if (s.includes('high')) return 'high';

  if (s.includes('low')) return 'low';

  return 'medium';
}

function sarifLevel(sev) {
  if (sev === 'critical' || sev === 'high') return 'error';

  if (sev === 'medium') return 'warning';

  return 'note';
}

function parseSemverTuple(v) {
  const m = String(v || '').trim().replace(/^v/u, '').match(/^(\d+)\.(\d+)\.(\d+)/u);

  if (!m) return null;

  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function isDowngrade(current, fixed) {
  const c = parseSemverTuple(current);
  const f = parseSemverTuple(fixed);

  if (!c || !f) return false;

  for (let i = 0; i < 3; i++) {
    if (f[i] < c[i]) return true;

    if (f[i] > c[i]) return false;
  }

  return true; // equal version is not an upgrade
}

function resolvePinnedManifest(manifestPath) {
  const raw = readFileSync(manifestPath, 'utf8');
  const fileName = basename(manifestPath);

  if (fileName === 'Cargo.toml') {
    const lockPath = join(manifestPath, '..', 'Cargo.lock');
    const locked = new Map();

    if (existsSync(lockPath)) {
      try {
        const lockText = readFileSync(lockPath, 'utf8');
        const pkgRe = /\[\[package\]\]\s*\r?\nname\s*=\s*"([^"]+)"\s*\r?\nversion\s*=\s*"([^"]+)"/gu;

        for (const m of lockText.matchAll(pkgRe)) {
          if (!locked.has(m[1])) locked.set(m[1], m[2]);
        }
      } catch (err) {
        console.warn(`[omg-security] Could not parse ${lockPath}, using Cargo.toml versions:`, err);
      }
    }

    return raw
      .replace(/^([A-Za-z0-9_-]+)\s*=\s*"([^"]+)"/gmu, (full, name, spec) => {
        const pin = locked.get(name) || spec.trim().replace(/^[~^=v]+/u, '');

        return /^\d+\.\d+\.\d+/u.test(pin) ? `${name} = "=${pin}"` : full;
      })
      .replace(/^([A-Za-z0-9_-]+)\s*=\s*\{([^}]*?)version\s*=\s*"([^"]+)"([^}]*?)\}/gmu, (full, name, pre, spec, post) => {
        const pin = locked.get(name) || spec.trim().replace(/^[~^=v]+/u, '');

        return /^\d+\.\d+\.\d+/u.test(pin) ? `${name} = {${pre}version = "=${pin}"${post}}` : full;
      });
  }

  if (fileName !== 'package.json') return raw;

  try {
    const pkg = JSON.parse(raw);
    // Load exact versions from sibling package-lock.json when available
    const lockPath = join(manifestPath, '..', 'package-lock.json');
    const locked = new Map();

    if (existsSync(lockPath)) {
      try {
        const lock = JSON.parse(readFileSync(lockPath, 'utf8'));
        const packages = lock?.packages;

        if (packages && !Array.isArray(packages)) {
          for (const [k, v] of Object.entries(packages)) {
            if (k.startsWith('node_modules/') && v?.version) {
              const name = k.slice('node_modules/'.length);

              if (!name.includes('node_modules/')) locked.set(name, String(v.version));
            }
          }
        }
      } catch (err) {
        console.warn(`[omg-security] Could not parse ${lockPath}, using declared versions:`, err);
      }
    }

    const pinSection = sec => {
      if (!sec || Array.isArray(sec)) return;

      for (const [name, spec] of Object.entries(sec)) {
        if (!spec) continue;

        if (locked.has(name)) {
          sec[name] = locked.get(name);
        } else {
          const floor = String(spec).trim().replace(/^[~^=v]+/u, '');

          if (/^\d+\.\d+\.\d+(?:-[\w.-]+)?$/u.test(floor)) {
            sec[name] = floor;
          }
        }
      }
    };

    pinSection(pkg.dependencies);
    pinSection(pkg.devDependencies);
    pinSection(pkg.optionalDependencies);

    return JSON.stringify(pkg);
  } catch {
    return raw;
  }
}

async function auditManifest(manifestPath) {
  const content = resolvePinnedManifest(manifestPath);

  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'User-Agent': 'omg-security-action/2.0',
  };

  if (API_KEY) headers['X-OMG-API-Key'] = API_KEY;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25_000);

  try {
    const res = await fetch(`${API_URL}/api/v1/manifest/audit`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ manifest: content, type: basename(manifestPath) }),
      signal: controller.signal,
    });

    const text = await res.text();
    let body = null;

    try {
      body = JSON.parse(text);
    } catch {
      body = { error: text.slice(0, 300) };
    }

    if (!res.ok) {
      throw new Error(`OMG API ${res.status} on ${manifestPath}: ${body?.error || text.slice(0, 160)}`);
    }

    return { manifestPath, body };
  } finally {
    clearTimeout(timer);
  }
}

function extractFindings(auditResult, baselineIds) {
  const { manifestPath, body } = auditResult;
  const rows = [];

  const rawFindings = Array.isArray(body?.findings)
    ? body.findings
    : Array.isArray(body?.packages)
      ? body.packages.flatMap(p =>
          (Array.isArray(p.advisories) ? p.advisories : []).map(a => ({
            ...a,
            package: p.name || p.package,
            version: p.version,
            ecosystem: p.ecosystem || body.ecosystem,
            is_malware: Boolean(a.is_malware || p.malware),
            fixed_version: a.fixed_version || (Array.isArray(a.fixed_versions) ? a.fixed_versions[0] : null) || p.fix_guidance?.preferred_safe_version || null,
            fix_command: p.fix_guidance?.command || null,
          }))
        )
      : [];

  for (const f of rawFindings) {
    const id = String(f.id || f.advisory_id || f.cve_id || 'OMG-FINDING');

    if (baselineIds.has(id)) continue;
    const pkg = String(f.package || f.package_name || f.name || 'unknown');
    const ecosystem = String(f.ecosystem || body?.ecosystem || 'npm');
    const version = String(f.version || f.queried_version || '');
    const isMalware = Boolean(f.is_malware || f.malware || id.startsWith('MAL-'));
    const severity = normalizeSeverity(f.severity, isMalware);
    const fixedVersion = f.fixed_version || (Array.isArray(f.fixed_versions) ? f.fixed_versions[0] : null) || null;

    if (!isMalware && version && fixedVersion && isDowngrade(version, fixedVersion)) {
      continue;
    }

    rows.push({
      manifest: manifestPath,
      ecosystem,
      package: pkg,
      version,
      id,
      severity,
      isMalware,
      summary: String(f.summary || f.why_flagged || (isMalware ? 'Malicious package advisory' : 'Known vulnerability advisory')),
      fixedVersion: fixedVersion ? String(fixedVersion) : null,
      fixCommand: f.fix_command ? String(f.fix_command) : null,
      citationUrl: String(f.advisory_url || advisoryUrl(id)),
      packageUrl: packageUrl(ecosystem, pkg),
    });
  }

  return rows;
}

function buildSarif(findings) {
  const rulesMap = new Map();
  const results = [];

  for (const f of findings) {
    if (!rulesMap.has(f.id)) {
      rulesMap.set(f.id, {
        id: f.id,
        name: f.id,
        shortDescription: { text: `${f.severity.toUpperCase()}: ${f.package} (${f.id})` },
        fullDescription: { text: f.summary },
        helpUri: f.citationUrl,
        help: {
          text: `${f.summary}\nCitation: ${f.citationUrl}\nPackage intel: ${f.packageUrl}${f.fixedVersion ? `\nUpgrade to: ${f.fixedVersion}` : ''}`,
          markdown: `${f.summary}\n\n- **Citation:** [${f.id}](${f.citationUrl})\n- **OMG Package Intel:** [${f.ecosystem}/${f.package}](${f.packageUrl})${f.fixedVersion ? `\n- **Safe version:** \`${f.fixedVersion}\`` : ''}`,
        },
        properties: {
          tags: ['security', 'supply-chain', f.ecosystem, f.isMalware ? 'malware' : 'vulnerability'],
          'security-severity': { critical: '9.8', high: '8.0', medium: '5.5' }[f.severity] ?? '3.0',
        },
      });
    }

    results.push({
      ruleId: f.id,
      level: sarifLevel(f.severity),
      message: {
        text: `${f.ecosystem}/${f.package}${f.version ? `@${f.version}` : ''} flagged by ${f.id} (${f.severity}). ${f.fixedVersion ? `Upgrade to ${f.fixedVersion}. ` : ''}Citation: ${f.citationUrl}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.manifest },
            region: { startLine: 1 },
          },
        },
      ],
    });
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'OMG Security',
            informationUri: API_URL,
            version: '2.0.0',
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}

function buildMarkdownReport(manifests, findings, elapsedMs) {
  const header = findings.length === 0
    ? `### OMG Security Gate: PASS\n\nScanned **${manifests.length}** manifest(s) in **${elapsedMs} ms** against [${API_URL}](${API_URL}) with **0 new findings**.`
    : `### OMG Security Gate: BLOCK (${findings.length} finding${findings.length === 1 ? '' : 's'})\n\nScanned **${manifests.length}** manifest(s) in **${elapsedMs} ms** against [${API_URL}](${API_URL}).`;

  if (findings.length === 0) {
    return `${header}\n\nManifests checked: ${manifests.map(m => `\`${m}\``).join(', ')}`;
  }

  const rows = findings.slice(0, 40).map(f => {
    const fix = f.fixedVersion ? `\`${f.fixedVersion}\`` : (f.isMalware ? 'Remove package' : 'Review');

    return `| \`${f.manifest}\` | [${f.ecosystem}/${f.package}${f.version ? `@${f.version}` : ''}](${f.packageUrl}) | [${f.id}](${f.citationUrl}) | **${f.severity.toUpperCase()}** | ${fix} |`;
  });

  const citations = [...new Map(findings.map(f => [f.id, f])).values()]
    .slice(0, 25)
    .map(f => `- [${f.id}](${f.citationUrl}) (${f.ecosystem}/${f.package}): ${f.summary}`)
    .join('\n');

  return [
    header,
    '',
    '| Manifest | Package | Advisory Citation | Severity | Recommended Fix |',
    '| --- | --- | --- | --- | --- |',
    ...rows,
    findings.length > 40 ? `\n*...and ${findings.length - 40} more findings (see SARIF report in GitHub Security tab).*` : '',
    '',
    '<details><summary>Citations &amp; Verification</summary>',
    '',
    citations,
    '',
    `Verify any package directly via public API: \`curl -G "${API_URL}/api/v1/packages/check" --data-urlencode "ecosystem=npm" --data-urlencode "name=<pkg>"\``,
    '</details>',
  ].join('\n');
}

async function githubApi(method, path, body) {
  if (!GITHUB_TOKEN || !GITHUB_REPO) return null;

  const res = await fetch(`https://api.github.com/repos/${GITHUB_REPO}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${GITHUB_TOKEN}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'Content-Type': 'application/json',
      'User-Agent': 'omg-security-action/2.0',
    },
    body: body ? JSON.stringify(body) : undefined,
  });

  if (!res.ok) return null;

  return res.json().catch(() => null);
}

async function upsertPrComment(markdown) {
  if (!COMMENT_ON_PR || !GITHUB_TOKEN || !GITHUB_REPO || !GITHUB_EVENT_PATH || !existsSync(GITHUB_EVENT_PATH)) {
    return;
  }

  let prNumber = null;

  try {
    const evt = JSON.parse(readFileSync(GITHUB_EVENT_PATH, 'utf8'));
    prNumber = evt?.pull_request?.number ?? null;
  } catch {
    return;
  }

  if (!prNumber) return;

  const marker = '<!-- omg-security-gate -->';
  const body = `${marker}\n${markdown}`;
  const comments = await githubApi('GET', `/issues/${prNumber}/comments?per_page=50`);

  const existing = Array.isArray(comments)
    ? comments.find(c => String(c?.body ?? '').includes(marker))
    : null;

  if (existing?.id) {
    await githubApi('PATCH', `/issues/comments/${existing.id}`, { body });
  } else {
    await githubApi('POST', `/issues/${prNumber}/comments`, { body });
  }
}

function applyManifestUpgrade(manifestPath, pkgName, fixedVersion) {
  if (!existsSync(manifestPath) || !fixedVersion) return false;
  const name = basename(manifestPath);
  const original = readFileSync(manifestPath, 'utf8');
  let updated = original;

  if (name === 'package.json') {
    const escaped = pkgName.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
    const re = new RegExp(`("${escaped}"\\s*:\\s*")([^"]+)(")`, 'gu');
    updated = original.replace(re, (_, p1, cur, p3) => {
      const prefix = cur.startsWith('^') ? '^' : cur.startsWith('~') ? '~' : '';

      return `${p1}${prefix}${fixedVersion}${p3}`;
    });
  } else if (name === 'requirements.txt') {
    const escaped = pkgName.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
    const re = new RegExp(`^(${escaped}\\s*==\\s*)([^\\s#;]+)`, 'gimu');
    updated = original.replace(re, `$1${fixedVersion}`);
  } else if (name === 'Cargo.toml') {
    const escaped = pkgName.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
    const re = new RegExp(`^(${escaped}\\s*=\\s*")([^"]+)(")`, 'gmu');
    updated = original.replace(re, `$1${fixedVersion}$3`);
  }

  if (updated !== original) {
    writeFileSync(manifestPath, updated, 'utf8');

    return true;
  }

  return false;
}

async function openRemediationPr(findings) {
  if (!AUTO_PR || !GITHUB_TOKEN || !GITHUB_REPO) return null;
  const fixable = findings.filter(f => f.fixedVersion && !f.isMalware);

  if (fixable.length === 0) return null;

  // Deduplicate by manifest + package (pick highest fixed version string)
  const applied = [];
  const seen = new Set();

  for (const f of fixable) {
    const key = `${f.manifest}::${f.package}`;

    if (seen.has(key)) continue;
    seen.add(key);

    if (applyManifestUpgrade(f.manifest, f.package, f.fixedVersion)) {
      applied.push(f);
    }
  }

  if (applied.length === 0) return null;

  const ids = [...new Set(applied.map(a => a.id))].slice(0, 6).join(', ');
  const commitTitle = `${COMMIT_PREFIX}: upgrade ${applied.length} vulnerable dependenc${applied.length === 1 ? 'y' : 'ies'} (${ids})`;

  const citationLines = applied.map(
    a => `- ${a.manifest}: ${a.ecosystem}/${a.package} -> ${a.fixedVersion} (${a.id}: ${a.citationUrl})`
  );

  const commitBody = `Automated dependency remediation generated by OMG Security (${API_URL}).\n\nCitations:\n${citationLines.join('\n')}`;

  try {
    execFileSync('git', ['config', 'user.name', 'OMG Security Bot'], { stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'security-bot@getomg.dev'], { stdio: 'ignore' });
    execFileSync('git', ['checkout', '-B', PR_BRANCH], { stdio: 'ignore' });
    execFileSync('git', ['add', ...applied.map(a => a.manifest)], { stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', commitTitle, '-m', commitBody], { stdio: 'ignore' });
    execFileSync('git', ['push', '--force-with-lease', 'origin', PR_BRANCH], { stdio: 'ignore' });
  } catch (err) {
    console.warn(`::warning title=OMG Auto-PR::Git commit/push skipped: ${err instanceof Error ? err.message : String(err)}`);

    return null;
  }

  const prBody = [
    `## Summary`,
    `Automated security remediation PR opened by **OMG Security** ([${API_URL}](${API_URL})) to upgrade **${applied.length}** vulnerable dependenc${applied.length === 1 ? 'y' : 'ies'}.`,
    '',
    '## Upgraded Packages & Advisory Citations',
    '| Manifest | Package | Upgrade To | Advisory Citation | Severity |',
    '| --- | --- | --- | --- | --- |',
    ...applied.map(
      a => `| \`${a.manifest}\` | [${a.ecosystem}/${a.package}](${a.packageUrl}) | \`${a.fixedVersion}\` | [${a.id}](${a.citationUrl}) | **${a.severity.toUpperCase()}** |`
    ),
    '',
    '## References & Citations',
    ...applied.map(a => `- **${a.id}** ([Advisory](${a.citationUrl}) · [OMG Package Intel](${a.packageUrl})): ${a.summary}`),
    '',
    '## Verification',
    '- [ ] Review lockfile regeneration and dependency diff',
    '- [ ] Confirm CI tests and OMG Security Gate pass on this PR',
  ].join('\n');

  const owner = GITHUB_REPO.split('/')[0];
  const existingPrs = await githubApi('GET', `/pulls?state=open&head=${encodeURIComponent(`${owner}:${PR_BRANCH}`)}`);

  if (Array.isArray(existingPrs) && existingPrs[0]?.number) {
    const updated = await githubApi('PATCH', `/pulls/${existingPrs[0].number}`, { title: commitTitle, body: prBody });

    return updated?.html_url || existingPrs[0].html_url || null;
  }

  const created = await githubApi('POST', '/pulls', {
    title: commitTitle,
    head: PR_BRANCH,
    base: BASE_BRANCH,
    body: prBody,
  });

  return created?.html_url || null;
}

function writeOutput(key, value) {
  if (!GITHUB_OUTPUT) return;
  writeFileSync(GITHUB_OUTPUT, `${key}=${String(value)}\n`, { flag: 'a' });
}

async function main() {
  const startedAt = Date.now();
  const rootDir = process.cwd();

  const manifests = MANIFESTS_INPUT === 'auto'
    ? discoverManifests(rootDir)
    : MANIFESTS_INPUT.split(',').map(s => s.trim()).filter(p => p && existsSync(p) && statSync(p).isFile());

  if (manifests.length === 0) {
    console.log('OMG Security: no supported manifests found to audit.');
    writeOutput('findings', '0');
    writeOutput('decision', 'pass');

    return 0;
  }

  const baselineIds = loadBaseline(BASELINE_PATH);
  const results = await Promise.all(manifests.map(m => auditManifest(m)));
  const findings = results.flatMap(r => extractFindings(r, baselineIds));
  const elapsedMs = Date.now() - startedAt;

  if (SARIF_FILE) {
    writeFileSync(SARIF_FILE, JSON.stringify(buildSarif(findings), null, 2), 'utf8');
    writeOutput('sarif-file', SARIF_FILE);
  }

  const reportMd = buildMarkdownReport(manifests, findings, elapsedMs);

  if (GITHUB_STEP_SUMMARY) {
    writeFileSync(GITHUB_STEP_SUMMARY, `${reportMd}\n`, { flag: 'a' });
  }

  await upsertPrComment(reportMd);

  let prUrl = null;

  if (findings.length > 0 && AUTO_PR) {
    prUrl = await openRemediationPr(findings);

    if (prUrl) {
      writeOutput('remediation-pr', prUrl);
      console.log(`OMG Security Auto-PR: ${prUrl}`);
    }
  }

  writeOutput('findings', String(findings.length));
  writeOutput('decision', findings.length === 0 ? 'pass' : 'block');

  console.log(`OMG Security scanned ${manifests.length} manifest(s) in ${elapsedMs}ms -> ${findings.length} finding(s).`);

  for (const f of findings.slice(0, 20)) {
    console.log(`::${f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning'} file=${f.manifest},title=OMG Security (${f.id})::${f.ecosystem}/${f.package} flagged (${f.severity}). ${f.fixedVersion ? `Upgrade to ${f.fixedVersion}. ` : ''}Citation: ${f.citationUrl}`);
  }

  if (findings.length > 0 && FAIL_ON_FINDINGS) {
    return 1;
  }

  return 0;
}

main()
  .then(code => process.exit(code))
  .catch(err => {
    console.error(`::error title=OMG Security::${err instanceof Error ? err.message : String(err)}`);
    writeOutput('decision', 'block');
    writeOutput('findings', '0');
    process.exit(2);
  });
