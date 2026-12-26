// Counts in the testers' diagnostics reports which method opened which blocked site on which
// provider, and writes res/measured.txt (Auto tries the likeliest method first). Give it the folder
// with ALL reports: the file is written anew each time.
//   node scripts/read-reports.mjs <folder> [--dry]
// PCs are counted, not reports: a newer report of the same PC takes the place of what it measured
// before. Reports carry a code that is the same for one PC. For older ones the folder may hold a
// devices.json that names the PC: { "<file name or report code>": "<any name>" }. A report of an
// unknown PC is not counted. Neither codes nor names are written to res/measured.txt.
// Reports before 0.2.0 are left out: they do not tell a blocked address from a blocked name.
import fs from 'node:fs';
import path from 'node:path';

const [dir, dry] = process.argv.slice(2);
if (!dir) throw new Error('usage: node scripts/read-reports.mjs <folder with reports> [--dry]');
const METHODS = ['split-sni', 'disorder', 'fake-ttl-split', 'fake-ttl', 'fake-bad-sum', 'split1',
  'overlap', 'fake-seq', 'overlap-reversed', 'fake-copy'];
const UNREACHABLE = ['DnsFail', 'NoConnect'];
const named = path.join(dir, 'devices.json');
const devices = new Map(Object.entries(fs.existsSync(named) ? JSON.parse(fs.readFileSync(named, 'utf8')) : {}));

// One report: when and where it was made, and per row of the matrix what each host answered.
function read(text) {
  const version = /^App version: (\d+)\.(\d+)/m.exec(text);
  if (!version || (version[1] === '0' && Number(version[2]) < 2)) return 'older than 0.2.0, or not a report';
  const isp = /^Known ISP: +(\w+)/m.exec(text)?.[1];
  if (!isp || isp === 'none') return 'no provider';
  const created = /^Created: (\d{8}-\d{6})/m.exec(text)?.[1];
  if (!created) return 'no date';
  const section = (title) => new RegExp(`== \\d+\\. ${title} ==\\r?\\n([\\s\\S]*?)(?=\\r?\\n== \\d+\\. )`).exec(text)?.[1];
  const matrix = section('Strategy matrix');
  if (!matrix) return 'no matrix';
  const rows = table(matrix);
  const second = table(section('Strategy matrix, second round') ?? '');
  // What does not open in both rounds is not opened.
  for (const [label, row] of rows) {
    const again = second.get(label);
    if (!again?.complete) continue;
    row.usable &&= again.usable;
    for (const [host, answers] of row.hosts) {
      const now = again.hosts.get(host);
      if (now && answers.every((a) => a === 'Ok') && now.some((a) => a !== 'Ok')) row.hosts.set(host, now);
    }
  }
  const base = rows.get('baseline (paused)');
  if (!base?.complete || !base.usable) return 'no usable baseline';
  // Only the header counts: the log further down could hold anything.
  const code = /^Report code: ([0-9A-Z]{4}-[0-9A-Z]{4})\s*$/m.exec(text.split(/^== /m)[0])?.[1];
  return { isp, created, rows, base, code, scan: section('Last Scan of the methods') };
}

// The rows of a matrix: per method what each host answered.
function table(matrix) {
  const rows = new Map();
  let row;
  for (const line of matrix.split(/\r?\n/)) {
    const head = /^(baseline \(paused\)|[a-z][a-z0-9-]*) +(.*)\(hellos rewritten: \d+\)$/.exec(line);
    if (head) rows.set(head[1], (row = {
      complete: !head[2].startsWith('incomplete'),
      usable: !head[2].startsWith('control'),
      hosts: new Map(),
    }));
    const host = /^ {4}(?!control )(\S.*?) +([A-Z]\w+) +\d+ ms +large-hello (\w+) +\d+ ms$/.exec(line);
    if (host && row) row.hosts.set(host[1], [host[2], host[3]]);
  }
  return rows;
}

// The user's last Scan, for whoever reads: what the box is like, and what each method did there.
function scanLines(text) {
  const keep = /^(Made|Ended|Result|Box|Sites): |^(without|[a-z][a-z0-9-]*) +(rounds=\d|not measured)/;
  return (text ?? '').split(/\r?\n/).filter((l) => keep.test(l));
}

const reports = [];
const seen = new Set();
for (const name of fs.readdirSync(dir).filter((f) => f.endsWith('.txt')).sort()) {
  const text = fs.readFileSync(path.join(dir, name), 'utf8');
  const r = seen.has(text) ? 'a copy' : read(text);
  seen.add(text);
  if (typeof r === 'string') { console.log(`${name}: left out (${r})`); continue; }
  const pc = devices.get(r.code) ?? devices.get(name) ?? r.code;
  if (!pc) { console.log(`${name}: left out (unknown PC: no report code, and not in devices.json)`); continue; }
  reports.push({ name, pc, ...r });
}

// Provider, site and method -> PC -> [opened, tried]. Oldest first, so the newest stays.
const results = new Map();
reports.sort((a, b) => (a.created < b.created ? -1 : a.created > b.created ? 1 : 0));
for (const r of reports) {
  const ok = (a) => a?.every((x) => x === 'Ok');
  const blocked = [...r.base.hosts].filter(([, a]) => !ok(a) && !UNREACHABLE.includes(a[0])).map(([h]) => h);
  const open = [...r.base.hosts].filter(([, a]) => ok(a)).map(([h]) => h);
  console.log(`${r.name}: ${r.isp}, ${blocked.length} blocked hosts`);
  for (const l of scanLines(r.scan)) console.log(`    ${l}`);
  const here = new Map();
  for (const method of METHODS) {
    const row = r.rows.get(method);
    if (!row?.complete || [...r.base.hosts.keys()].some((h) => !row.hosts.has(h))) continue;
    const harmless = row.usable && open.every((h) => ok(row.hosts.get(h)));
    for (const host of blocked) {
      // Own sites have no names in a report; they count together.
      const key = `${r.isp} ${host.startsWith('own site') ? 'own' : host} ${method}`;
      const [o, t] = here.get(key) ?? [0, 0];
      here.set(key, [o + (harmless && ok(row.hosts.get(host)) ? 1 : 0), t + 1]);
    }
  }
  for (const [key, count] of here) {
    if (!results.has(key)) results.set(key, new Map());
    results.get(key).set(r.pc, count);
  }
}
const sum = (pcs, i) => [...pcs.values()].reduce((n, c) => n + c[i], 0);
const lines = [...results].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, pcs]) => `${k} ${sum(pcs, 0)} ${sum(pcs, 1)} ${pcs.size}`);
console.log(`${new Set(reports.map((r) => r.pc)).size} PCs, ${lines.length} lines${lines.length ? `\n${lines.join('\n')}` : ''}`);
if (dry !== '--dry') {
  const file = path.resolve(import.meta.dirname, '../res/measured.txt');
  const head = [
    '# What testers\' diagnostics reports measured: provider, site, method, opened, tried, PCs.',
    '# Written by scripts/read-reports.mjs. One PC counts once, with its newest report. With too few',
    '# PCs the app starts with the guesses in src/net/isp.rs.',
  ];
  fs.writeFileSync(file, [...head, ...lines].join('\n') + '\n');
}
