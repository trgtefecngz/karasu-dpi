// Counts in the testers' diagnostics reports which method opened which blocked site on which
// provider, and writes res/measured.txt (Auto tries the likeliest method first). Give it the folder
// with ALL reports: the file is written anew each time.
//   node scripts/read-reports.mjs <folder> [--dry]
// Reports before 0.2.0 are left out: they do not tell a blocked address from a blocked name.
import fs from 'node:fs';
import path from 'node:path';

const [dir, dry] = process.argv.slice(2);
if (!dir) throw new Error('usage: node scripts/read-reports.mjs <folder with reports> [--dry]');
const METHODS = ['split-sni', 'disorder', 'fake-ttl-split', 'fake-ttl', 'fake-bad-sum', 'split1'];
const UNREACHABLE = ['DnsFail', 'NoConnect'];

// One report: the provider, and per row of the matrix what each host answered.
function read(text) {
  const version = /^App version: (\d+)\.(\d+)/m.exec(text);
  if (!version || (version[1] === '0' && Number(version[2]) < 2)) return 'older than 0.2.0, or not a report';
  const isp = /^Known ISP: +(\w+)/m.exec(text)?.[1];
  if (!isp || isp === 'none') return 'no provider';
  const matrix = /== \d+\. Strategy matrix ==\r?\n([\s\S]*?)(?=\r?\n== \d+\. )/.exec(text)?.[1];
  if (!matrix) return 'no matrix';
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
  const base = rows.get('baseline (paused)');
  if (!base?.complete || !base.usable) return 'no usable baseline';
  return { isp, rows, base };
}

const counts = new Map();
const seen = new Set();
for (const name of fs.readdirSync(dir).filter((f) => f.endsWith('.txt')).sort()) {
  const text = fs.readFileSync(path.join(dir, name), 'utf8');
  const r = seen.has(text) ? 'a copy' : read(text);
  seen.add(text);
  if (typeof r === 'string') { console.log(`${name}: left out (${r})`); continue; }
  const ok = (a) => a?.every((x) => x === 'Ok');
  const blocked = [...r.base.hosts].filter(([, a]) => !ok(a) && !UNREACHABLE.includes(a[0])).map(([h]) => h);
  const open = [...r.base.hosts].filter(([, a]) => ok(a)).map(([h]) => h);
  console.log(`${name}: ${r.isp}, ${blocked.length} blocked hosts`);
  const measuredInReport = new Set();
  for (const method of METHODS) {
    const row = r.rows.get(method);
    if (!row?.complete || [...r.base.hosts.keys()].some((h) => !row.hosts.has(h))) continue;
    const harmless = row.usable && open.every((h) => ok(row.hosts.get(h)));
    for (const host of blocked) {
      // Own sites have no names in a report; they count together.
      const key = `${r.isp} ${host.startsWith('own site') ? 'own' : host} ${method}`;
      const c = counts.get(key) ?? [0, 0, 0];
      counts.set(key, [
        c[0] + (harmless && ok(row.hosts.get(host)) ? 1 : 0),
        c[1] + 1,
        c[2] + (measuredInReport.has(key) ? 0 : 1),
      ]);
      measuredInReport.add(key);
    }
  }
}
const lines = [...counts].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, [o, t, r]]) => `${k} ${o} ${t} ${r}`);
console.log(`${lines.length} lines${lines.length ? `\n${lines.join('\n')}` : ''}`);
if (dry !== '--dry') {
  const file = path.resolve(import.meta.dirname, '../res/measured.txt');
  const head = fs.readFileSync(file, 'utf8').split(/\r?\n/).filter((l) => l.startsWith('#'));
  fs.writeFileSync(file, [...head, ...lines].join('\n') + '\n');
}
