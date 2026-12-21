// Writes THIRD_PARTY_NOTICES.txt: every crate linked into the Windows exe with its licence text,
// plus WinDivert and the domain lists. Run after a dependency change: node scripts/make-notices.mjs
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const meta = JSON.parse(execFileSync('cargo', ['metadata', '--format-version', '1', '--locked',
  '--filter-platform', 'x86_64-pc-windows-msvc'], { cwd: root, maxBuffer: 1 << 28, env: { ...process.env, CARGO_TERM_COLOR: 'never' } }));
const pkgs = new Map(meta.packages.map((p) => [p.id, p]));
const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
const isMacro = (p) => p.targets.some((t) => t.kind.includes('proc-macro'));

// Walk normal dependencies only: build tools and macros are not in the exe.
const seen = new Set();
const walk = (id) => {
  for (const d of nodes.get(id).deps) {
    if (!d.dep_kinds.some((k) => k.kind === null) || seen.has(d.pkg) || isMacro(pkgs.get(d.pkg))) continue;
    seen.add(d.pkg);
    walk(d.pkg);
  }
};
walk(meta.resolve.root);

const texts = new Map();
const noText = [];
const list = [...seen].map((id) => pkgs.get(id)).sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
for (const p of list) {
  const dir = path.dirname(p.manifest_path);
  const files = [];
  for (const d of [dir, path.join(dir, 'LICENSES')]) {
    if (fs.existsSync(d)) files.push(...fs.readdirSync(d).filter((f) => d !== dir || /^(licen[cs]e|copying|notice|unlicense|copyright)/i.test(f)).map((f) => path.join(d, f)));
  }
  let any = false;
  for (const f of files.filter((f) => fs.statSync(f).isFile())) {
    const text = fs.readFileSync(f, 'utf8').replaceAll('\r\n', '\n').trim();
    if (!text) continue;
    any = true;
    if (!texts.has(text)) texts.set(text, []);
    const who = `${p.name} ${p.version}`;
    if (!texts.get(text).includes(who)) texts.get(text).push(who);
  }
  if (!any) noText.push(p);
}

const rule = '='.repeat(78);
const out = [];
out.push('Karasu DPI is licensed under AGPL-3.0-only (see LICENSE). It contains the work of others:', '');
out.push(rule, 'WinDivert 2.2.2 (WinDivert.dll, WinDivert64.sys)', 'https://github.com/basil00/WinDivert', '',
  'The unmodified files are packed into the exe and unpacked to %ProgramData%\\KarasuDPI\\bin.',
  'The app loads WinDivert.dll at run time.', '', fs.readFileSync(path.join(root, 'third_party/windivert/LICENSE'), 'utf8').replaceAll('\r\n', '\n').trim(), '');
out.push(rule, 'res/catalogue.txt (which addresses belong to a site): made from v2fly/domain-list-community', 'https://github.com/v2fly/domain-list-community', '', fs.readFileSync(path.join(root, 'third_party/domain-list-community/LICENSE'), 'utf8').replaceAll('\r\n', '\n').trim(), '');
out.push(rule, 'Rust crates', '');
for (const p of list) out.push(`  ${p.name} ${p.version}: ${p.license ?? 'see text'}${p.repository ? `  ${p.repository}` : ''}`);
out.push('', 'Slint is used under its GPL-3.0-only option.', '');
if (noText.length) out.push('These crates ship no licence text of their own; the licence named above applies:', `  ${noText.map((p) => `${p.name} ${p.version}`).join(', ')}`, '');
for (const [text, who] of texts) out.push(rule, `Used by: ${who.join(', ')}`, '', text, '');
fs.writeFileSync(path.join(root, 'THIRD_PARTY_NOTICES.txt'), out.join('\n'));
const tally = {};
for (const p of list) tally[p.license ?? 'none'] = (tally[p.license ?? 'none'] ?? 0) + 1;
console.log(`${list.length} crates, ${texts.size} texts, without text: ${noText.length}`);
console.log(Object.entries(tally).sort((a, b) => b[1] - a[1]).map(([l, n]) => `  ${n}  ${l}`).join('\n'));
