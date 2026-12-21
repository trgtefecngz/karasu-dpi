// Writes res/catalogue.txt: which addresses belong to a site, one site per line
// ("discord dis.gd discord.co ..."). Source: v2fly/domain-list-community (MIT) at a fixed commit.
//   git clone https://github.com/v2fly/domain-list-community <dir>; git -C <dir> checkout <COMMIT>
//   node scripts/make-catalogue.mjs <dir>
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const COMMIT = '091604b5a3d20aa5793bbb8fc92033f9c9f59208';
// Sites the source does not have as a list of their own.
const EXTRA = { wattpad: ['wattpad.com', 'w.tt'] };
// Topics, countries and test lists are not sites.
const NOT_A_SITE = /^(category|geolocation|tld)-|^(cn|private|test)$/;

const src = process.argv[2];
if (!src) throw new Error('usage: node scripts/make-catalogue.mjs <checkout of domain-list-community>');
const head = execFileSync('git', ['-C', src, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
if (head !== COMMIT) throw new Error(`expected commit ${COMMIT}, found ${head}`);

const host = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const entries = new Map(Object.entries(EXTRA));
for (const name of fs.readdirSync(path.join(src, 'data')).sort()) {
  if (NOT_A_SITE.test(name) || entries.has(name)) continue;
  const all = new Set();
  for (const raw of fs.readFileSync(path.join(src, 'data', name), 'utf8').split('\n')) {
    const [rule, ...tags] = raw.replace(/#.*/, '').trim().split(/\s+/);
    // `include:` is not followed: it joins the sites of one company, not the parts of one site.
    // Patterns cannot be matched by name, and a site opens without its ads and telemetry.
    if (!rule || /^(include|regexp|keyword):/.test(rule) || tags.some((t) => /^@(ads|telemetry)$/.test(t))) continue;
    const d = rule.replace(/^(domain|full):/, '').toLowerCase();
    if (host.test(d)) all.add(d);
  }
  // Sub-domains are covered by their parent.
  const own = [...all].filter((d) => !d.split('.').some((_, i, l) => i > 0 && all.has(l.slice(i).join('.'))));
  if (own.length) entries.set(name, own);
}
const lines = [...entries].sort(([a], [b]) => (a < b ? -1 : 1)).map(([n, d]) => `${n} ${d.join(' ')}`);
fs.writeFileSync(path.resolve(import.meta.dirname, '../res/catalogue.txt'), lines.join('\n') + '\n');
console.log(`${lines.length} sites, ${lines.join('').length} bytes`);
