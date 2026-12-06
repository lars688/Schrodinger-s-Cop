// Copies wiki/ into a clone of the GitHub wiki repository, ready to commit and push.
//
//   git clone https://github.com/lars688/Schrodinger-s-Cop.wiki.git ../schrodingers-cop.wiki
//   node scripts/publish-wiki.mjs ../schrodingers-cop.wiki
//
// In the repository, links between pages end in .md so that they work when the folder is
// browsed on GitHub. In the wiki tab a page is addressed by its name alone, so the copy
// drops the .md ending (Quick-Start.md#tips becomes Quick-Start#tips). Links to other
// files of the wiki folder (examples/, diagrams/) point to the main branch of the
// repository instead, because the wiki tab shows only pages and images. Images are copied
// as they are; their relative links work in the wiki tab too.
//
// The target folder keeps its .git folder; every other file in it is replaced.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = 'https://github.com/lars688/Schrodinger-s-Cop/blob/main/wiki';
const source = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'wiki');
const target = process.argv[2];
if (!target || !fs.existsSync(path.join(target, '.git'))) {
  console.error('Give the folder of a clone of the wiki repository: node scripts/publish-wiki.mjs <wiki clone>');
  process.exit(1);
}

/** Rewrite one link target for the wiki tab. */
function rewrite(href) {
  if (/^[a-z]+:/i.test(href) || href.startsWith('#')) return href;
  const [file, hash] = href.split('#');
  const anchor = hash === undefined ? '' : `#${hash}`;
  if (/^[\w-]+\.md$/.test(file)) return `${file.slice(0, -3)}${anchor}`;
  if (file.startsWith('images/')) return href;
  return `${REPO}/${file}${anchor}`;
}

/** Rewrite the Markdown links of a page, leaving code blocks alone. */
function convert(text) {
  return text.split(/(```[\s\S]*?```)/).map((part, i) => (i % 2
    ? part
    : part.replace(/(!?\[[^\]]*\]\()([^)\s]+)(\))/g, (_, open, href, close) => `${open}${rewrite(href)}${close}`)))
    .join('');
}

for (const entry of fs.readdirSync(target)) {
  if (entry !== '.git') fs.rmSync(path.join(target, entry), { recursive: true, force: true });
}
const pages = fs.readdirSync(source).filter((f) => f.endsWith('.md'));
for (const page of pages) fs.writeFileSync(path.join(target, page), convert(fs.readFileSync(path.join(source, page), 'utf8')));
fs.cpSync(path.join(source, 'images'), path.join(target, 'images'), { recursive: true });

console.log(`Copied ${pages.length} pages and ${fs.readdirSync(path.join(source, 'images')).length} images to ${target}.`);
