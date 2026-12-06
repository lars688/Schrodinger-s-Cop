// Is a change documentation only? The test workflow asks this before it runs the tests:
// a change that only touches documentation skips them.
//
//   git diff --name-only <base> HEAD | node scripts/docs-only.mjs
//
// prints "true" when every changed path is documentation, and "false" otherwise, also
// when the list is empty. Documentation is:
//
// - a Markdown file at the top of the repository (README.md, CHROMEWEBSTORE.md, …);
// - a page, picture or example under wiki/ or docs/.
//
// Code under wiki/ (the diagram scripts, examples/pq-trend-row.mjs, which a test runs)
// is not documentation. Neither is Markdown anywhere else: gate/README.md goes into dist/,
// and a test checks that dist/ is current. Keep the paths-ignore lists in
// .github/workflows/codeql.yml in step with this file.

import { pathToFileURL } from 'node:url';

export const DOC_FOLDERS = ['docs/', 'wiki/'];
export const DOC_EXTENSIONS = ['.md', '.png', '.svg', '.jpg', '.jpeg', '.gif', '.webp', '.txt', '.json'];

export function isDocumentation(file) {
  const p = file.trim().replaceAll('\\', '/');
  if (!p) return false;
  if (!p.includes('/')) return p.toLowerCase().endsWith('.md');
  if (!DOC_FOLDERS.some((folder) => p.startsWith(folder))) return false;
  const lower = p.toLowerCase();
  return DOC_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function isDocsOnly(files) {
  const list = files.map((f) => f.trim()).filter(Boolean);
  return list.length > 0 && list.every(isDocumentation);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  let input = '';
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) input += chunk;
  process.stdout.write(String(isDocsOnly(input.split('\n'))) + '\n');
}
