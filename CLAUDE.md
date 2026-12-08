# Project notes for Claude

## Browser support

**Browser Support:** Chrome 125 and later, desktop only. This is the
`minimum_chrome_version` in [extension/manifest.json](extension/manifest.json); keep the
two in step. Web platform features available in Chrome 125 may be used without
fallbacks or polyfills, including in the side panel CSS. Do not add a polyfill or a
dependency for a newer feature: use it only behind feature detection with graceful
degradation, or design around it.

## Constraints that apply to every change

- The extension pages run under the default MV3 content security policy: no inline
  scripts and no inline styles. Build DOM with `h()` from `extension/panel/dom.js`;
  set a style from script through the CSSOM (`el.style.x = …`) only.
- The side panel is built from the design system in
  [docs/design-system.md](docs/design-system.md). Every colour, type size, weight,
  radius, shadow and duration is a token in `extension/panel/tokens.css`;
  `extension/panel/panel.css` uses the names and gives none a value of its own. A colour
  token is a `light-dark(#hex, #hex)` pair: the contrast checks read hex only. A new
  token or component goes into the document in the same change;
  `test/unit/design-system.test.mjs` fails when the three are out of step.
- A change to the panel follows [docs/ux-principles.md](docs/ux-principles.md): the
  outcome first, one primary button per state, every state as a shape, a word and a
  colour. Go through the checklist at its end before finishing.
- The panel must meet WCAG 2.2 AA; `test/e2e/summary-first.test.mjs` checks contrast,
  target size and reflow, and `test/unit/design-system.test.mjs` the contrast of every
  colour pair the design system allows.
- Certificate, CSP, SRI and policy-pack data never change a colour or the outcome.
- Store facts, counts, sizes and hostnames only: never header values, cookie values,
  bodies or full query strings.
- Every export carries the sensitivity notice.
- Never call a site status “compliant”; say “status under <profile>”.
- After a change under `extension/` or `gate/`, run `npm run build` (it refreshes the
  bills of materials too), then `npm test`, and commit `dist/` with the change. `dist/` is
  tracked so the extension can be installed from one downloaded archive without a Chrome
  Web Store listing; `test/unit/dist.test.mjs` fails when it is stale. When the manifest
  version changes, update the archive link in the README install section.
- Keep [CHROMEWEBSTORE.md](CHROMEWEBSTORE.md) current with every extension change.
