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
- Colours in `extension/panel/panel.css` stay hex or `rgb()`/`rgba()` for text and
  backgrounds: the contrast test helper reads only those.
- The panel must meet WCAG 2.2 AA; `test/e2e/summary-first.test.mjs` checks contrast,
  target size and reflow.
- Certificate, CSP, SRI and policy-pack data never change a colour or the outcome.
- Store facts, counts, sizes and hostnames only: never header values, cookie values,
  bodies or full query strings.
- Every export carries the sensitivity notice.
- Never call a site status “compliant”; say “status under <profile>”.
- After a change under `extension/` or `gate/`, run `npm run sbom`, then `npm test`.
- Keep [CHROMEWEBSTORE.md](CHROMEWEBSTORE.md) current with every extension change.
