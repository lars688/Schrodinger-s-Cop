# About this wiki

[Home](Home.md) › About this wiki

This wiki is the hands-on guide to checking a website’s post-quantum cryptography (PQC)
readiness with Schrödinger’s Cop. It lives in the repository, in the
[`wiki/`](https://github.com/lars688/Schrodinger-s-Cop/tree/main/wiki) folder, so it is
reviewed and versioned with the code it describes. The **Wiki** tab of the repository is
published from that folder; change the folder, never the tab.

## Publish to the Wiki tab

Links between pages end in `.md` in the folder, so that they work when you browse it on
GitHub. [`scripts/publish-wiki.mjs`](https://github.com/lars688/Schrodinger-s-Cop/blob/main/scripts/publish-wiki.mjs)
copies the pages and images into a clone of the wiki repository and drops those endings;
links to `examples/` and `diagrams/` point to the main branch instead.

```powershell
git clone https://github.com/lars688/Schrodinger-s-Cop.wiki.git ..\schrodingers-cop.wiki
```

```powershell
node scripts/publish-wiki.mjs ..\schrodingers-cop.wiki
```

```powershell
git -C ..\schrodingers-cop.wiki add -A; git -C ..\schrodingers-cop.wiki commit -m "Publish the wiki"; git -C ..\schrodingers-cop.wiki push
```

Publish after the change is merged to `main`, so that the tab and the folder agree.

## The pictures

| Kind | Files | Made by |
| --- | --- | --- |
| Screenshots of the side panel and gate summaries | `images/*.png` | [`scripts/make-wiki-images.mjs`](https://github.com/lars688/Schrodinger-s-Cop/blob/main/scripts/make-wiki-images.mjs) |
| Example gate output | `examples/gate-*` | the same script |
| Pencil-style sketches | `images/*.svg` | [`diagrams/diagrams.js`](diagrams/diagrams.js) with rough.js |

**Screenshots.** The script serves *Acme Shop*, a made-up shop, on this machine only, and
records it three times with the real extension in Playwright’s Chromium: release 1.4,
release 1.5 (two vendors fixed, one removed, one review widget added) and release 1.5
behind mitmproxy. It then exports a gate bundle from release 1.4 and runs the gate runner
against both releases, as a pipeline would. Nothing is sent to the internet.

```powershell
node scripts/make-wiki-images.mjs
```

It needs `npm ci` and `npx playwright install chromium`, like the end-to-end tests.
The pictures carry the time of the run, so they change with every run.

**Sketches.** The diagrams use [rough.js](https://roughjs.com/), which is not a
dependency of this project. Install it in a scratch folder, copy the two files from
`diagrams/` there, and run:

```powershell
npm install roughjs@4
```

```powershell
node diagrams.js <path-to-repository>/wiki/images
```

## Writing for the wiki

- Friendly, but exact: every number, label and button name should match the extension.
- Show, then explain: a picture or a command first, the reasoning after.
- Never call a site “compliant”: say “status under <profile>”.
- Spell out post-quantum cryptography (PQC) and Cryptography Bill of Materials (CBOM) once
  per page, then write PQC and CBOM. Labels from the extension, such as “PQ key exchange
  observed”, stay exactly as the extension shows them.
- Keep the message: green means on the right path; done takes time.
