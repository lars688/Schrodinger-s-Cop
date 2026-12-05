// The gate runner uses the same core library as the extension (GATE-02): capture,
// attribution, classification, baseline comparison and reports all come from it.
//
// In the repository the core lives in extension/core. A packaged runner carries a
// copy in ./core (scripts/build.mjs puts it there), and that copy wins when present.

import { existsSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const packaged = path.join(here, '..', 'core', 'index.js');
const inRepository = path.join(here, '..', '..', 'extension', 'core', 'index.js');
export const corePath = existsSync(packaged) ? packaged : inRepository;

const core = await import(pathToFileURL(corePath).href);
export default core;
