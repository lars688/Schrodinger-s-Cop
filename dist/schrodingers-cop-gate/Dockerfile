# Schrödinger’s Cop gate runner as a container image (GATE-13).
#
# Build from the packaged runner, which holds its own copy of the core library:
#
#   npm run build
#   docker build -t schrodingers-cop-gate dist/schrodingers-cop-gate
#
# Run with the gate bundle mounted read-only and a folder for the artefacts:
#
#   docker run --rm -v "$PWD/gate:/bundle:ro" -v "$PWD/gate-out:/out" -e SCC_INPUT_1_EMAIL \
#     schrodingers-cop-gate run --bundle /bundle --env staging --base-url https://www.staging.example.com --out /out
#
# Pin the base image by digest in your own registry mirror for a reproducible build.

FROM node:24-bookworm-slim

ENV NODE_ENV=production \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false

WORKDIR /opt/schrodingers-cop-gate

# Dependencies first, from the lockfile: exactly the pinned Playwright, and the Chromium
# build that belongs to it together with the system libraries it needs.
COPY package.json package-lock.json ./
RUN npm ci --omit=dev \
 && npx playwright install --with-deps chromium \
 && npm cache clean --force \
 && rm -rf /var/lib/apt/lists/* /tmp/* \
 && chmod -R a+rX /ms-playwright

COPY bin ./bin
COPY src ./src
COPY core ./core
COPY sbom ./sbom
COPY README.md LICENSE ./

# The runner needs no privileges and writes only to the folder given with --out.
RUN mkdir -p /out /work && chown node:node /out /work
USER node
WORKDIR /work

ENTRYPOINT ["node", "/opt/schrodingers-cop-gate/bin/schrodingers-cop-gate.mjs"]
CMD ["--help"]
