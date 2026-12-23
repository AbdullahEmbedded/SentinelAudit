#!/usr/bin/env bash
set -euo pipefail

echo "[vercel-build] Cleaning previous build outputs (prevents COPYFILE_EXCL EEXIST)..."
rm -rf packages/contracts/dist apps/api/dist release .vercel-public

echo "[vercel-build] Building packages/contracts..."
npm run build --workspace=packages/contracts

echo "[vercel-build] Building apps/api..."
npm run build --workspace=apps/api

echo "[vercel-build] Assembling private release/ directory..."
mkdir -p release/packages/contracts release/apps/api
cp -r packages/contracts/dist release/packages/contracts/dist
cp -r apps/api/dist release/apps/api/dist
mkdir -p release/apps/api/dist/services/offline
cp apps/api/src/services/offline/*.mjs release/apps/api/dist/services/offline/
cp deploy/release-package.json release/package.json

echo "[vercel-build] Verifying required runtime outputs..."
test -f release/apps/api/dist/app.js
test -f release/apps/api/dist/db/index.js
test -f release/apps/api/dist/authz.js
test -f release/apps/api/dist/db/hosted-pg.mjs
test -f release/apps/api/dist/services/docker-expansion/dockerfile-expansion.mjs
test -f release/apps/api/dist/services/offline/dependencies.mjs
test -f release/apps/api/dist/services/offline/openapi.mjs
test -f release/apps/api/dist/services/offline/configuration.mjs
test -f release/apps/api/dist/services/offline/imports.mjs
test -f release/package.json

echo "[vercel-build] Creating non-empty minimal static output dir (.vercel-public)..."
mkdir -p .vercel-public
printf "User-agent: *\nDisallow: /\n" > .vercel-public/robots.txt
test -s .vercel-public/robots.txt
echo "[vercel-build] OK"
