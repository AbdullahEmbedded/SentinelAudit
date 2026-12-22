#!/usr/bin/env bash
set -euo pipefail

echo "[vercel-build] Building packages/contracts..."
npm run build --workspace=packages/contracts

echo "[vercel-build] Building apps/api..."
npm run build --workspace=apps/api

echo "[vercel-build] Assembling private release/ directory..."
rm -rf release
mkdir -p release/packages/contracts release/apps/api
cp -r packages/contracts/dist release/packages/contracts/dist
cp -r apps/api/dist release/apps/api/dist
cp deploy/release-package.json release/package.json

echo "[vercel-build] Verifying required runtime outputs..."
test -f release/apps/api/dist/app.js
test -f release/apps/api/dist/db/index.js
test -f release/apps/api/dist/authz.js
test -f release/apps/api/dist/db/hosted-pg.mjs
test -f release/package.json

echo "[vercel-build] Creating intentionally empty static output dir (.vercel-public)..."
rm -rf .vercel-public
mkdir -p .vercel-public
echo "[vercel-build] OK"
