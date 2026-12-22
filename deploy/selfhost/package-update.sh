#!/usr/bin/env bash
# Source-only overlay for an existing self-hosted installation, never a fresh install.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
STAGE=/tmp/cyberscope-selfhost-update
stage() {
  rm -rf "$STAGE"
  mkdir -p "$STAGE/cyberscope/app/runtime" "$STAGE/cyberscope/app/supabase/functions"
  for name in setup.sh update.sh repair-roles.sh init-roles.sql docker-compose.yml Dockerfile.web README.md functions-main nginx; do
    cp -R "$ROOT/deploy/selfhost/$name" "$STAGE/cyberscope/$name"
  done
  for name in src tests package.json bun.lock tsconfig.json Dockerfile; do
    cp -R "$ROOT/runtime/$name" "$STAGE/cyberscope/app/runtime/$name"
  done
  cp -R "$ROOT/supabase/functions/." "$STAGE/cyberscope/app/supabase/functions/"
  cp -R "$ROOT/supabase/migrations" "$STAGE/cyberscope/app/supabase/"
  for name in src public index.html package.json package-lock.json vite.config.ts tsconfig.json tsconfig.app.json tsconfig.node.json tailwind.config.ts postcss.config.js components.json; do
    cp -R "$ROOT/$name" "$STAGE/cyberscope/app/$name"
  done
}
inspect() {
  python3 - "$STAGE" <<'PY'
from pathlib import Path
import sys
root=Path(sys.argv[1])
entries=sorted(root.rglob('*'))
if not entries: raise SystemExit('No staged files')
for p in entries:
    print(str(p.relative_to(root)) + ('/' if p.is_dir() else ''))
    if p.is_symlink() or any(x in {'.git','.jj','node_modules','dist','coverage'} or x.startswith('.env') for x in p.relative_to(root).parts):
        raise SystemExit('Unexpected private, generated, or linked file')
print('Inspected', len(entries), 'entries; no excluded files.')
PY
}
case "${1:-stage}" in
  stage) stage ;;
  inspect) [ -d "$STAGE" ] || stage; inspect ;;
  archive)
    [ -d "$STAGE" ] || stage
    inspect
    tar -czf /tmp/cyberscope-selfhost-watcher-v3.tar.gz -C "$STAGE" cyberscope
    tar -tzf /tmp/cyberscope-selfhost-watcher-v3.tar.gz
    ;;
  *) echo 'Usage: package-update.sh stage|inspect|archive' >&2; exit 1 ;;
esac
