#!/bin/sh
# Render every mermaid block in the given Markdown files; fail on a parse error.
set -eu
tmp=$(mktemp -d)
# Prefer an installed Chrome/Chromium (same order as tools/check-arch-trace):
# puppeteer's own browser download follows puppeteer's floating version.
chrome=""
for c in chromium google-chrome-stable google-chrome; do
  if command -v "$c" >/dev/null 2>&1; then chrome=$(command -v "$c"); break; fi
done
# CI Chromium startup can exceed Puppeteer's 30s WebSocket endpoint wait.
# Allow up to 120s for launch with either browser source.
if [ -n "$chrome" ]; then
  printf '{"args":["--no-sandbox"],"timeout":120000,"executablePath":"%s"}' "$chrome" > "$tmp/p.json"
else
  printf '{"args":["--no-sandbox"],"timeout":120000}' > "$tmp/p.json"
fi
n=0
for f in "$@"; do
  python3 -c "
import re,sys
d=open(sys.argv[1]).read()
for i,m in enumerate(re.findall(r'(?:~~~|\`\`\`)mermaid\n(.*?)(?:~~~|\`\`\`)',d,re.S)):
    open(sys.argv[2]+'/%s-%d.mmd'%(sys.argv[1].replace('/','_'),i),'w').write(m)
" "$f" "$tmp"
done
for m in "$tmp"/*.mmd; do
  [ -e "$m" ] || continue
  npx --yes @mermaid-js/mermaid-cli@"${MERMAID_CLI_VERSION:-12.2.0}" -p "$tmp/p.json" -i "$m" -o "$m.svg" >/dev/null
  n=$((n+1))
done
echo "mermaid: $n diagram(s) rendered"
