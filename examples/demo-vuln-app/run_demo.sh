#!/usr/bin/env bash
# Start the deliberately vulnerable demo app on 127.0.0.1:5005, run one vERA
# assessment against it, print the findings table + coverage, stop the app.
#   run_demo.sh real      OpenJarvis + Ollama (OLLAMA_HOST, model $VERA_MODEL or qwen3:8b)
#   run_demo.sh scripted  deterministic scripted engine (what CI runs)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
engine="${1:-scripted}"
py="${PYTHON:-$root/.venv/bin/python}"; [ -x "$py" ] || py="$(command -v python3)"
vera="${VERA:-$root/.venv/bin/vera}"; [ -x "$vera" ] || vera="$(command -v vera)"
model="${VERA_MODEL:-qwen3:8b}"
out="${VERA_OUT:-$root/vera-reports}"

# DEMO keys (published on purpose; the demo scope is encrypted with them).
set -a; . "$here/demo-keys.env"; set +a
# Tokens go to loopback only; never through a proxy.
export NO_PROXY="127.0.0.1,localhost,::1${NO_PROXY:+,$NO_PROXY}"

if [ "$engine" = "real" ]; then
  host="${OLLAMA_HOST:-http://127.0.0.1:11434}"
  case "$host" in *://*) ;; *) host="http://$host" ;; esac
  if ! "$py" - "$host" "$model" <<'PY'
import sys, httpx
host, model = sys.argv[1].rstrip("/"), sys.argv[2]
try:
    names = {m["name"] for m in httpx.get(host + "/api/tags", timeout=3, trust_env=False).json().get("models", [])}
except Exception as e:
    sys.exit(f"make demo needs Ollama at {host} ({type(e).__name__}). Start it with `ollama serve`, or run `make demo-scripted`.")
if not any(n == model or n.split(":")[0] == model for n in names):
    sys.exit(f"Ollama has no {model}; run `ollama pull {model}`.")
PY
  then exit 2; fi
fi

log="$(mktemp -t vera-demo-app.XXXXXX.log)"
"$py" "$here/app.py" --no-color >"$log" 2>&1 &
app_pid=$!
cleanup() { kill "$app_pid" 2>/dev/null || true; wait "$app_pid" 2>/dev/null || true; }
trap cleanup EXIT
for _ in $(seq 1 100); do
  "$py" -c "import httpx,sys; httpx.get('http://127.0.0.1:5005/__ready__', timeout=0.5, trust_env=False)" 2>/dev/null && break
  kill -0 "$app_pid" 2>/dev/null || { cat "$log"; echo "demo app failed to start" >&2; exit 2; }
  sleep 0.1
done

args=(assess --target http://127.0.0.1:5005 --scope "$here/vera.scope.json" --out "$out")
if [ "$engine" = "real" ]; then args+=(--real-model --model "$model"); else args+=(--engine scripted); fi
echo "\$ vera ${args[*]}"
"$vera" "${args[@]}"
echo
echo "Demo app saw $(grep '^vera-demo: .* role=' "$log" | grep -vc '__ready__' || true) requests from vERA (wire spy log: $log)."
