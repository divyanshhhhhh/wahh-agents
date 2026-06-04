#!/usr/bin/env bash
# Bootstrap the WAHH LangGraph pentest project.
# Idempotent: safe to re-run.
set -euo pipefail

cd "$(dirname "$0")/.."
PROJECT_ROOT="$(pwd)"
echo "[bootstrap] project root: ${PROJECT_ROOT}"

# ---- 1. Python venv ----
if [[ ! -d .venv ]]; then
  echo "[bootstrap] creating virtualenv (.venv)"
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install -U pip wheel setuptools >/dev/null

echo "[bootstrap] installing Python requirements"
pip install -r requirements.txt

echo "[bootstrap] installing project (editable)"
pip install -e . >/dev/null

# ---- 2. .env ----
if [[ ! -f .env ]]; then
  echo "[bootstrap] copying .env.example -> .env (fill in API keys!)"
  cp .env.example .env
fi

# ---- 3. Node / npx / Playwright MCP ----
if ! command -v node >/dev/null; then
  echo "[bootstrap] ERROR: node not found. Install Node.js 18+ before re-running."
  exit 1
fi
NODE_MAJOR=$(node -v | sed 's/v//' | cut -d. -f1)
if (( NODE_MAJOR < 18 )); then
  echo "[bootstrap] ERROR: Node $(node -v) too old, need >=18"
  exit 1
fi

echo "[bootstrap] warming @playwright/mcp (this downloads the package into npx cache)"
npx -y @playwright/mcp@latest --help >/dev/null 2>&1 || {
  echo "[bootstrap] WARNING: npx @playwright/mcp@latest --help failed — network issue?"
}

echo "[bootstrap] ensuring Chromium is installed for Playwright"
npx -y playwright install chromium >/dev/null 2>&1 || {
  echo "[bootstrap] WARNING: chromium install failed"
}

# ---- 4. Docker + Juice Shop ----
if command -v docker >/dev/null; then
  if docker ps -a --format '{{.Names}}' | grep -q '^juice-shop$'; then
    echo "[bootstrap] juice-shop container exists. Run scripts/start_juiceshop.sh to start it."
  else
    echo "[bootstrap] creating juice-shop container"
    docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop >/dev/null || \
      echo "[bootstrap] WARNING: docker run failed (is dockerd running?)"
  fi
else
  echo "[bootstrap] WARNING: docker not found — install docker to run Juice Shop"
fi

# ---- 5. Sanity checks ----
echo "[bootstrap] checking Burp MCP endpoint (will warn on failure)"
if ! curl -sf --max-time 2 "$(grep -E '^BURP_MCP_URL=' .env | cut -d= -f2)" >/dev/null 2>&1; then
  echo "[bootstrap] NOTE: Burp MCP not reachable yet. Start Burp Suite Pro with the MCP extension."
fi

# ---- 6. Finished ----
mkdir -p findings
echo ""
echo "[bootstrap] DONE."
echo "  next:"
echo "    1) edit .env with real API keys (OpenRouter or NVIDIA NIM)"
echo "    2) start Burp Suite Pro (MCP extension on :9876, REST on :1337)"
echo "    3) scripts/start_juiceshop.sh"
echo "    4) source .venv/bin/activate && langgraph dev"
