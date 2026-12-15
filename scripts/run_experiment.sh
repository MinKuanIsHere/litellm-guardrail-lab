#!/usr/bin/env bash
# 一鍵執行：乾淨環境 → 啟動 → 跑實驗 → 輸出結果
set -euo pipefail
cd "$(dirname "$0")/.."

[ -f .env ] || cp .env.example .env

echo "== 0. 離線規則自我測試"
python3 scripts/selftest_rules.py

echo "== 1. 清除舊環境（含 DB volume，確保每次從零開始）"
docker compose down -v --remove-orphans >/dev/null 2>&1 || true
rm -f results/*.csv results/*.json results/*.md

echo "== 2. 啟動 postgres / mock-llm / litellm"
docker compose up -d --wait postgres mock-llm litellm

echo "== 3. 記錄映像檔 digest"
docker compose images --format json > results/images.json 2>/dev/null || docker compose images > results/images.txt

echo "== 4. 執行實驗"
docker compose --profile eval run --rm evaluator

echo "== 5. 保存 gateway log 與 LiteLLM 版本"
docker compose logs litellm > results/litellm.log 2>&1 || true
docker compose exec -T litellm python -c 'import importlib.metadata as m;print(m.version("litellm"))' \
  > results/litellm_version.txt 2>/dev/null || true

echo "== 6. 產生 HTML 報告（英文 / 繁中）"
python3 scripts/make_report.py

echo "== 7. 發佈報告到 docs/（GitHub Pages）"
cp results/report.html results/report.zh-TW.html docs/

echo
echo "完成。請看 results/summary.md、results/report.html、results/report.zh-TW.html"
