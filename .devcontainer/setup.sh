#!/usr/bin/env bash
# Goldbach 研究台 —— Codespaces 一次性配置脚本
# 用法（在 Codespace 终端里直接粘贴运行）：
#   bash setup-goldbach.sh
# 说明：只安装工具链与克隆仓库，不领取任何任务、不提交任何证明。
set -euo pipefail

REPO_URL="https://github.com/CGandGameEngineLearner/goldbach-proofs.git"
WORK="${HOME}/goldbach-work"

echo "== 1/5 elan =="
if ! command -v elan >/dev/null 2>&1; then
  curl -sSfL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh \
    | sh -s -- -y --default-toolchain none
fi
export PATH="${HOME}/.elan/bin:${PATH}"
grep -q '.elan/bin' "${HOME}/.bashrc" 2>/dev/null || \
  echo 'export PATH="$HOME/.elan/bin:$PATH"' >> "${HOME}/.bashrc"

echo "== 2/5 仓库 =="
if [ ! -d "${WORK}/.git" ]; then
  git clone "${REPO_URL}" "${WORK}"
fi
cd "${WORK}"

echo "== 3/5 gh 登录状态 =="
if ! gh auth status --hostname github.com >/dev/null 2>&1; then
  echo "  还没有登录，请运行： gh auth login --hostname github.com --web"
  echo "  （终端会给一个 8 位设备码，在你自己电脑的浏览器打开 https://github.com/login/device 输入）"
else
  gh auth status --hostname github.com | head -5
fi

echo "== 4/5 Lean 工具链 + Mathlib 缓存（约 6 GB，首次 10–30 分钟）=="
cd "${WORK}/lean"
# 绝不运行 lake update：依赖版本由 lake-manifest.json 锁定
lake env lean --version
lake exe cache get

echo "== 5/5 编译基础库自检 =="
lake build ResearchSupport
echo
echo "就绪。常用命令："
echo "  cd ${WORK}"
echo "  python tools/goldbach.py tasks --limit 20"
echo "  python tools/goldbach.py claim --candidates ID1 ID2"
echo "  python tools/goldbach.py submit --model MODEL --harness claude-code"
