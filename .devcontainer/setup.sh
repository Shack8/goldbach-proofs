#!/usr/bin/env bash
# Goldbach 研究台 —— Codespaces 一次性配置脚本（由 devcontainer postCreateCommand 自动执行）
# 手动用法（在 Codespace 终端里）：
#   bash ~/goldbach-proofs/.devcontainer/setup.sh
# 说明：只安装工具链与克隆仓库，不领取任何任务、不提交任何证明。
#
# 本脚本放在 fork (Shack8/goldbach-proofs) 的 .devcontainer/ 里，
# 但克隆的仓库是上游只读地址——claim/submit 必须以当前上游默认分支为基线，
# fork 仅用于承载这份 devcontainer 配置。
set -euo pipefail

REPO_URL="https://github.com/CGandGameEngineLearner/goldbach-proofs.git"   # 上游（只读 clone）
WORK="${HOME}/goldbach-work"
GIT_NAME="${GIT_NAME:-Shack8}"
GIT_EMAIL="${GIT_EMAIL:-90618863+Shack8@users.noreply.github.com}"

echo "== 0/5 git 身份（submit 前必须在任务分支上 commit）=="
git config --global user.name "${GIT_NAME}"
git config --global user.email "${GIT_EMAIL}"
git config --global init.defaultBranch main

echo "== 1/5 elan =="
if ! command -v elan >/dev/null 2>&1 && [ ! -x "${HOME}/.elan/bin/elan" ]; then
  curl -sSfL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh \
    | sh -s -- -y --default-toolchain none
fi
export PATH="${HOME}/.elan/bin:${PATH}"
grep -q '.elan/bin' "${HOME}/.bashrc" 2>/dev/null || \
  echo 'export PATH="$HOME/.elan/bin:$PATH"' >> "${HOME}/.bashrc"

echo "== 2/5 仓库（上游，约 50 MB）=="
if [ ! -d "${WORK}/.git" ]; then
  git clone "${REPO_URL}" "${WORK}"
fi
cd "${WORK}"
git log -1 --format='repo HEAD: %h %ad %s'

echo "== 3/5 gh 登录状态（claim/submit 需要同一个 GitHub 账号 + gist scope）=="
if ! gh auth status --hostname github.com >/dev/null 2>&1; then
  echo "  还没有登录，请运行： gh auth login --hostname github.com --web"
  echo "  （终端会给一个 8 位设备码，在你自己电脑的浏览器打开 https://github.com/login/device 输入）"
else
  gh auth status --hostname github.com | head -5
fi

echo "== 4/5 Lean 工具链 + Mathlib 缓存（约 5–6 GB，首次 10–30 分钟）=="
cd "${WORK}/lean"
# 绝不运行 lake update：依赖版本由 lake-manifest.json 锁定
lake env lean --version
lake exe cache get

echo "== 5/5 环境自检（工具链 + Mathlib 缓存 + 仓库基础模块）=="
# 注意：不要用 `lake build ResearchSupport` 作就绪门槛——该目标会连带编译上游
# ResearchSupport/GRHSource/**（生产已暂时关闭 GRH 核验，这批模块在 main 上已知编译失败）。
# 普通题目文件不 import GRHSource，因此这里只验证真正需要的三件事：
lake build ResearchSupport.Defs
probe="$(mktemp /tmp/goldbach-lean-probe-XXXXXX.lean)"
trap 'rm -f "${probe}"' EXIT
printf 'import Mathlib\nimport ResearchSupport.Defs\n\n#check Nat.add_comm\n' > "${probe}"
lake env lean "${probe}"
{
  echo "lean=$(lake env lean --version 2>&1 | head -1)"
  echo "mathlib_commit=fc4f59e577feb1a4956671bc04ac18aaaf8cd842"
  echo "mathlib_cache=ok"
  echo "research_support_defs=ok"
  echo "ready_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "${WORK}/.codespace-ready.txt"
echo
echo "就绪标记：${WORK}/.codespace-ready.txt"
cat "${WORK}/.codespace-ready.txt"
echo
echo "就绪。常用命令："
echo "  cd ${WORK}"
echo "  python tools/goldbach.py tasks --limit 20"
echo "  python tools/goldbach.py claim --candidates ID1 ID2"
echo "  # 有本地 Lean 时（Fast-Track）："
echo "  python tools/goldbach.py submit --model MODEL --harness claude-code"
echo "  # 无本地 Lean 时（源码提交 / 标准队列）："
echo "  python tools/goldbach.py submit --no-kproof --model MODEL --harness claude-code"
