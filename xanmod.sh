#!/usr/bin/env bash
set -euo pipefail

# 独立下载的脚本也需要此函数。参数为 命令:包名 或 @包名。
ensure_deps() {
  local spec cmd pkg pass
  local -A missing=()
  for pass in 1 2; do
    missing=()
    for spec in "$@"; do
      if [[ $spec == @* ]]; then
        pkg=${spec#@}
        [[ $(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null) == 'install ok installed' ]] && continue
      else
        cmd=${spec%%:*}
        pkg=${spec##*:}
        command -v "$cmd" >/dev/null 2>&1 && continue
      fi
      missing[$pkg]=1
    done
    (( ${#missing[@]} )) || return 0
    echo "缺少依赖包：${!missing[*]}" >&2
    if (( pass == 2 || EUID != 0 )) || ! command -v apt-get >/dev/null; then
      echo '请检查 root 权限、apt-get 和 PATH。' >&2
      return 1
    fi
    local -x DEBIAN_FRONTEND=noninteractive
    apt-get update </dev/null >&2 || return 1
    apt-get install -y --no-remove "${!missing[@]}" </dev/null >&2 || return 1
    hash -r
  done
}


# CPU 检测、版本选择、软件包配对及安装确认统一由 kernel-build 维护。
INSTALLER_URL="https://raw.githubusercontent.com/avsba001/kernel-build/main/install.sh"

main() {
  local tmpdir status

  ensure_deps curl @ca-certificates python3 dpkg uname:coreutils || return 1
  tmpdir="$(mktemp -d)" || return 1
  trap "rm -rf -- $(printf '%q' "$tmpdir")" EXIT

  echo "正在获取 ${INSTALLER_URL}…"
  if ! curl -fL --retry 5 --retry-delay 2 --retry-all-errors \
    --connect-timeout 15 --max-time 120 \
    -o "$tmpdir/install.sh" "$INSTALLER_URL"; then
    echo "下载 XanMod 安装器失败，已停止；未安装任何内核。" >&2
    return 1
  fi
  if [[ ! -s "$tmpdir/install.sh" ]] || ! bash -n "$tmpdir/install.sh"; then
    echo "XanMod 安装器为空或 Bash 语法检查失败，已停止。" >&2
    return 1
  fi

  # 使用独立 Bash，保留终端标准输入和上游的安装前人工确认。
  # 不使用 exec：子进程结束后仍需清理临时目录，并返回原始退出码。
  status=0
  bash "$tmpdir/install.sh" "$@" || status=$?
  return "$status"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
