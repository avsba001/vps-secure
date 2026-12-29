#!/usr/bin/env bash
set -e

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


SSHD_CONFIG=/etc/ssh/sshd_config
DEBIAN_KEYRING=/usr/share/keyrings/debian-archive-keyring.gpg
APT_SOURCES_DIR=/etc/apt/sources.list.d
APT_WORK=
TEMP_CONFIG=
ED_HOST_KEY=/etc/ssh/ssh_host_ed25519_key
HYBRID_HOST_KEY=/etc/ssh/ssh_host_mldsa44_ed25519_key
INCLUDE_LINE='Include /etc/ssh/sshd_config.d/*.conf'

# OpenSSH 9.2-compatible project policy, not the distribution's full default set.
CATEGORIES=(KexAlgorithms Ciphers MACs HostKeyAlgorithms PubkeyAcceptedAlgorithms)
declare -A LABEL=(
  [KexAlgorithms]='密钥交换' [Ciphers]='流量加密' [MACs]='完整性校验（MAC）'
  [HostKeyAlgorithms]='主机身份签名' [PubkeyAcceptedAlgorithms]='用户登录签名'
)
declare -A BASE=(
  [KexAlgorithms]=sntrup761x25519-sha512@openssh.com,curve25519-sha256
  [Ciphers]=chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
  [MACs]=hmac-sha2-512-etm@openssh.com
  [HostKeyAlgorithms]=ssh-ed25519 [PubkeyAcceptedAlgorithms]=ssh-ed25519
)
# Reviewed additions in stable releases. Order rows within each category by preference.
# Ciphers and MACs have no approved additions relative to 9.2 as of 10.6p2.
ALGORITHM_CATALOG=(
  'KexAlgorithms 9 9 mlkem768x25519-sha256'
  'HostKeyAlgorithms 10 7 ssh-mldsa87-p384'
  'PubkeyAcceptedAlgorithms 10 7 ssh-mldsa87-p384'
  'HostKeyAlgorithms 10 6 ssh-mldsa44-ed25519'
  'PubkeyAcceptedAlgorithms 10 6 ssh-mldsa44-ed25519'
)
SNTRUP_LEGACY=sntrup761x25519-sha512@openssh.com
SNTRUP_STANDARD=sntrup761x25519-sha512
HYBRID_SIG=ssh-mldsa44-ed25519
P384_SIG=ssh-mldsa87-p384
P384_HOST_KEY=/etc/ssh/ssh_host_mldsa87_p384_key
HYBRIDS=("$P384_SIG" "$HYBRID_SIG")
declare -A ACTIVE_KEYS=() BEFORE_KEYS=() CHOSEN_KEYS=()
BASELINE_OK=0
VERBOSE=0
SSHD_QUERY_FLAG=
declare -A CURRENT BEFORE CANDIDATES SELECTED
CURRENT_HOST_FILES=()

find_sshd () {
  SSHD=$(type -P sshd) && return 0
  if [[ -x /usr/sbin/sshd ]]; then
    SSHD=/usr/sbin/sshd
    return 0
  fi
  echo '无法检测：未找到 sshd，请先安装 OpenSSH 服务端。' >&2
  return 2
}

read_sshd_version () {
  local output version_re='(OpenSSH_([0-9]{1,4})\.([0-9]{1,4})(p[0-9]+)?)'
  output=$(LC_ALL=C "$SSHD" -V 2>&1) || true
  if [[ ! $output =~ $version_re ]]; then
    output=$(LC_ALL=C "$SSHD" -? 2>&1) || true
  fi
  if [[ ! $output =~ $version_re ]]; then
    echo '无法读取 OpenSSH 服务端版本，停止判断新增算法。' >&2
    return 2
  fi
  SSHD_RELEASE=${BASH_REMATCH[1]}
  SSHD_MAJOR=$((10#${BASH_REMATCH[2]}))
  SSHD_MINOR=$((10#${BASH_REMATCH[3]}))
  printf 'OpenSSH：%s\n' "${SSHD_RELEASE#OpenSSH_}"
}

version_at_least () {
  ((SSHD_MAJOR > $1 || (SSHD_MAJOR == $1 && SSHD_MINOR >= $2)))
}

query_mode () {
  local output
  if LC_ALL=C "$SSHD" -G -f /dev/null >/dev/null 2>&1; then
    SSHD_QUERY_FLAG=-G
  elif output=$(LC_ALL=C "$SSHD" -T -f /dev/null 2>&1); then
    SSHD_QUERY_FLAG=-T
  else
    printf '无法检测：sshd 基线检查失败。\n%s\n' "$output" >&2
    return 2
  fi
}

# Newer OpenSSH prints mixed-case keywords. Match only the keyword case-insensitively.
sshd_dump_has_value () {
  local keyword=${1,,} expected=$2 output=$3 name value
  while IFS=$' \t' read -r name value; do
    if [[ ${name,,} == "$keyword" && $value == "$expected" ]]; then return 0; fi
  done <<< "$output"
  return 1
}

validate_sshd_config () {
  local output
  if output=$(LC_ALL=C "$SSHD" -t -f "$1" 2>&1); then
    if [[ -n $output ]]; then printf '%s\n' "$output" >&2; fi
    return 0
  fi
  printf '%s\n' "$output" >&2
  if [[ $output == *'Missing privilege separation directory: /run/sshd'* ]]; then
    echo '缺少 SSH 运行目录。在 Debian 上可用 install -d -o root -g root -m 0755 /run/sshd 后重试；校验通过前不要重启 SSH。' >&2
  fi
  return 1
}

# Return 1 for a known rejected algorithm, 2 for an inconclusive diagnostic.
accepts_algorithms () {
  local category=$1 list=$2 output
  if output=$(LC_ALL=C "$SSHD" "$SSHD_QUERY_FLAG" -f /dev/null -o "$category=$list" 2>&1); then
    if sshd_dump_has_value "$category" "$list" "$output"; then
      return 0
    fi
    printf '无法确认 %s：sshd 接受参数，但未返回预期的算法列表。\n' "$category" >&2
    return 2
  fi
  case "$output" in
    *'Bad SSH2 '*|*'Bad key types '*|*'Bad key types,'*) return 1 ;;
  esac
  printf '无法确认 %s 的算法 %s：\n%s\n' "$category" "$list" "$output" >&2
  return 2
}

read_effective_config () {
  local config=$1 output name value category
  CURRENT=()
  CURRENT_HOST_FILES=()
  if ! output=$(LC_ALL=C "$SSHD" "$SSHD_QUERY_FLAG" -f "$config" 2>&1); then
    printf '无法读取 sshd 配置（%s）。\n%s\n' "$config" "$output" >&2
    if grep -qiE '(Unsupported option|Bad configuration option:)[[:blank:]]+GSSAPI' <<< "$output"; then
      echo '当前 sshd 不支持报错中的 GSSAPI 指令。若不使用 Kerberos，请备份并注释报错文件中的对应指令，再用 sshd -t 校验。请保留当前会话，不要在校验通过前重启 SSH。' >&2
    fi
    return 2
  fi
  while IFS=$' \t' read -r name value; do
    name=${name,,}
    case "$name" in
      allowtcpforwarding|permitopen|disableforwarding|gatewayports) CURRENT[$name]=$value ;;
    esac
    if [[ $name == hostkey ]]; then CURRENT_HOST_FILES+=("$value"); fi
    if [[ $name == pubkeyacceptedkeytypes ]]; then name=pubkeyacceptedalgorithms; fi
    for category in "${CATEGORIES[@]}"; do
      if [[ $name == "${category,,}" ]]; then CURRENT[$category]=$value; break; fi
    done
  done <<< "$output"
  for category in "${CATEGORIES[@]}"; do
    if [[ ! ${CURRENT[$category]:-} =~ ^[a-zA-Z0-9._@+-]+(,[a-zA-Z0-9._@+-]+)*$ ]]; then
      printf '无法读取有效算法：%s。\n' "$category" >&2
      return 2
    fi
  done
}

csv_has () { [[ ,$1, == *,"$2",* ]]; }

legacy_algorithm () {
  case "$1:$2" in
    KexAlgorithms:*-sha1|\
    Ciphers:*-cbc|Ciphers:arcfour*|Ciphers:blowfish-*|Ciphers:cast128-*|\
    MACs:hmac-sha1*|MACs:hmac-md5*|MACs:umac-64*|\
    HostKeyAlgorithms:ssh-rsa|HostKeyAlgorithms:ssh-rsa-cert-*|HostKeyAlgorithms:ssh-dss*|\
    PubkeyAcceptedAlgorithms:ssh-rsa|PubkeyAcceptedAlgorithms:ssh-rsa-cert-*|PubkeyAcceptedAlgorithms:ssh-dss*)
      return 0 ;;
    *) return 1 ;;
  esac
}

report_policy_changes () {
  local category alg legacy=0 excluded=0
  local algorithms=()
  for category in "${CATEGORIES[@]}"; do
    IFS=, read -r -a algorithms <<< "${CURRENT[$category]}"
    for alg in "${algorithms[@]}"; do
      if csv_has "${SELECTED[$category]}" "$alg"; then continue; fi
      if legacy_algorithm "$category" "$alg"; then
        legacy=$((legacy + 1))
      else
        excluded=$((excluded + 1))
      fi
      if ((VERBOSE)); then printf '%s：移除 %s\n' "${LABEL[$category]}" "$alg"; fi
    done
  done
  printf '安全策略：仅 SSH 2；拟移除旧算法 %d 项、其余非白名单项 %d 项。\n' "$legacy" "$excluded"
  if [[ ${CURRENT[PubkeyAcceptedAlgorithms]} != "${SELECTED[PubkeyAcceptedAlgorithms]}" ]]; then
    echo '公钥登录算法将变更，请确认现有登录密钥兼容。'
  fi
}

host_key_type () {
  local result
  [[ -f $1 && -s $1 ]] || return 1
  result=$(LC_ALL=C ssh-keygen -y -P '' -f "$1" 2>/dev/null) || return 1
  [[ ${result%% *} == "$2" ]]
}

report_capabilities () {
  local category row major minor alg status key
  CANDIDATES=()
  ACTIVE_KEYS=()
  BASELINE_OK=0
  read_sshd_version && query_mode && read_effective_config "$SSHD_CONFIG" || return 2
  if ((VERBOSE)); then
    printf '项目兼容基线：OpenSSH 9.2\n'
    for category in "${CATEGORIES[@]}"; do
      printf '%s：当前配置允许 %s\n' "${LABEL[$category]}" "${CURRENT[$category]}"
    done
  fi
  if accepts_algorithms KexAlgorithms "$SNTRUP_LEGACY"; then
    BASELINE_OK=1
    if ((VERBOSE)); then printf '9.2 基线后量子算法：支持 %s\n' "$SNTRUP_LEGACY"; fi
  else
    status=$?
    [[ $status == 1 ]] || return 2
    if ((VERBOSE)); then printf '本机不支持 9.2 基线的 %s。\n' "$SNTRUP_LEGACY"; fi
  fi
  if ((BASELINE_OK)); then
    for category in "${CATEGORIES[@]}"; do
      if accepts_algorithms "$category" "${BASE[$category]}"; then continue; fi
      # Capability reporting is read-only; the write path still verifies every selected list.
      printf '注意：本机未确认完整支持 %s 的原脚本基线列表。\n' "${LABEL[$category]}" >&2
    done
  fi
  for row in "${ALGORITHM_CATALOG[@]}"; do
    read -r category major minor alg <<< "$row"
    version_at_least "$major" "$minor" || continue
    status=0
    accepts_algorithms "$category" "$alg" || status=$?
    if [[ $status == 2 ]]; then return 2; fi
    if [[ $status == 1 ]]; then
      if ((VERBOSE)); then printf '%s：本机未接受 %s（上游 %s.%s 起）。\n' "${LABEL[$category]}" "$alg" "$major" "$minor"; fi
      continue
    fi
    CANDIDATES[$category]="${CANDIDATES[$category]:+${CANDIDATES[$category]},}$alg"
    if ((VERBOSE)); then printf '%s：本机支持 9.2 后新增的 %s（上游 %s.%s 起）。\n' "${LABEL[$category]}" "$alg" "$major" "$minor"; fi
  done
  if ((VERBOSE)) && version_at_least 9 9 && accepts_algorithms KexAlgorithms "$SNTRUP_STANDARD"; then
    printf 'SNTRUP 标准名称 %s 可用，属于同一算法的兼容名称。\n' "$SNTRUP_STANDARD"
  fi
  for alg in "${HYBRIDS[@]}"; do
    csv_has "${CURRENT[HostKeyAlgorithms]}" "$alg" || continue
    for key in "${CURRENT_HOST_FILES[@]}"; do
      if host_key_type "$key" "$alg"; then ACTIVE_KEYS[$alg]=$key; break; fi
    done
    if ((VERBOSE)); then
      echo "$alg 主机密钥：${ACTIVE_KEYS[$alg]:-未确认有可用密钥}"
    fi
  done
  report_pq_summary
}

report_pq_summary () {
  local method= state
  if csv_has "${CURRENT[KexAlgorithms]}" mlkem768x25519-sha256; then method='ML-KEM'; fi
  if csv_has "${CURRENT[KexAlgorithms]}" "$SNTRUP_LEGACY" ||
     csv_has "${CURRENT[KexAlgorithms]}" "$SNTRUP_STANDARD"; then
    method="${method:+$method / }SNTRUP"
  fi
  if [[ -n $method ]]; then
    state="已启用 $method"
  elif ((BASELINE_OK)) || [[ -n ${CANDIDATES[KexAlgorithms]:-} ]]; then
    state='支持，未启用'
  else
    state='不支持'
  fi
  printf '后量子密钥交换：%s\n' "$state"
  local alg host user
  for alg in "${HYBRIDS[@]}"; do
    host=未启用 user=未启用
    if [[ -n ${ACTIVE_KEYS[$alg]:-} ]]; then host=已配置; fi
    if csv_has "${CURRENT[PubkeyAcceptedAlgorithms]}" "$alg"; then user=已允许; fi
    if [[ $host == 已配置 || $user == 已允许 ]]; then echo "$alg：主机 $host，登录 $user"; fi
  done
}

has_configured_pq_kex () {
  local alg
  for alg in mlkem768x25519-sha256 "$SNTRUP_STANDARD" "$SNTRUP_LEGACY"; do
    if csv_has "${CURRENT[KexAlgorithms]}" "$alg"; then return 0; fi
  done
  return 1
}

cleanup_work_files () {
  if [[ -n ${TEMP_CONFIG:-} ]]; then rm -f -- "$TEMP_CONFIG"; fi
  if [[ -n ${APT_WORK:-} ]]; then rm -rf -- "$APT_WORK"; fi
}

apt_sshd_managed () {
  local owners binary system_binary
  local ID= VERSION_CODENAME=
  [[ -r /etc/os-release ]] || return 1
  . /etc/os-release
  [[ $ID == debian && $VERSION_CODENAME =~ ^[a-z][a-z0-9]+$ ]] || return 1
  command -v apt-cache >/dev/null && command -v apt-get >/dev/null && command -v dpkg >/dev/null || return 1
  binary=$(readlink -f -- "$SSHD") || return 1
  system_binary=$(readlink -f -- /usr/sbin/sshd) || return 1
  [[ $binary == "$system_binary" ]] || return 1
  owners=$(LC_ALL=C dpkg -S /usr/sbin/sshd 2>/dev/null) || return 1
  [[ $owners == 'openssh-server: /usr/sbin/sshd' || $owners == openssh-server:*': /usr/sbin/sshd' ]] || return 1
  DEBIAN_SUITE=$VERSION_CODENAME
}

report_upstream () {
  local page line heading
  local version_re='([0-9]+\.[0-9]+p[0-9]+)[[:space:]]*\([0-9]{4}-[0-9]{2}-[0-9]{2}\)'
  UPSTREAM_RELEASE=
  if command -v curl >/dev/null &&
     page=$(curl --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 5 --max-time 14 \
       --max-filesize 4000000 https://www.openssh.com/releasenotes.html 2>/dev/null); then
    while IFS= read -r line; do
      [[ $line == *'<h3'* && $line == *OpenSSH* ]] || continue
      heading=$(sed 's/<[^>]*>//g' <<< "$line")
      if [[ $heading =~ $version_re ]]; then UPSTREAM_RELEASE=${BASH_REMATCH[1]}; break; fi
    done <<< "$page"
  fi
  printf '上游最新稳定版：%s\n' "${UPSTREAM_RELEASE:-未能确认}"
}

write_backports_source () {
  printf 'Types: deb\nURIs: https://deb.debian.org/debian\nSuites: %s-backports\nComponents: main\nSigned-By: %s\n' \
    "$DEBIAN_SUITE" "$DEBIAN_KEYRING"
}

make_apt_workspace () {
  local arch
  arch=$(dpkg --print-architecture) || return 1
  [[ $arch =~ ^[a-z0-9][a-z0-9-]*$ && -r $DEBIAN_KEYRING ]] || return 1
  APT_WORK=$(mktemp -d /tmp/vps-secure-apt.XXXXXXXX) || return 1
  # _apt must be able to traverse this directory; it contains public repository metadata only.
  chmod 0755 "$APT_WORK" && mkdir "$APT_WORK/lists" || return 1
  cat > "$APT_WORK/official.sources" <<EOF || return 1
Types: deb
URIs: https://deb.debian.org/debian
Suites: $DEBIAN_SUITE $DEBIAN_SUITE-updates
Components: main
Architectures: $arch
Signed-By: $DEBIAN_KEYRING

Types: deb
URIs: https://deb.debian.org/debian-security
Suites: $DEBIAN_SUITE-security
Components: main
Architectures: $arch
Signed-By: $DEBIAN_KEYRING

EOF
  write_backports_source >> "$APT_WORK/official.sources" || return 1
  printf 'Architectures: %s\n' "$arch" >> "$APT_WORK/official.sources" || return 1
  # Isolate apt.conf.d hooks and list/cache writes, while retaining installed dpkg status and APT preferences.
  cat > "$APT_WORK/apt.conf" <<EOF
Dir::Etc::Parts "-";
Dir::Etc::main "-";
Dir::Etc::sourcelist "$APT_WORK/official.sources";
Dir::Etc::sourceparts "-";
Dir::State::lists "$APT_WORK/lists";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
Acquire::Languages "none";
Acquire::Retries "0";
Acquire::http::Timeout "12";
Acquire::https::Timeout "12";
APT::Update::Error-Mode "any";
EOF
}

apt_official () { LC_ALL=C APT_CONFIG="$APT_WORK/apt.conf" "$@"; }

# Keep the machine's install hooks and policy, but restrict package sources to the audited view.
apt_transaction () {
  LC_ALL=C apt-get \
    -o "Dir::Etc::sourcelist=$APT_WORK/official.sources" -o Dir::Etc::sourceparts=- \
    -o "Dir::State::lists=$APT_WORK/lists" -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= \
    -o APT::Get::AllowUnauthenticated=false -o APT::Get::allow-downgrades=false \
    -o APT::Get::allow-change-held-packages=false "$@"
}

refresh_official_indexes () {
  local details
  if ! details=$(apt_official apt-get update 2>&1); then
    echo '未能确认 Debian 官方最新包：索引下载或验签失败。' >&2
    if ((VERBOSE)); then printf '%s\n' "$details" >&2; fi
    return 1
  fi
}

select_official_version () {
  local rows package version origin repo suite repo_re
  repo_re='^https://deb\.debian\.org/(debian|debian-security)[[:space:]]+([a-z0-9-]+)/main[[:space:]]'
  APT_VERSION=
  APT_SUITE=
  rows=$(apt_official apt-cache madison openssh-server) || return 1
  while IFS='|' read -r package version origin; do
    [[ ${package//[[:space:]]/} == openssh-server ]] || continue
    origin=${origin#"${origin%%[![:space:]]*}"}
    [[ $origin =~ $repo_re ]] || continue
    repo=${BASH_REMATCH[1]}
    suite=${BASH_REMATCH[2]}
    case "$repo:$suite" in
      "debian:$DEBIAN_SUITE"|"debian:$DEBIAN_SUITE-updates"|"debian-security:$DEBIAN_SUITE-security"|"debian:$DEBIAN_SUITE-backports") ;;
      *) continue ;;
    esac
    version=${version//[[:space:]]/}
    [[ $version =~ ^[0-9][0-9A-Za-z.+:~_-]*$ ]] || continue
    if [[ -z $APT_VERSION ]] || dpkg --compare-versions "$version" gt "$APT_VERSION" ||
       [[ $version == "$APT_VERSION" && $APT_SUITE == "$DEBIAN_SUITE-backports" && $suite != "$APT_SUITE" ]]; then
      APT_VERSION=$version
      APT_SUITE=$suite
    fi
  done <<< "$rows"
  [[ -n $APT_VERSION && -n $APT_SUITE ]]
}

read_backports_state () {
  local targets target
  # Ask APT's parser, including deb822 Enabled: no and architecture filtering, even if local lists are missing.
  if ! targets=$(LC_ALL=C apt-get indextargets --no-release-info --format '$(URI)' 'Created-By: Packages' 2>/dev/null); then
    APT_BACKPORTS=unknown
    return 1
  fi
  APT_BACKPORTS=disabled
  local arch
  arch=$(dpkg --print-architecture) || { APT_BACKPORTS=unknown; return 1; }
  while IFS= read -r target; do
    if [[ $target == */dists/"$DEBIAN_SUITE-backports"/main/binary-"$arch"/Packages ]]; then
      APT_BACKPORTS=enabled
      break
    fi
  done <<< "$targets"
}

check_apt_upgrade () {
  local installed upstream_package package_re='([0-9]+\.[0-9]+p[0-9]+)'
  if ! apt_sshd_managed; then
    echo '未识别为 Debian 的 APT 管理版 sshd；不提供自动升级。'
    return 1
  fi
  if ! installed=$(dpkg-query -W -f='${Version}' openssh-server 2>/dev/null) || [[ -z $installed ]]; then
    echo '无法读取已安装的 openssh-server 包版本。' >&2
    return 1
  fi
  if ((VERBOSE)); then printf '正在验签并读取 Debian %s 官方索引…\n' "$DEBIAN_SUITE"; fi
  if ! make_apt_workspace || ! refresh_official_indexes || ! select_official_version; then
    echo '本次不提供自动升级；不能据此判断已是最新。' >&2
    return 1
  fi
  printf 'Debian 官方包：%s → %s（%s）\n' "$installed" "$APT_VERSION" "$APT_SUITE"
  if [[ -n $UPSTREAM_RELEASE && $APT_VERSION =~ $package_re ]]; then
    upstream_package=${BASH_REMATCH[1]}
    if dpkg --compare-versions "$UPSTREAM_RELEASE" gt "$upstream_package"; then
      echo 'Debian 官方包尚未跟到上游版本；可能已回补部分安全修复。'
    fi
  fi
  if ! dpkg --compare-versions "$APT_VERSION" gt "$installed"; then
    echo '未发现比已装包更新的 Debian 官方版本。'
    return 1
  fi
  printf '建议通过 Debian 官方 APT 将 OpenSSH 升级到 %s。\n' "$APT_VERSION"
  APT_BACKPORTS=enabled
  if [[ $APT_SUITE == "$DEBIAN_SUITE-backports" ]]; then
    if ! read_backports_state; then
      echo '有官方新版，但无法核对本机 Backports 配置；不自动启用。' >&2
      return 1
    fi
    if [[ $APT_BACKPORTS == disabled ]]; then echo "本机未启用 $APT_SUITE。"; fi
  fi
}

confirm_yes () {
  local reply
  if ! read -r -p "$1 [y/N]: " reply; then return 1; fi
  [[ $reply == [yY] || $reply == [yY][eE][sS] ]]
}

enable_official_backports () {
  local path="$APT_SOURCES_DIR/vps-secure-$DEBIAN_SUITE-backports.sources"
  if ! (umask 022; set -o noclobber; write_backports_source > "$path"); then
    printf '无法添加官方源或文件已存在：%s；未覆盖。\n' "$path" >&2
    return 1
  fi
  printf '已启用 %s；取消安装也会保留该源。\n' "$APT_SUITE"
}

build_apt_upgrade_targets () {
  local rows package version origin
  APT_TARGETS=("openssh-server=$APT_VERSION" "openssh-client=$APT_VERSION" "openssh-sftp-server=$APT_VERSION")
  # Newer Debian packages split out openssh-common; older revisions have no such package.
  if ! rows=$(apt_official apt-cache madison openssh-common); then
    echo '无法检查配套的 openssh-common；不自动升级。' >&2
    return 1
  fi
  while IFS='|' read -r package version origin; do
    if [[ ${package//[[:space:]]/} == openssh-common &&
          ${version//[[:space:]]/} == "$APT_VERSION" && -n $origin ]]; then
      APT_TARGETS+=("openssh-common=$APT_VERSION")
      break
    fi
  done <<< "$rows"
}

simulate_apt_upgrade () {
  local holds package line
  if ! holds=$(LC_ALL=C apt-mark showhold 2>&1); then
    echo '无法检查软件包锁定状态。' >&2
    return 1
  fi
  if ! APT_PLAN=$(apt_transaction -s --no-remove install "${APT_TARGETS[@]}" 2>&1) ||
     [[ ! $APT_PLAN =~ (^|$'\n')Inst[[:blank:]]+openssh-server([[:blank:]]|:) ||
        $APT_PLAN =~ (^|$'\n')Remv[[:blank:]] || $APT_PLAN == *'will be DOWNGRADED'* ||
        $APT_PLAN == *'held packages will be changed'* ]]; then
    echo 'APT 模拟未确认可安全升级；未安装任何软件包。' >&2
    if ((VERBOSE)); then printf '%s\n' "$APT_PLAN" >&2; else echo '可加 --verbose 查看 APT 详情。' >&2; fi
    return 1
  fi
  while read -r line package _; do
    [[ $line == Inst ]] || continue
    if grep -Fxq -- "$package" <<< "$holds" || grep -Fxq -- "${package%%:*}" <<< "$holds"; then
      printf 'APT 计划会修改已锁定的软件包 %s；不继续。\n' "$package" >&2
      return 1
    fi
  done <<< "$APT_PLAN"
}

apply_gssapi_cleanup () (
  local config backup staged prefix i committed=0
  local -a files=() backups=() candidates=() changed=()
  local -A created=()
  rollback_gssapi_cleanup () {
    local rc=$? i path
    trap '' HUP INT TERM
    if (( ! committed )); then
      for ((i=${#changed[@]}-1; i>=0; i--)); do
        local j=${changed[i]}
        [[ ! -e ${candidates[j]} ]] || continue
        if mv -fT -- "${backups[j]}" "${files[j]}"; then
          printf '已恢复：%s\n' "${files[j]}" >&2
        else
          printf '恢复失败：%s；请从 %s 手动恢复，勿重启 SSH。\n' "${files[j]}" "${backups[j]}" >&2
        fi
      done
    fi
    for path in "${!created[@]}"; do rm -f -- "$path" || :; done
    exit "$rc"
  }
  trap rollback_gssapi_cleanup EXIT
  trap 'exit 2' HUP INT TERM
  for config in "${!cleanup[@]}"; do
    [[ -f $config && ! -L $config ]] || exit 2
    # Hidden siblings stay out of typical Include globs and allow atomic replacement.
    prefix="${config%/*}/.${config##*/}"
    backup=$(mktemp -- "$prefix.before-gssapi-cleanup.XXXXXXXX") || exit 2
    cp --preserve=all -- "$config" "$backup" || exit 2
    printf 'GSSAPI 清理备份：%s\n' "$backup"
    # Recheck the exact lines the user reviewed before staging any edits.
    [[ $(LC_ALL=C grep -inE -- "$gssapi_re" "$backup") == "${cleanup[$config]}" ]] || exit 2
    staged=$(mktemp -- "$prefix.gssapi-stage.XXXXXXXX") || exit 2
    created["$staged"]=1
    cp --preserve=all -- "$backup" "$staged" &&
      LC_ALL=C sed -E "/$disabled_re/I s/^/# /" -- "$backup" > "$staged" || exit 2
    files+=("$config") backups+=("$backup") candidates+=("$staged")
  done
  for i in "${!files[@]}"; do
    [[ ! -L ${files[i]} ]] && cmp -s -- "${files[i]}" "${backups[i]}" || exit 2
    changed+=("$i")
    mv -fT -- "${candidates[i]}" "${files[i]}" || exit 2
  done
  validate_sshd_config "$SSHD_CONFIG" && check_apt_gssapi_transition verify || exit 2
  committed=1
)

check_apt_gssapi_transition () {
  local action=${1:-verify} trace line config matches status manual=0
  local -A cleanup=()
  local included_re='^debug2: .* line [0-9]+: including (/.+)$'
  local gssapi_re='^[[:blank:]]*GSSAPI[[:alnum:]]*([[:space:]=]|$)'
  local disabled_re='^[[:blank:]]*GSSAPI(Authentication|KeyExchange)([[:blank:]]*=[[:blank:]]*|[[:blank:]]+)no([[:blank:]]+#.*|[[:space:]]*)$'
  local -A files=(["$SSHD_CONFIG"]=1)
  # Debian's standard server dropped GSSAPI; ~ also covers the backport revision.
  if ! dpkg --compare-versions "$APT_VERSION" ge '1:10.4p1-5~'; then return 0; fi
  if ! trace=$(LC_ALL=C "$SSHD" -ddd "$SSHD_QUERY_FLAG" -f "$SSHD_CONFIG" 2>&1); then
    echo '无法确认当前 SSH 主配置及 Include 文件；未升级。' >&2
    if ((VERBOSE)); then printf '%s\n' "$trace" >&2; fi
    return 1
  fi
  while IFS= read -r line; do
    # OpenSSH writes CRLF on stderr, even on Linux.
    line=${line%$'\r'}
    if [[ $line =~ $included_re ]]; then files["${BASH_REMATCH[1]}"]=1; fi
  done <<< "$trace"
  for config in "${!files[@]}"; do
    if matches=$(LC_ALL=C grep -inE -- "$gssapi_re" "$config"); then
      printf '新版 OpenSSH 不支持以下 GSSAPI 配置：%s\n%s\n' "$config" "$matches" >&2
      cleanup["$config"]=$matches
      if [[ -L $config || ! -f $config ]] ||
         LC_ALL=C grep -qivE -- "^[0-9]+:${disabled_re#^}" <<< "$matches"; then
        manual=1
      fi
    else
      status=$?
      if ((status != 1)); then printf '无法检查 %s；未升级。\n' "$config" >&2; return 1; fi
    fi
  done
  if (( ${#cleanup[@]} == 0 )); then return 0; fi
  if ((manual)) || [[ $action != offer ]]; then
    echo '未升级。仅明确设为 no 的 GSSAPIAuthentication 和 GSSAPIKeyExchange 可自动清理；其他情况请先检查配置及 Kerberos 登录依赖。' >&2
    return 1
  fi
  confirm_yes '是否备份并注释上述已禁用的 GSSAPI 指令？此步骤不重启 SSH' || {
    echo '已跳过 GSSAPI 清理和升级。'; return 1;
  }
  if ! apply_gssapi_cleanup; then
    echo 'GSSAPI 清理未完成；已停止升级和加固。请检查以上备份或恢复提示。' >&2
    return 2
  fi
  echo 'GSSAPI 清理完成，SSH 配置校验通过；未重启 SSH。即使跳过升级，已确认的清理仍保留。'
}

offer_apt_upgrade () {
  local previous_version=$APT_VERSION previous_suite=$APT_SUITE reviewed_plan
  check_apt_gssapi_transition offer || return "$?"
  if [[ $APT_BACKPORTS == disabled ]]; then
    confirm_yes "是否启用官方 $APT_SUITE 并模拟升级？" || { echo '已跳过启用源和升级。'; return 1; }
    enable_official_backports && refresh_official_indexes && select_official_version || return 1
    if [[ $APT_VERSION != "$previous_version" || $APT_SUITE != "$previous_suite" ]]; then
      echo '官方候选在刷新后发生变化，请重新运行脚本确认。' >&2
      return 1
    fi
  fi
  build_apt_upgrade_targets && simulate_apt_upgrade || return 1
  if ((VERBOSE)); then
    printf 'APT 升级计划：\n%s\n' "$APT_PLAN"
  else
    printf '%s\n' "$APT_PLAN" | awk '/^Inst / {printf "%s%s", sep, $2; sep=", "} END {if (sep) print ""}' | sed 's/^/涉及软件包：/'
  fi
  reviewed_plan=$APT_PLAN
  echo '升级可能重启 SSH；请保留当前会话，并准备 VPS 控制台。'
  confirm_yes "是否自动升级 OpenSSH 到 $APT_VERSION？" || { echo '已跳过安装。'; return 1; }
  if ! validate_sshd_config "$SSHD_CONFIG"; then
    echo '现有 SSH 配置校验失败，未升级。' >&2
    return 1
  fi
  check_apt_gssapi_transition || return 1
  if ! simulate_apt_upgrade || [[ $APT_PLAN != "$reviewed_plan" ]]; then
    echo 'APT 安装计划已变化，未安装。' >&2
    return 1
  fi
  # Use the same targets and signed repository view that were simulated above.
  if ! apt_transaction --assume-yes --no-remove install "${APT_TARGETS[@]}"; then
    echo 'OpenSSH 升级未完成。请检查软件包和 SSH 服务状态；本次不写入配置。' >&2
    return 2
  fi
  echo '升级完成，正在重新检测 SSH。'
}

remember_config () {
  local category
  BEFORE=()
  for category in "${CATEGORIES[@]}"; do BEFORE[$category]=${CURRENT[$category]}; done
  BEFORE_KEYS=()
  for category in "${HYBRIDS[@]}"; do BEFORE_KEYS[$category]=${ACTIVE_KEYS[$category]:-}; done
  ED_EFFECTIVE_KEY=$ED_HOST_KEY
  local key
  for key in "${CURRENT_HOST_FILES[@]}"; do
    if host_key_type "$key" ssh-ed25519; then ED_EFFECTIVE_KEY=$key; break; fi
  done
}

prepend_algorithms () {
  local additions=$1 existing=$2 alg combined=
  local items=()
  IFS=, read -r -a items <<< "${additions:+$additions,}$existing"
  for alg in "${items[@]}"; do
    if ! csv_has "$combined" "$alg"; then combined+="${combined:+,}$alg"; fi
  done
  printf '%s' "$combined"
}

select_signature_policy () {
  local category=$1 choice default=1 alg enabled= i
  local previous=${BEFORE[$category]} ed=${BASE[$category]}
  local -A visible=()
  local policies=('' "$ed" "$HYBRID_SIG,$ed" "$HYBRID_SIG" "$P384_SIG,$ed" "$P384_SIG"
                  "$P384_SIG,$HYBRID_SIG" "$P384_SIG,$HYBRID_SIG,$ed")
  local labels=('' '仅 Ed25519' 'ML-DSA/Ed25519 + Ed25519（允许回退）'
    '仅 ML-DSA/Ed25519（禁止回退）' 'ML-DSA-87/P-384 + Ed25519（允许回退）'
    '仅 ML-DSA-87/P-384（禁止回退）' '两种混合签名（允许 44 和 87，禁止普通 Ed25519）'
    '两种混合签名 + Ed25519（允许回退）')
  for alg in "${HYBRIDS[@]}"; do
    if csv_has "$previous" "$alg"; then
      if ! csv_has "${CANDIDATES[$category]:-}" "$alg"; then
        echo "${LABEL[$category]}：无法验证 $alg 支持，停止以防降级。" >&2
        return 2
      fi
      # Ignore unused default host algorithms only when Ed25519 is already allowed.
      if [[ $category == HostKeyAlgorithms && -z ${BEFORE_KEYS[$alg]:-} ]] && csv_has "$previous" "$ed"; then
        continue
      fi
      enabled="${enabled:+$enabled,}$alg"
    fi
  done
  if csv_has "$previous" "$ed"; then enabled="${enabled:+$enabled,}$ed"; fi
  if [[ -z ${CANDIDATES[$category]:-} ]]; then SELECTED[$category]=$ed; return 0; fi
  echo "${LABEL[$category]}（$category）"
  for i in 1 2 3 4 5 6 7; do
    for alg in "${HYBRIDS[@]}"; do
      if csv_has "${policies[i]}" "$alg" && ! csv_has "${CANDIDATES[$category]}" "$alg"; then
        continue 2
      fi
    done
    visible[$i]=1
    if [[ ${policies[i]} == "$enabled" ]]; then default=$i; fi
    echo "  $i) ${labels[i]}"
  done
  ask_value choice '请选择签名策略' "$default" || return 2
  if [[ ! $choice =~ ^[1-7]$ || -z ${visible[$choice]:-} ]]; then
    echo '签名策略无效或不受支持，已取消。' >&2
    return 2
  fi
  if [[ $choice != "$default" && ( $default == [356] || $choice == [356] ) ]]; then
    if [[ $category == HostKeyAlgorithms ]]; then
      echo '请确认客户端支持所选主机签名，并核对指纹。'
    else
      echo '请先部署并测试所选用户公钥，其他类型的公钥将无法登录。'
    fi
    confirm_yes "确认将${LABEL[$category]}从「${labels[default]}」改为「${labels[choice]}」？" || return 2
  fi
  SELECTED[$category]=${policies[choice]}
}

prepare_algorithms () {
  local category alg proposed accepted status add_new prompt
  local new_items=() selected_items=()
  SELECTED=()
  CHOSEN_KEYS=()
  if ! version_at_least 9 2 || (( ! BASELINE_OK )); then
    echo '当前无法使用 OpenSSH 9.2 的项目基线，不写入加固配置。' >&2
    return 2
  fi
  for category in "${CATEGORIES[@]}"; do
    status=0
    if [[ $category == HostKeyAlgorithms || $category == PubkeyAcceptedAlgorithms ]]; then
      select_signature_policy "$category" || return 2
    else
      add_new=0
      accepted=
      proposed=
      IFS=, read -r -a new_items <<< "${CANDIDATES[$category]:-}"
      for alg in "${new_items[@]}"; do
        if csv_has "${BEFORE[$category]}" "$alg"; then
          accepted+="${accepted:+,}$alg"
        else
          proposed+="${proposed:+,}$alg"
        fi
      done
      if [[ -n $proposed ]]; then
        prompt="${LABEL[$category]}：是否优先启用 $proposed？"
        if confirm_yes "$prompt"; then
          accepted=$(prepend_algorithms "$proposed" "$accepted")
          add_new=1
        fi
      fi
      SELECTED[$category]=$(prepend_algorithms "$accepted" "${BASE[$category]}")
      if [[ $category == KexAlgorithms ]] && version_at_least 9 9 &&
          accepts_algorithms KexAlgorithms "$SNTRUP_STANDARD"; then
        # Keep already enabled alias, or add the alias when the user accepted a new KEX.
        if csv_has "${BEFORE[$category]}" "$SNTRUP_STANDARD" || ((add_new)); then
          SELECTED[$category]=${SELECTED[$category]/$SNTRUP_LEGACY/$SNTRUP_STANDARD,$SNTRUP_LEGACY}
        fi
      fi
    fi
    IFS=, read -r -a selected_items <<< "${SELECTED[$category]}"
    for alg in "${selected_items[@]}"; do
      if legacy_algorithm "$category" "$alg"; then
        printf '安全策略拒绝旧算法：%s（%s）。\n' "$alg" "${LABEL[$category]}" >&2
        return 2
      fi
    done
    accepts_algorithms "$category" "${SELECTED[$category]}" || status=$?
    if ((status)); then
      printf '%s：选定的算法列表无法通过校验，本次不写入配置。\n' "${LABEL[$category]}" >&2
      return 2
    fi
    if ((VERBOSE)); then printf '%s：拟使用 %s\n' "${LABEL[$category]}" "${SELECTED[$category]}"; fi
  done
  local fallback
  for alg in "${HYBRIDS[@]}"; do
    csv_has "${SELECTED[HostKeyAlgorithms]}" "$alg" || continue
    fallback=$HYBRID_HOST_KEY
    if [[ $alg == "$P384_SIG" ]]; then fallback=$P384_HOST_KEY; fi
    CHOSEN_KEYS[$alg]=${BEFORE_KEYS[$alg]:-${ACTIVE_KEYS[$alg]:-$fallback}}
  done
}

ask_value () {
  local var=$1 prompt=$2 fallback=$3 reply
  read -r -p "$prompt [$fallback]: " reply || return 1
  printf -v "$var" '%s' "${reply:-$fallback}"
}

ask_yes_no () {
  ask_value "$1" "$2（yes/no）" "$3" || return 1
  if [[ ${!1} != yes && ${!1} != no ]]; then
    echo '请输入 yes 或 no，配置未写入。' >&2
    return 1
  fi
}

sshd_supports_gssapi_option () {
  local option=$1 output
  # Unsupported directives may only warn and return zero; require the effective value.
  output=$(LC_ALL=C "$SSHD" "$SSHD_QUERY_FLAG" -f /dev/null -o "$option=yes" 2>&1) || return 1
  sshd_dump_has_value "$option" yes "$output"
}

# PermitOpen only matches literal destinations. Never pass CIDR or raw input to sshd.
expand_forward_targets () {
  if [[ $1 == 127.0.0.1 ]]; then printf '127.0.0.1:*\n'; return; fi
  ensure_deps python3 || return 1
  python3 -I -S - "$1" <<'PY'
import ipaddress
import sys

targets = {}
for item in sys.argv[1].replace("，", ",").split(","):
    item = item.strip()
    try:
        if "%" in item or ("/" in item and not item.split("/", 1)[1].isdigit()):
            raise ValueError
        network = ipaddress.ip_network(item, strict=True)
    except ValueError:
        sys.exit("请输入有效的 IP 或 CIDR 网络地址，例如 192.168.1.0/24。")
    if network.num_addresses > 1024:
        sys.exit("单个网段过大，请使用 IPv4 /22 或 IPv6 /118 及更小的地址范围。")
    for address in network:
        targets[address] = None
        if len(targets) > 1024:
            sys.exit("去重后最多允许 1024 个目标地址，请缩小范围。")
print(" ".join(f"[{ip}]:*" if ip.version == 6 else f"{ip}:*" for ip in targets))
PY
}

collect_tcp_forwarding () {
  local enable_gateway
  FORWARD_TARGETS=
  GATEWAY_PORTS=no
  PERMIT_OPEN=
  echo 'SSH TCP 转发：1) no 禁用  2) local 仅本地转发（-L/-D，兼容 EdgeSSH）  3) yes 双向转发（-L/-D/-R）'
  ask_value ALLOW_TCP_FORWARD '请选择模式（数字或名称）' no || return 1
  case "$ALLOW_TCP_FORWARD" in
    1|no) ALLOW_TCP_FORWARD=no ;;
    2|local)
      ALLOW_TCP_FORWARD=local
      echo '允许访问的目标 IP 或 CIDR，所有端口。多个目标用逗号分隔，最多 1024 个地址。'
      echo 'EdgeSSH 需要 127.0.0.1。示例：127.0.0.1,192.168.1.0/24,::1'
      while :; do
        ask_value FORWARD_TARGETS '转发目标' 127.0.0.1 || return 1
        if PERMIT_OPEN=$(expand_forward_targets "$FORWARD_TARGETS") && [[ -n $PERMIT_OPEN ]]; then break; fi
        echo '请重新输入，或按 Ctrl+C 取消。' >&2
      done
      ;;
    3|yes)
      ALLOW_TCP_FORWARD=yes
      ask_yes_no enable_gateway '允许远程转发监听非环回地址' no || return 1
      if [[ $enable_gateway == yes ]]; then GATEWAY_PORTS=clientspecified; fi
      ;;
    *) echo '请输入 no、local、yes 或对应数字，配置未写入。' >&2; return 1 ;;
  esac
}

collect_hardening_settings () {
  ask_value SSH_PORT 'SSH 监听端口' 22222 || return 1
  if [[ ! $SSH_PORT =~ ^[0-9]{1,5}$ ]] || ((10#$SSH_PORT < 1 || 10#$SSH_PORT > 65535)); then
    echo '端口必须为 1–65535。' >&2; return 1
  fi
  SSH_PORT=$((10#$SSH_PORT))
  echo 'Root 登录：1) 禁用  2) 仅密钥  3) 密码和密钥（同时打开密码登录）'
  ask_value ROOT_MODE '请选择' 2 || return 1
  case "$ROOT_MODE" in
    1) PERMIT_ROOT=no ;;
    2) PERMIT_ROOT=prohibit-password ;;
    3) PERMIT_ROOT=yes ;;
    *) echo '无效选择。' >&2; return 1 ;;
  esac
  ask_yes_no USER_PASS '允许普通用户密码登录' no || return 1
  if [[ $ROOT_MODE == 3 ]]; then USER_PASS=yes; fi
  GSSAPI=no
  if sshd_supports_gssapi_option GSSAPIAuthentication; then
    ask_yes_no GSSAPI '启用 GSSAPI（Kerberos）认证' no || return 1
  elif ((VERBOSE)); then
    echo '当前 sshd 不支持 GSSAPI 认证，已跳过。'
  fi
  ask_yes_no X11 '启用 X11 转发' no || return 1
  collect_tcp_forwarding || return 1
  ask_yes_no COMPRESS '启用 SSH 压缩' no || return 1
  ask_value MAX_TRIES '最大认证失败次数' 3 || return 1
  if [[ ! $MAX_TRIES =~ ^[0-9]{1,3}$ ]] || ((10#$MAX_TRIES < 1)); then
    echo '最大认证失败次数必须为 1–999。' >&2; return 1
  fi
  MAX_TRIES=$((10#$MAX_TRIES))
  ask_yes_no KEEPALIVE '启用应用层 KeepAlive' yes || return 1
}

ensure_host_key () {
  local path=$1 key_type=$2 wire_type=$3
  if [[ ! $path =~ ^/[a-zA-Z0-9._/-]+$ ]]; then
    echo '主机密钥路径含不受支持的字符，未更改配置。' >&2
    return 1
  fi
  if [[ -e $path || -L $path ]]; then
    if ! host_key_type "$path" "$wire_type"; then
      printf '无法读取或类型不匹配：%s，不覆盖现有文件。\n' "$path" >&2
      return 1
    fi
    return 0
  fi
  if [[ -e $path.pub || -L $path.pub ]]; then
    printf '只发现公钥 %s.pub，不自动覆盖。\n' "$path" >&2
    return 1
  fi
  (umask 077; ssh-keygen -q -t "$key_type" -f "$path" -N '') && host_key_type "$path" "$wire_type"
}

write_config_candidate () {
  local file=$1 category alive=0 gssapi_auth= gssapi_kex= hybrid= ed_line=
  local permit_open_line=
  if [[ $ALLOW_TCP_FORWARD == local ]]; then
    [[ -n ${PERMIT_OPEN:-} ]] || return 1
    permit_open_line="PermitOpen $PERMIT_OPEN"
  fi
  if [[ $KEEPALIVE == yes ]]; then alive=300; fi
  if sshd_supports_gssapi_option GSSAPIAuthentication; then
    gssapi_auth="GSSAPIAuthentication $GSSAPI"
  elif [[ $GSSAPI == yes ]]; then
    echo '无法确认当前 sshd 支持所选的 GSSAPI 认证；未写入配置。' >&2
    return 1
  fi
  if sshd_supports_gssapi_option GSSAPIKeyExchange; then gssapi_kex='GSSAPIKeyExchange no'; fi
  if csv_has "${SELECTED[HostKeyAlgorithms]}" ssh-ed25519; then ed_line="HostKey $ED_EFFECTIVE_KEY"; fi
  local alg
  for alg in "${HYBRIDS[@]}"; do
    [[ -n ${CHOSEN_KEYS[$alg]:-} ]] || continue
    hybrid+="HostKey ${CHOSEN_KEYS[$alg]}"$'\n'
  done
  cat > "$file" <<EOF || return 1
$INCLUDE_LINE

Port $SSH_PORT
PermitRootLogin $PERMIT_ROOT
PubkeyAuthentication yes
PasswordAuthentication $USER_PASS
UsePAM yes
KbdInteractiveAuthentication no

LoginGraceTime 30
MaxAuthTries $MAX_TRIES
MaxSessions 10
StrictModes yes
PermitEmptyPasswords no
ClientAliveInterval $alive
ClientAliveCountMax 2

AllowAgentForwarding no
AllowTcpForwarding $ALLOW_TCP_FORWARD
$permit_open_line
GatewayPorts $GATEWAY_PORTS
X11Forwarding $X11
PermitTunnel no
Compression $COMPRESS

$ed_line
$hybrid
$gssapi_auth
$gssapi_kex

SyslogFacility AUTH
LogLevel VERBOSE
AcceptEnv LANG LC_*
Subsystem sftp /usr/lib/openssh/sftp-server
EOF
  for category in "${CATEGORIES[@]}"; do printf '%s %s\n' "$category" "${SELECTED[$category]}"; done >> "$file"
}

verify_candidate () {
  local category path found=0
  read_effective_config "$1" || return 1
  if [[ ${CURRENT[allowtcpforwarding]:-} != "$ALLOW_TCP_FORWARD" ||
        ( $ALLOW_TCP_FORWARD != no && ${CURRENT[disableforwarding]:-} != no ) ||
        ( $ALLOW_TCP_FORWARD == local && ${CURRENT[permitopen]:-} != "$PERMIT_OPEN" ) ||
        ( $ALLOW_TCP_FORWARD == yes && ${CURRENT[gatewayports]:-} != "$GATEWAY_PORTS" ) ]]; then
    echo 'TCP 转发实际配置与选择不一致，请检查前置 Include。未写入配置。' >&2
    return 1
  fi
  for category in "${CATEGORIES[@]}"; do
    if [[ ${CURRENT[$category]} != "${SELECTED[$category]}" ]]; then
      printf '%s 实际为 %s，与选定的 %s 不符。请先检查前置 Include 或系统加密策略；未写入配置。\n' \
        "$category" "${CURRENT[$category]}" "${SELECTED[$category]}" >&2
      return 1
    fi
  done
  local alg
  for alg in "${!CHOSEN_KEYS[@]}"; do
    found=0
    for path in "${CURRENT_HOST_FILES[@]}"; do
      if [[ $path == "${CHOSEN_KEYS[$alg]}" ]]; then found=1; break; fi
    done
    if ((!found)); then echo '候选配置未加载选定的混合主机密钥，未写入。' >&2; return 1; fi
  done
}

restart_sshd () { systemctl restart ssh || systemctl restart sshd; }

apply_hardening () {
  local fingerprint= public_key backup
  if ! command -v systemctl >/dev/null; then
    echo '现有加固流程需要 systemd，未更改配置或生成主机密钥。' >&2
    return 1
  fi
  if [[ ! -f $SSHD_CONFIG || -L $SSHD_CONFIG ]]; then
    echo '当前配置不是常规文件（或是符号链接），未替换配置。' >&2
    return 1
  fi
  TEMP_CONFIG=$(mktemp "${SSHD_CONFIG}.vps-secure.XXXXXX") || return 1
  trap cleanup_work_files EXIT
  cp --preserve=all -- "$SSHD_CONFIG" "$TEMP_CONFIG" || return 1
  write_config_candidate "$TEMP_CONFIG" && verify_candidate "$TEMP_CONFIG" || return 1
  if csv_has "${SELECTED[HostKeyAlgorithms]}" ssh-ed25519; then
    ensure_host_key "$ED_EFFECTIVE_KEY" ed25519 ssh-ed25519 || return 1
  fi
  local alg
  for alg in "${!CHOSEN_KEYS[@]}"; do
    ensure_host_key "${CHOSEN_KEYS[$alg]}" "${alg#ssh-}" "$alg" || return 1
    public_key=$(LC_ALL=C ssh-keygen -y -P '' -f "${CHOSEN_KEYS[$alg]}") || return 1
    fingerprint=$(LC_ALL=C ssh-keygen -lf - <<< "$public_key") || return 1
    printf '%s 主机密钥指纹：%s\n' "$alg" "$fingerprint"
  done
  validate_sshd_config "$TEMP_CONFIG" || return 1
  backup=$(mktemp "${SSHD_CONFIG}.bak.$(date +%F_%H%M%S).XXXXXX") || return 1
  cp --preserve=all -- "$SSHD_CONFIG" "$backup" || return 1
  printf '已备份原配置：%s\n' "$backup"
  mv -fT -- "$TEMP_CONFIG" "$SSHD_CONFIG" || return 1
  if ! restart_sshd; then
    echo '服务重启失败，正在恢复原配置。' >&2
    if ! cp --preserve=all -- "$backup" "$TEMP_CONFIG" ||
       ! mv -fT -- "$TEMP_CONFIG" "$SSHD_CONFIG" || ! restart_sshd; then
      printf '自动恢复未完全成功。请使用现有会话或 VPS 控制台检查，备份：%s\n' "$backup" >&2
    fi
    return 1
  fi
  echo 'SSH 配置已应用。请保留当前会话，从新终端测试登录。'
  report_listening_ports "$SSH_PORT"
}

report_listening_ports () {
  local expected=$1 sockets= declared= ssh_port= port
  local ports=() found_expected=0
  if command -v ss >/dev/null; then sockets=$(LC_ALL=C ss -H -ltnp 2>/dev/null) || sockets=; fi
  if [[ -n $sockets ]] && systemctl is-active --quiet ssh.socket 2>/dev/null; then
    declared=$(systemctl show ssh.socket -p Listen --value 2>/dev/null) || declared=
  fi
  mapfile -t ports < <(
    awk -v declared="$declared" '
      $4 ~ /:[0-9]+$/ {
        port=$4; sub(/^.*:/, "", port);
        if ($0 ~ /"sshd(-listener)?"/ || ($0 ~ /"systemd"/ && declared ~ (":" port " \\(Stream\\)"))) print port;
      }' <<< "$sockets" | sort -nu
  )
  if ((${#ports[@]} == 0)); then
    printf '未能确认实际 SSH 监听端口（配置值：%s）。不要关闭当前会话。\n' "$expected" >&2
    return 0
  fi
  printf 'SSH 实际监听端口：%s\n' "${ports[*]}"
  for port in "${ports[@]}"; do
    if [[ $port == "$expected" ]]; then found_expected=1; fi
  done
  if ((found_expected)); then
    ssh_port=$expected
  elif ((${#ports[@]} == 1)); then
    ssh_port=${ports[0]}
    printf '注意：实际端口与配置值 %s 不同。\n' "$expected" >&2
  else
    printf '实际端口与配置值 %s 不同，请确认要测试的监听端口。\n' "$expected" >&2
  fi
  if [[ -n $ssh_port ]]; then
    printf '新终端测试：ssh -p %s 用户名@服务器地址\n' "$ssh_port"
  fi
}

run_interactive () {
  local apt_update_available=$1 upgrade_status=0
  remember_config
  if ((apt_update_available)); then
    offer_apt_upgrade || upgrade_status=$?
    if ((upgrade_status == 2)); then return 2; fi
    if ((upgrade_status == 0)); then find_sshd && report_capabilities || return 2; fi
  fi
  prepare_algorithms || return 2
  report_policy_changes
  echo "主机身份签名：${SELECTED[HostKeyAlgorithms]}"
  echo "用户公钥签名：${SELECTED[PubkeyAcceptedAlgorithms]}"
  collect_hardening_settings || return 1
  printf '拟应用 SSH 加固配置：端口 %s，root 登录策略 %s。\n' "$SSH_PORT" "$PERMIT_ROOT"
  printf 'TCP 转发：%s，GatewayPorts：%s。\n' "$ALLOW_TCP_FORWARD" "$GATEWAY_PORTS"
  if [[ $ALLOW_TCP_FORWARD == local ]]; then
    printf '仅允许以下转发目标的所有端口：%s\n' "$FORWARD_TARGETS"
  fi
  if ! confirm_yes '是否写入配置并重启 SSH？请保留当前连接'; then
    echo '已取消写入 SSH 配置。若此前确认了软件包升级，不会回退该升级。'
    return 0
  fi
  apply_hardening
}

main () {
  local check_only=0 option ssh_status=0 apt_update_available=0
  VERBOSE=0
  for option in "$@"; do
    case "$option" in
      --check-pq) check_only=1 ;;
      --verbose) VERBOSE=1 ;;
      -h|--help) printf '用法：bash %s [--check-pq] [--verbose]\n' "$0"; return 0 ;;
      *) printf '用法：bash %s [--check-pq] [--verbose]\n' "$0" >&2; return 2 ;;
    esac
  done
  if (( ! check_only && EUID != 0 )); then echo '必须使用 root 运行。' >&2; return 1; fi
  if (( ! check_only )); then
    ensure_deps ssh-keygen:openssh-client curl @ca-certificates ss:iproute2 awk:mawk grep sed || return 2
  fi
  trap cleanup_work_files EXIT
  find_sshd || return 2
  report_capabilities || ssh_status=$?
  report_upstream
  if check_apt_upgrade; then apt_update_available=1; fi
  if ((ssh_status)); then return 2; fi
  if ((check_only)); then
    has_configured_pq_kex
    return $?
  fi
  run_interactive "$apt_update_available"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
