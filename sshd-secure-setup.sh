#!/usr/bin/env bash
set -e

SSHD_CONFIG=/etc/ssh/sshd_config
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
  'HostKeyAlgorithms 10 6 ssh-mldsa44-ed25519'
  'PubkeyAcceptedAlgorithms 10 6 ssh-mldsa44-ed25519'
)
SNTRUP_LEGACY=sntrup761x25519-sha512@openssh.com
SNTRUP_STANDARD=sntrup761x25519-sha512
HYBRID_SIG=ssh-mldsa44-ed25519
HYBRID_KEY_TYPE=mldsa44-ed25519
BASELINE_OK=0
VERBOSE=0
SSHD_QUERY_FLAG=
declare -A CURRENT BEFORE CANDIDATES SELECTED
CURRENT_HOST_FILES=()
ACTIVE_HYBRID_KEY=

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

# Return 1 for a known rejected algorithm, 2 for an inconclusive diagnostic.
accepts_algorithms () {
  local category=$1 list=$2 output tag=${1,,}
  if output=$(LC_ALL=C "$SSHD" "$SSHD_QUERY_FLAG" -f /dev/null -o "$category=$list" 2>&1); then
    if grep -Fxq -- "$tag $list" <<< "$output"; then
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
    return 2
  fi
  while IFS=' ' read -r name value; do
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
    echo '公钥登录仅保留 Ed25519 和已选混合签名；请确认现有密钥兼容。'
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
  ACTIVE_HYBRID_KEY=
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
  if csv_has "${CURRENT[HostKeyAlgorithms]}" "$HYBRID_SIG"; then
    for key in "${CURRENT_HOST_FILES[@]}"; do
      if host_key_type "$key" "$HYBRID_SIG"; then ACTIVE_HYBRID_KEY=$key; break; fi
    done
    if ((VERBOSE)); then
      if [[ -z $ACTIVE_HYBRID_KEY ]]; then
        echo '配置允许混合主机签名，但未确认有可用的混合主机密钥。'
      else
        printf '磁盘配置引用了可用的混合主机密钥：%s\n' "$ACTIVE_HYBRID_KEY"
      fi
    fi
  fi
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
  if [[ -n $ACTIVE_HYBRID_KEY ]] || csv_has "${CURRENT[PubkeyAcceptedAlgorithms]}" "$HYBRID_SIG"; then
    local host='未启用' user='未启用'
    if [[ -n $ACTIVE_HYBRID_KEY ]]; then host='已配置'; fi
    if csv_has "${CURRENT[PubkeyAcceptedAlgorithms]}" "$HYBRID_SIG"; then user='已允许'; fi
    printf '混合签名：主机 %s，登录 %s\n' "$host" "$user"
  fi
}

has_configured_pq_kex () {
  local alg
  for alg in mlkem768x25519-sha256 "$SNTRUP_STANDARD" "$SNTRUP_LEGACY"; do
    if csv_has "${CURRENT[KexAlgorithms]}" "$alg"; then return 0; fi
  done
  return 1
}

upgrade_would_be_relevant () {
  # Missing new features are optional upgrades if baseline PQ already works.
  [[ -z ${CANDIDATES[KexAlgorithms]:-} || -z ${CANDIDATES[HostKeyAlgorithms]:-} ||
     -z ${CANDIDATES[PubkeyAcceptedAlgorithms]:-} ]]
}

apt_sshd_managed () {
  local owners binary system_binary
  command -v apt-cache >/dev/null && command -v apt-get >/dev/null && command -v dpkg >/dev/null || return 1
  binary=$(readlink -f -- "$SSHD") || return 1
  system_binary=$(readlink -f -- /usr/sbin/sshd) || return 1
  [[ $binary == "$system_binary" ]] || return 1
  owners=$(LC_ALL=C dpkg -S /usr/sbin/sshd 2>/dev/null) || return 1
  [[ $owners == 'openssh-server: /usr/sbin/sshd' || $owners == openssh-server:*': /usr/sbin/sshd' ]]
}

check_apt_upgrade () {
  local policy line installed= candidate=
  APT_PLAN=
  APT_TARGET=
  if ! apt_sshd_managed; then
    echo '未确认当前 sshd 由 APT 的 openssh-server 包管理，跳过自动升级；请使用系统支持的升级方式。'
    return 1
  fi
  if ! policy=$(LC_ALL=C apt-cache policy openssh-server 2>&1); then
    printf '无法查询 openssh-server 升级候选：\n%s\n' "$policy" >&2
    return 1
  fi
  while IFS= read -r line; do
    if [[ $line =~ ^[[:space:]]*Installed:[[:space:]]+([^[:space:]]+) ]]; then
      installed=${BASH_REMATCH[1]}
    elif [[ $line =~ ^[[:space:]]*Candidate:[[:space:]]+([^[:space:]]+) ]]; then
      candidate=${BASH_REMATCH[1]}
    fi
  done <<< "$policy"
  if [[ -z $installed || $installed == '(none)' || -z $candidate || $candidate == '(none)' ]] ||
    ! LC_ALL=C dpkg --compare-versions "$candidate" gt "$installed"; then
    echo 'APT 未发现可用更新。'
    if ((VERBOSE)); then echo '可先运行 sudo apt update，再重新检查。'; fi
    return 1
  fi
  printf 'APT 候选：%s → %s\n' "$installed" "$candidate"
  APT_TARGET="openssh-server=$candidate"
  if ! APT_PLAN=$(LC_ALL=C apt-get -s --only-upgrade --no-remove install "$APT_TARGET" 2>&1) ||
    [[ ! $APT_PLAN =~ (^|$'\n')Inst[[:blank:]]+openssh-server([[:blank:]]|:) ||
       $APT_PLAN =~ (^|$'\n')Remv[[:blank:]] ]]; then
    printf 'APT 模拟未确认可升级，未执行安装：\n%s\n' "$APT_PLAN" >&2
    return 1
  fi
  if ((VERBOSE)); then echo 'APT 模拟通过；算法支持以升级后实测为准。'; fi
}

confirm_yes () {
  local reply
  if ! read -r -p "$1 [y/N]: " reply; then
    return 1
  fi
  [[ $reply == [yY] || $reply == [yY][eE][sS] ]]
}

offer_apt_upgrade () {
  check_apt_upgrade || return 1
  if ((VERBOSE)); then
    printf 'APT 升级计划：\n%s\n' "$APT_PLAN"
  else
    printf '%s\n' "$APT_PLAN" | awk '/^Inst / {printf "%s%s", sep, $2; sep=", "} END {if (sep) print ""}' | sed 's/^/涉及软件包：/'
  fi
  echo '升级可能重启 SSH，请保留当前会话。'
  confirm_yes '是否升级 OpenSSH 服务端？' || { echo '已跳过 OpenSSH 升级。'; return 1; }
  if ! "$SSHD" -t -f "$SSHD_CONFIG"; then
    echo '现有 SSH 配置校验失败，未升级。' >&2
    return 1
  fi
  if ! apt-get --only-upgrade --no-remove install "$APT_TARGET"; then
    echo 'OpenSSH 升级未完成。请先检查软件包与 SSH 服务状态，本次不写入配置。' >&2
    return 2
  fi
  echo 'OpenSSH 升级命令已完成，重新检测实际安装的 sshd。'
}

remember_config () {
  local category
  BEFORE=()
  for category in "${CATEGORIES[@]}"; do BEFORE[$category]=${CURRENT[$category]}; done
  BEFORE_HYBRID_KEY=$ACTIVE_HYBRID_KEY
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

prepare_algorithms () {
  local category alg proposed accepted status add_new prompt
  local new_items=() selected_items=()
  SELECTED=()
  CHOSEN_HYBRID_KEY=
  if ! version_at_least 9 2 || (( ! BASELINE_OK )); then
    echo '当前无法使用 OpenSSH 9.2 的项目基线，不写入加固配置。' >&2
    return 2
  fi
  for category in "${CATEGORIES[@]}"; do
    status=0
    add_new=0
    accepted=
    proposed=
    IFS=, read -r -a new_items <<< "${CANDIDATES[$category]:-}"
    for alg in "${new_items[@]}"; do
      if csv_has "${BEFORE[$category]}" "$alg" &&
        [[ $category != HostKeyAlgorithms || -n $BEFORE_HYBRID_KEY ]]; then
        accepted+="${accepted:+,}$alg"
      else
        proposed+="${proposed:+,}$alg"
      fi
    done
    if [[ -n $proposed ]]; then
      prompt="${LABEL[$category]}：是否优先启用 $proposed？"
      case "$category" in
        HostKeyAlgorithms) prompt='是否新增混合主机密钥（保留原密钥）？' ;;
        PubkeyAcceptedAlgorithms) prompt='是否允许 ML-DSA/Ed25519 混合公钥登录？' ;;
      esac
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
  if csv_has "${SELECTED[HostKeyAlgorithms]}" "$HYBRID_SIG"; then
    CHOSEN_HYBRID_KEY=${BEFORE_HYBRID_KEY:-${ACTIVE_HYBRID_KEY:-$HYBRID_HOST_KEY}}
  fi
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
  ask_yes_no GSSAPI '启用 GSSAPI（Kerberos）认证' no || return 1
  ask_yes_no X11 '启用 X11 转发' no || return 1
  ask_yes_no ALLOW_TCP_FORWARD '启用 SSH 转发（-L/-D/-R）' no || return 1
  GATEWAY_PORTS=no
  if [[ $ALLOW_TCP_FORWARD == yes ]]; then
    local enable_gateway
    ask_yes_no enable_gateway '允许远程转发监听非环回地址' no || return 1
    if [[ $enable_gateway == yes ]]; then GATEWAY_PORTS=clientspecified; fi
  fi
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
  local file=$1 category alive=0 extra_gssapi= hybrid=
  if [[ $KEEPALIVE == yes ]]; then alive=300; fi
  if LC_ALL=C "$SSHD" "$SSHD_QUERY_FLAG" -f /dev/null -o GSSAPIKeyExchange=no >/dev/null 2>&1; then
    extra_gssapi='GSSAPIKeyExchange no'
  fi
  if [[ -n $CHOSEN_HYBRID_KEY ]]; then hybrid="HostKey $CHOSEN_HYBRID_KEY"; fi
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
GatewayPorts $GATEWAY_PORTS
X11Forwarding $X11
PermitTunnel no
Compression $COMPRESS

HostKey $ED_EFFECTIVE_KEY
$hybrid
GSSAPIAuthentication $GSSAPI
$extra_gssapi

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
  for category in "${CATEGORIES[@]}"; do
    if [[ ${CURRENT[$category]} != "${SELECTED[$category]}" ]]; then
      printf '%s 实际为 %s，与选定的 %s 不符。请先检查前置 Include 或系统加密策略；未写入配置。\n' \
        "$category" "${CURRENT[$category]}" "${SELECTED[$category]}" >&2
      return 1
    fi
  done
  if [[ -n $CHOSEN_HYBRID_KEY ]]; then
    for path in "${CURRENT_HOST_FILES[@]}"; do
      if [[ $path == "$CHOSEN_HYBRID_KEY" ]]; then found=1; break; fi
    done
    if ((!found)); then echo '候选配置未加载选定的混合主机密钥，未写入。' >&2; return 1; fi
  fi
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
  trap 'if [[ -n ${TEMP_CONFIG:-} ]]; then rm -f -- "$TEMP_CONFIG"; fi' EXIT
  cp --preserve=all -- "$SSHD_CONFIG" "$TEMP_CONFIG" || return 1
  write_config_candidate "$TEMP_CONFIG" && verify_candidate "$TEMP_CONFIG" || return 1
  ensure_host_key "$ED_EFFECTIVE_KEY" ed25519 ssh-ed25519 || return 1
  if [[ -n $CHOSEN_HYBRID_KEY ]]; then
    ensure_host_key "$CHOSEN_HYBRID_KEY" "$HYBRID_KEY_TYPE" "$HYBRID_SIG" || return 1
    public_key=$(LC_ALL=C ssh-keygen -y -P '' -f "$CHOSEN_HYBRID_KEY") || return 1
    fingerprint=$(LC_ALL=C ssh-keygen -lf - <<< "$public_key") || return 1
    printf '混合主机密钥指纹（供新连接核对）：%s\n' "$fingerprint"
  fi
  "$SSHD" -t -f "$TEMP_CONFIG" || return 1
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
  echo 'SSH 配置已应用。请保留当前会话，用新终端确认端口、算法和登录均正常。'
}

run_interactive () {
  local upgrade_status=0
  remember_config
  if upgrade_would_be_relevant; then
    if ((VERBOSE && BASELINE_OK)); then echo '已满足 9.2 基线，升级可跳过。'; fi
    offer_apt_upgrade || upgrade_status=$?
    if ((upgrade_status == 2)); then return 2; fi
    if ((upgrade_status == 0)); then find_sshd && report_capabilities || return 2; fi
  fi
  prepare_algorithms || return 2
  report_policy_changes
  collect_hardening_settings || return 1
  printf '拟应用 SSH 加固配置：端口 %s，root 登录策略 %s。\n' "$SSH_PORT" "$PERMIT_ROOT"
  if ! confirm_yes '是否写入配置并重启 SSH？请保留当前连接'; then
    echo '已取消写入 SSH 配置。若此前确认了软件包升级，不会回退该升级。'
    return 0
  fi
  apply_hardening
}

main () {
  local check_only=0 option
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
  find_sshd && report_capabilities || return 2
  if ((check_only)); then
    if upgrade_would_be_relevant; then check_apt_upgrade || true; fi
    has_configured_pq_kex
    return $?
  fi
  run_interactive
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
