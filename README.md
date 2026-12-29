# vps-secure

VPS 安全与网络优化一键工具。`vps-secure.sh` 是主入口脚本，提供交互式菜单，并按需下载和执行各功能脚本。

## 功能菜单

| 选项 | 调用脚本 | 作用 |
| --- | --- | --- |
| 1 | `sshd-secure-setup.sh` | 检查 OpenSSH 上游与 Debian 官方更新，按 OpenSSH 9.2 基线配置 SSH，分项确认新增算法。 |
| 2 | `cake.sh` | 配置 CAKE 队列管理，并创建 systemd 服务实现开机自动应用。 |
| 3 | `fail2ban.sh` | 安装并配置 Fail2Ban 与 ipset，对 SSH 爆破进行更强拦截和持久化封禁；可选择启用 Cloudflare ASN ipset 白名单保护，避免误封 Cloudflare IP。 |
| 4 | `xanmod.sh` | 复用 `avsba001/kernel-build` 的统一安装器，按 CPU 配置选择并安装 XanMod Cloud 精简内核。 |
| 6 | `cloudflare-ssh.sh` | 配置 Cloudflare SSH 防火墙、中国 IP ICMP 过滤和 IPv4/IPv6 MTU/MSS，支持持久化与回滚。 |
| 8 | `ssh-whitelist-check.sh` | 按当前防火墙分流，检查生效的 SSH 白名单，不切换后端。 |
| 9 | 全部配置脚本 | 按顺序执行配置类功能。 |
| 10 | 主脚本内置 | 从最近备份撤销已支持的修改。 |
| 11 | 主脚本内置 | 卸载本项目创建的配置、服务、辅助脚本和防火墙规则，但保留已安装依赖软件包。 |

## 一键运行

```bash
bash <(curl -sL https://raw.githubusercontent.com/avsba001/vps-secure/refs/heads/main/vps-secure.sh)
```

国内加速：

```bash
bash <(curl -sL https://gh-proxy.com/https://raw.githubusercontent.com/avsba001/vps-secure/refs/heads/main/vps-secure.sh)
```

## 使用说明

- 请使用 `root` 用户运行。
- Debian/Ubuntu 下，主菜单和独立脚本按功能检查依赖。缺包时运行 `apt-get update`，再用 `apt-get install -y --no-remove` 补齐并复查。若需移除现有包或安装失败，当前操作停止。白名单检查也可能安装工具，不切换防火墙后端。
- 首次通过上面的命令下载脚本前，若系统缺少 curl 或 CA 证书，请先执行 `apt-get update && apt-get install -y curl ca-certificates`。SSH 的 `--check-pq` 不安装依赖，加固操作要求已有 SSH 服务端。
- 主脚本会先检查远程 `VERSION`，发现新版本时自动更新后再继续执行。
- 大部分修改会在 `/var/backups/vps-secure` 下保存最近备份，可通过菜单中的“撤销修改”恢复。
- “卸载脚本配置”用于删除本项目创建的配置和规则，不删除 `fail2ban`、`ufw`、`ipset`、`iptables-persistent` 等依赖软件包。
- `xanmod.sh` 保留菜单 4 和“全部执行”的调用方式，下载并运行 [`kernel-build/main/install.sh`](https://github.com/avsba001/kernel-build/blob/main/install.sh)，不在本仓库重复维护内核选择逻辑。入口需要 `curl`，统一安装器还需要 `python3`、`dpkg`、`uname`，仅支持 x86-64 Debian/Ubuntu（amd64）。
- 统一安装器检测所有 CPU 核心共有的指令集及 Intel/AMD 厂商，匹配 `v2-intel`、`v3-intel`、`v2-amd` 或 `v3-amd`；低于 v2、未知/混合厂商或 CPU 信息不完整时停止。
- 内核系列可选 `latest`（默认）或 `6.12`、`6.18`、`7.3` 等上游支持的 6.x/7.x 系列；按内核版本号选择对应 CPU 配置的最新完整正式发布，仅下载同一 Release 内文件版本完全配对的 image 和 headers，跳过草稿、预发布及不完整发布（可能选择较旧的完整版本）。
- 下载内核包和安装前会展示匹配版本及软件包列表，只有人工确认后才继续。入口下载失败、空文件或 Bash 语法检查失败时直接停止，不回退到旧脚本；临时安装器会在退出时清理。安装内核后需要手动重启系统才能加载新内核，脚本不会自动重启，主脚本不提供自动回滚。

- `cloudflare-ssh.sh` 自带回滚保护。应用后请按脚本提示确认 SSH 和网络正常，再执行确认命令保留规则。
- The unified script applies and persists Cloudflare firewall and MSS rules together. If MTU is omitted, it probes IPv4 and IPv6 China-route targets separately; `PMTU_MTU`, `PMTU_IPV4_MTU`, and `PMTU_IPV6_MTU` override detection. `PMTU_FALLBACK_MTU` defaults to 1480 and is reported when probing fails. The daily list refresh and boot persistence remain available.
- 中国 IP ICMP 屏蔽已合并到 `cloudflare-ssh.sh`，不再提供独立 `cn-ipset.sh`。
- 防火墙和白名单检查统一使用系统当前的 iptables 命令，支持 `iptables-legacy` 和 `iptables-nft` 兼容模式。保留每日名单刷新和未确认自动回滚。
- 手动运行时，进入仓库目录并使用 root。用 `iptables -V` 和 `ip6tables -V` 查看当前后端（`legacy` 或 `nf_tables`）；用 `bash cloudflare-ssh.sh apply` 应用规则；用 `bash ssh-whitelist-check.sh` 检查 SSH 白名单，可加 `--ip IP` 查询指定地址。工具箱菜单会自动下载对应脚本。
- Fail2Ban 扩展仍依赖 legacy ipset；在 nft 系统上单独运行会停止，菜单“全部执行”会跳过这一项，不会为了兼容而切换任何后端。
- 如果 SSH 白名单看起来未生效，可运行菜单 8 检查端口、链挂接、同端口提前放行规则和 ipset 归属；当前已建立的 SSH 连接会被已建立连接规则继续放行，请用新连接验证。

### 检测 SSH 后量子支持

在 VPS 上进入仓库目录，执行：

```bash
sudo bash sshd-secure-setup.sh --check-pq
```

默认显示版本、后量子状态及必要提示，加 `--verbose` 查看五类算法和 APT 明细。只读模式会联网查询上游发行说明，并在临时目录刷新和验签 Debian 官方索引；不改系统 APT 源或索引、不装包、不重启。退出码仍只对应后量子密钥交换：`0` 配置允许已知混合算法；`1` 未启用；`2` SSH 诊断失败。

交互配置使用 `sudo bash sshd-secure-setup.sh`。主脚本菜单 1 从远程仓库下载脚本，仓库发布新版前请直接执行本地新版文件。

**SSH TCP 转发** 支持输入数字或模式名。

| 选择 | 作用 |
| --- | --- |
| 1 / `no`（默认） | 禁止 TCP 转发。 |
| 2 / `local` | 允许本地及动态转发（`-L`、`-D`），禁止远程转发。回车仅允许目标 `127.0.0.1`，适合 EdgeSSH。 |
| 3 / `yes` | 允许双向 TCP 转发，保留原有的远程监听地址询问。 |

选择 `local` 后输入目标 IP 或 CIDR，多个目标用逗号分隔，例如 `127.0.0.1,192.168.1.0/24,::1`。输入会替换默认列表，保留 EdgeSSH 访问时请包含 `127.0.0.1`。这些是 SSH 服务器可转发到的目标地址，允许所有目标端口，不限制登录来源。仅使用 EdgeSSH 时保留默认即可。

OpenSSH 的 `PermitOpen` 按请求中的地址文本匹配。脚本使用 Python 3 标准库将自定义网段展开为精确地址（包括首尾地址，合计去重后最多 1024 个），默认回环地址无需 Python。请填写对齐的网络地址，客户端使用对应的标准 IP 写法，`localhost` 不等同于 `127.0.0.1`。写入前核对全局生效配置，用户级 `Match` 和密钥选项仍可能影响实际权限。

| 类别 | 项目 9.2 基线 | 已审核的新增候选（对照上游 10.6p2） |
| --- | --- | --- |
| 密钥交换 | `sntrup761x25519-sha512@openssh.com`、`curve25519-sha256` | 9.9 起实测 `mlkem768x25519-sha256`；SNTRUP 无后缀标准名是兼容别名，不算新算法。 |
| 流量加密 | `chacha20-poly1305@openssh.com`、`aes256-gcm@openssh.com` | 无新增；不引入 AES-128-GCM 或 AES-CTR。 |
| MAC | `hmac-sha2-512-etm@openssh.com` | 无新增；当前的 AEAD 加密自带完整性保证。 |
| 主机身份签名 | `ssh-ed25519` | 10.6 起检测 `ssh-mldsa44-ed25519`，10.7 起另检测 `ssh-mldsa87-p384`；不同意就不生成混合主机密钥。 |
| 用户登录签名 | `ssh-ed25519` | 10.6 起检测 `ssh-mldsa44-ed25519`，10.7 起另检测 `ssh-mldsa87-p384`；不生成用户私钥、不改 `authorized_keys`，也不自动改动 SSH CA 策略。 |

- 加固只使用 SSH 2 和上表白名单，排除 SHA-1 密钥交换、CBC/3DES、旧 MAC、`ssh-rsa`（RSA/SHA-1）和 DSA。AES-CTR、独立 ECDSA 和 RSA-SHA2 等也不在项目白名单，但不等于它们不安全。登录依赖这些算法时，先准备兼容的 Ed25519 登录方式。
- 主机身份和用户公钥登录分别选择签名策略，仅显示本机 sshd 支持的选项。1 仅 Ed25519，2 和 3 分别为 ML-DSA-44/Ed25519 兼容和独占，4 和 5 分别为 ML-DSA-87/P-384 兼容和独占。兼容模式允许普通 Ed25519。6 允许两种混合签名，7 额外允许普通 Ed25519。
- **两项均选 5** 才能将主机和用户公钥签名都限定为 `ssh-mldsa87-p384`。请先部署对应用户公钥，保留原会话并测试新连接。重跑默认保留独占策略，切换或放宽需确认。无法验证已有混合签名支持时停止写入。密钥交换和密码登录策略独立配置。
- 建议先选 2 或 4，核对主机指纹、部署混合用户公钥并用新会话验证，再对应切换到 3 或 5。主机严格模式保留磁盘上的普通密钥文件。用户严格模式只限制公钥签名，密码等其他登录方式仍按各自配置生效。`--verbose` 可显示逐项移除明细。
- **每次都检查更新，与算法支持无关。** 上游版本用于参考；Debian 包从当前发行版的稳定源、更新源、安全源和 Backports 中比较完整包版本，不只看默认 `Candidate`。上游领先不代表 Debian 尚未回补安全修复。索引刷新或验签失败时，不显示已是最新。
- 发现更新的 Debian 官方包时会明确建议升级。若尚未启用所需的 Backports，先单独确认是否添加源；取消安装不会移除已添加的源。脚本用同一版本规划服务端、客户端、SFTP 组件，以及官方源提供的同版 `openssh-common`。APT 模拟通过后才询问是否自动升级（默认否），确认后复查计划，计划变化就停止。
- 不混用 `testing` / `sid`，不源码覆盖系统 SSH，不批准删除、降级或更改锁定的软件包。Debian 普通版 `openssh-server` 自 `1:10.4p1-5` 起移除 GSSAPI：自动升级前会检查主配置及 `Include`。只有发现的指令均为明确设为 `no` 的 `GSSAPIAuthentication` 或 `GSSAPIKeyExchange` 时，才询问是否备份并注释；默认不改。清理后校验失败会尝试恢复，不升级；清理成功不重启 SSH，也不代替安装确认。其他 GSSAPI 指令或启用 Kerberos 时不会自动改动配置。加固只询问并写入当前服务端实际支持的 GSSAPI 选项。
- 升级可能重启 SSH；请保留会话并准备 VPS 控制台。升级完成后重新检测算法，新增算法仍单独确认。低于 9.2 或不支持基线时不写入加固配置。
- 写入前校验。前置 `Include` 导致名单不符时停止，不覆盖自定义文件；重启失败尝试恢复配置，不回退软件包。

磁盘配置不等于正在运行的服务。脚本应用后会核对实际监听端口并给出测试命令。保留原 SSH 会话，从客户端新开终端，用实际端口、用户名和服务器地址运行：

```bash
ssh -v -o ControlMaster=no -o ControlPath=none -p 22222 用户名@服务器地址
```

查看 `kex: algorithm:` 确认密钥交换；查看 `kex: host key algorithm:` 和指纹确认主机身份。服务端把混合算法列在首位不保证每个客户端都会选择它。若启用了混合登录签名，还需要兼容客户端和已配置的相应用户公钥，单独验证用户公钥登录。确认新连接能正常登录后，再断开旧会话。

## 开发测试

`tests/` 不由主脚本下载或执行。以下命令从仓库根目录手动运行。

### 防火墙后端保护

```bash
bash tests/test-iptables-only.sh
```

测试使用模拟的防火墙和 systemd 命令，不修改真实规则。

### XanMod 隔离回归测试

在具备 Bash 和 Python 3 的环境中运行（不会安装内核或重启）：

```bash
python3 tests/test_xanmod.py --installer ../kernel-build/install.sh
```

测试使用指定的统一安装器源码、合成 CPU 信息和模拟 Releases API；入口下载、内核下载、`dpkg`、`sudo`、`uname` 及重启命令均由桩替代。需先将 `avsba001/kernel-build` 检出到相邻目录，或通过 `--installer` 指定其 `install.sh`。测试不访问真实 Releases API，不运行系统包管理器。
