# cloudflare-ssh 原生 nftables 版 1.0.0（候选）

适用：Debian 12 / 13、systemd。此版本不调用 `iptables`、`ip6tables`、`iptables-nft`、`ipset` 或 `netfilter-persistent`；不会自动安装软件包、停用其他防火墙、清空全局规则或修改 sshd 的监听配置。

## 规则与原版一致的部分

按顺序处理宿主机入站：

1. 放行 `established,related` 和回环流量。
2. SSH TCP 端口先走白名单：Cloudflare ASN 宣告网段；可选 `all` 中国全量 IPv4/IPv6，或 `province` 指定省份 IPv4。未命中则丢弃。若 SSH 在 443，白名单优先。
3. 非 SSH 的 TCP 443 放行；其他 TCP 以及 ICMP / ICMPv6 对中国网段丢弃、其他来源放行。
4. UDP 全放行，其余入站丢弃。没有额外给 IPv6 邻居发现加放行或封锁特例；按原版 ICMPv6 规则走。
5. 不修改转发过滤和 NAT；如同原版，启用 MSS 时，`postrouting` 的 MSS 规则也可能作用于转发的 TCP 流量。

`ENABLE_IPV6=0`（或 `--ipv4-only`）让本脚本跳过 IPv6 过滤和 MSS，不代表系统关闭 IPv6，也不会清除其他 IPv6 防火墙。对两种 IP 版本都用独立静态间隔集合；本脚本使用 `inet fwguard_nft`，不清空整机规则。

**MSS 默认启用并写固定值。** `apply` 接受手工 MTU，未指定时探测；IPv4 / IPv6 分别按 MTU 减 40 / 60。探测失败时复用上次确认值，否则回退 MTU 1480。定时任务不会重新测量 MSS。规则只降低已有、且大于目标值的 MSS 选项，不提高原值，也不改写不带 MSS 选项的 TCP 包。

## 先测试，再应用

1. 在有云控制台或其他带外访问方式的**测试 VPS**上解压；`cloudflare-ssh-nft.sh` 和 `fwguard-nft.py` 要放同一个目录。检查依赖；如果缺少，再按机器情况用 `sudo apt install nftables python3 curl iputils-ping iproute2` 安装。不要为了安装这个工具，在现网随意重启或停用别的防火墙。测试脚本另外需要 Debian 通常自带的 `util-linux` 中的 `unshare`。
2. 在该目录运行 `python3 tests/test_fwguard_nft.py -v`，再运行 `sudo sh tests/check-netns.sh`。第二个命令会在独立网络命名空间里实际提交和替换原生 nft 规则，不更改宿主机规则；容器或某些 VPS 若禁止创建网络命名空间，测试会停在 `unshare`。
3. 先查看监听，例如 `sudo ss -ltnp`；确认实际 SSH 端口。以下以 **22222 为例，不是必须采用的端口**。然后运行预检：

   ```sh
   sudo sh cloudflare-ssh-nft.sh apply --ssh-port 22222 --cn-mode none --check-only
   ```

   `--check-only` 会下载列表、按需探测 MTU、调用 `nft -c`，但不提交规则，也不安装程序和定时器。`none` 表示 **只允许 Cloudflare ASN 来源访问 SSH**；你的普通公网 IP 未必属于该集合。若需要从省份地址直连，用例如 `--cn-mode province --provinces '广东 浙江'`；仍要先核实自己的来源地址是否在对应名单。
4. 确认有实际可用的白名单来源和带外控制台后，再去掉 `--check-only`。遇到其他 `input` 基础链会列出并停止；核对后，只有明确接受两者共存时，才加 `--allow-existing-input`。这不会把本脚本的 `accept` 变成对其他防火墙的强制放行。若旧版 fwguard 定时器仍启用或运行，新脚本会拒绝应用；旧版迁移需在控制台逐项盘点，不要用新脚本覆盖或执行旧版 `uninstall` 来试探（旧版卸载会把 INPUT 策略设为 ACCEPT）。
5. 保留旧会话；从允许来源起一个全新 SSH TCP 连接，再在新会话里执行：

   ```sh
   sudo /usr/local/sbin/fwguard-nft diagnose
   sudo /usr/local/sbin/fwguard-nft confirm
   ```

   可用 `diagnose --ip 你的来源IP` 核对记录中的地址集合，但这不替代实际新建连接。也建议从不允许的来源验证 SSH 不能新建连接。如果验证不通过，等待默认 300 秒回滚，或从控制台执行 `sudo /usr/local/sbin/fwguard-nft rollback`。已有连接继续可用不是白名单生效的证据。回滚只涉及本脚本的表；不能撤销其他防火墙的修改。

## 日常维护

- 不带命令只显示帮助。已安装的程序在 `/usr/local/sbin/fwguard-nft`；其确认状态、候选和上一份确认配置在 `/var/lib/fwguard-nft/state.json`（root）。配置是 JSON，不作为 Shell 代码执行。
- `diagnose [--ip IP]` 查规则、计数、套接字监听、集合命中、持久化单元和其他入站链。`repair` 立即检查并恢复本表；后台 `fwguard-nft-repair.timer` 每约 60 秒检查一次，忽略计数变化，也不联网。别的防火墙如果反复清全局，仍可能在两次检查之间出现保护空窗；应处理谁负责全局加载，而不是依靠定时器阻止清空发生。
- `refresh` 更新地址集合。由 `fwguard-nft-refresh.timer` 在启动后约 10 分钟、之后每约一天触发。下载或校验失败时不清空线上集合，日志用 `journalctl -u fwguard-nft-refresh.service` 查看。默认使用 RIPEstat、IPdeny；指定省份时还用 MetoWolf 数据。ASN 自动发现可用 `CLOUDFLARE_ASN_AUTO_UPDATE=0` 关闭，并用 `CLOUDFLARE_ASNS='AS13335 ...'` 固定。外部地址数据可能变化，并不表示 Cloudflare 产品或某个代理一定会以白名单地址连接这台主机。
- `rollback` 优先撤销未确认候选；没有候选时才退回上一份确认配置。首次应用前不存在本脚本的规则，撤销首次确认配置会移除本脚本的表。`uninstall` 移除本脚本的表和服务；不把其他防火墙改成 ACCEPT。两项都建议从可用控制台操作。
- 其他参数：`--rollback-seconds`，`--no-mss`，`--ipv4-only`；重新启用后两者可分别指定环境变量 `ENABLE_MSS=1`、`ENABLE_IPV6=1` 再执行 `apply`。手工 MTU 用 `PMTU_MTU` 或 `PMTU_IPV4_MTU`/`PMTU_IPV6_MTU`。例如 `sudo env PMTU_MTU=1480 sh cloudflare-ssh-nft.sh apply ...`。
- HTTP(S) 数据下载可通过 `--proxy socks5h://主机:端口` 使用 **VPS 自己可以访问的代理**，确认后定时刷新也使用该配置；空字符串可清除。`ping` 的 ICMP MTU 探测不走 SOCKS；不能直接探测时用手工 MTU。Windows 上的 `127.0.0.1:22222` 不会自动变成 VPS 上的代理。

## 从 iptables 迁移到原生 nftables

普通 `apply` 不改变系统的 `iptables` alternatives。`migrate-nft` 是显式整机切换入口：只有当检查确认旧后端没有需要额外转换的功能时才允许切换；不改 `iptables` 命令指向，也不卸载内核模块。

工具箱菜单 `6` 在选用原生 nft 且检测到旧 iptables 部署时，会提供「预览迁移」或「返回」。预览通过后才会询问是否进入执行确认；菜单 `9` 不自动迁移。已选到 `iptables-legacy` 但想主动改用原生 nft 时，可以直接用下面的命令。

```sh
# 只预览、检查旧规则批次，不改规则或服务；22 换成实际 SSH 端口
sudo bash cloudflare-ssh.sh migrate-nft --ssh-port 22 --cn-mode none

# 核对云控制台和白名单入口后，从终端执行并输入 MIGRATE-NFT
sudo bash cloudflare-ssh.sh migrate-nft --ssh-port 22 --cn-mode none --execute
```

迁移分别检查可用的 `iptables-legacy` 与 `iptables-nft` 前端及其 IPv6 版本。执行前备份完整的运行规则、相关持久化文件、可用的 `ipset` 集合、nft 规则和旧服务状态到 `/var/lib/fwguard-nft/migration-*/backup.json`，并校验旧规则清理和恢复批次。然后先启用原生规则，再暂停旧版 fwguard 定时器，撤下旧 `filter/INPUT` 规则与旧 MSS 挂接，并清理 `/etc/iptables/rules.v4` / `rules.v6` 的对应范围。**当前版本不自动转换旧 FORWARD 和 NAT。** 如果旧运行规则或持久化文件里有 FORWARD、NAT、非默认转发策略、未知自定义链或其他无法验证的规则，整个迁移会在修改前停止并列出阻塞项。已使用原生 nft 表管理且不属于旧兼容前端的转发/NAT 表不在修改范围内。通过检查的环境中，工具禁用旧 fwguard 加载任务并屏蔽已安装的 `netfilter-persistent`，不会执行可能清空规则的服务停止操作。旧内核空表、默认 ACCEPT 链和不再挂接的旧 fwguard 自定义链可能仍可见，但不再执行旧过滤策略。

手动规则默认只放在备份里。预览里确实存在的简单源网段 TCP 放行，可以逐条加 `--keep-tcp CIDR@端口`；不允许通过此参数给 SSH 绕过白名单。其他复杂规则只列出，不自动转换。若识别到其他原生入站基础链，或 UFW、firewalld、Fail2Ban、1Panel、Docker、Podman、libvirt 或 kubelet 等可能重建旧规则的服务，工具会停止，由管理员先安排共存或迁移。旧 IPv6 入站规则存在时必须同时迁移 IPv6。

保持现有 SSH 会话打开，从白名单来源新建另一条连接验证。确认后运行 `sudo /usr/local/sbin/fwguard-nft confirm`。未确认自动回滚；要立即恢复可执行 `sudo /usr/local/sbin/fwguard-nft rollback`。回滚先恢复旧规则，再撤下新表。如果第三方在迁移期间并发修改了同一批旧规则，脚本会保留 nft 防护并报错，需通过控制台核对备份。

迁移测试：`python3 tests/test_fwguard_migration.py`；Linux 内核隔离验证：`sudo bash tests/check-migration-netns.sh`（需要 iptables 工具和 `unshare`）。

## 当前验证边界

17 项 Python 测试已通过。Debian 13 实机已验证内核规则、IPv4/IPv6 流量、定时回滚和宿主机 SSH 拦截/恢复。尚未在 Debian 12 实机、白名单内的真实外网出口、重启及长期数据刷新场景完成验收。
