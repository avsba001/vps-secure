# 原生 nftables 防火墙（Debian 12/13）

- `cloudflare-ssh-iptables.sh`：管理现有 `iptables-legacy` 或 `iptables-nft` 规则。不会切换 `iptables` 的系统指向。
- `cloudflare-ssh-nft.sh`（调用同目录 `fwguard-nft.py`）：管理原生 `inet fwguard_nft` 表。
- `cloudflare-ssh.sh` 和工具箱菜单按当前规则分流：已有原生 fwguard 表走原生版；否则有实际 `iptables-nft` 规则或非放行默认策略时走 iptables 版；其余根据当前防火墙和系统工具判断。`sudo bash cloudflare-ssh.sh --backend` 只读显示选择结果。

1.0.35 起不再提供跨后端迁移，不因切换而删除其他规则，不自动接管 Docker 的 FORWARD/NAT。原生脚本仍会预检已有入站规则及旧配置；如预检拒绝，请保持现状，不要清空规则。

## 干净机器安装原生版

```bash
sudo apt install nftables python3 curl
sudo bash cloudflare-ssh-nft.sh apply --ssh-port 22222 --cn-mode none --check-only
sudo bash cloudflare-ssh-nft.sh apply --ssh-port 22222 --cn-mode none
# 保持原会话；从实际白名单来源另开 SSH 验证后，在新连接中确认：
sudo /usr/local/sbin/fwguard-nft confirm
```

将 `22222` 换成实际监听端口。`none` 表示新 SSH 连接仅允许 Cloudflare 白名单来源；如无法从白名单来源测试，应先准备云控制台并保留回滚。未确认的候选规则默认 300 秒回滚。可用 `diagnose`、`refresh`、`repair` 和 `rollback`。历史版本的迁移备份仍支持原生版 `rollback`。

两套脚本都不再创建每 60 秒自动修复的定时器；在同后端重新 `apply` 时会清理对应旧定时器和服务。保留开机加载、每日地址刷新、手动修复和未确认回滚。不要把每日名单刷新视作每分钟防覆盖检查。

要测试尚未发布到 `main` 的源码包，从解压目录运行 `sudo env VPS_SECURE_LOCAL_BUNDLE=1 bash ./vps-secure.sh`，仅测试菜单 6/8；请勿用「全部执行」测试本地防火墙改动。
