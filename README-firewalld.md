# firewalld 版测试指南（1.0.36 候选版）

本版本使用 `firewall-cmd` 或 `firewall-offline-cmd` 配置 firewalld，后端为 nftables。已使用 iptables 的机器继续用原脚本。`cloudflare-ssh-nft.sh` 只保留用于历史部署排查与恢复，不是新版菜单的应用入口。

- 菜单 `6` 在干净机器上提示安装/启用 firewalld；有旧原生表时只替换本项目可确认归属的 `inet fwguard_nft`。不清理 iptables，不切换 alternatives，不清空规则集。检测到其他 nft 表、Docker、防火墙持久化冲突、firewalld 多活动区域、转发/NAT 或未保存配置时停止。
- 公网默认区域未明确放行的入站端口默认 DROP，涵盖双栈 TCP/UDP。SSH 通过仅作用于本机的 firewalld 策略按白名单提前判断。保留已有 firewalld 的显式业务放行，不继承旧原生版隐式放行的 443/UDP。旧表的固定 MSS 调整随旧表撤下。
- 默认 300 秒内，在白名单来源新建 SSH 后运行确认。失败或未确认则回滚旧规则、firewalld 配置和开机状态。通过菜单批量执行不会安装/替换。没有 60 秒定时任务；每日名单刷新遇到未保存业务改动会跳过，以免 reload 覆盖它们。

## 在测试机预览

用 root SSH 或云控制台操作。需要 `nft`、`ss`、`python3`、`curl` 和 systemd。极简镜像缺少 `nft` 时，脚本不能证明无旧规则，会拒绝变更。尚未部署到生产机。

```bash
bash ./cloudflare-ssh-firewalld.sh apply --ssh-port 22222
```

改成实际 SSH 端口。`--cn-mode none` 只允许 Cloudflare 来源；也可选择 `all` 或 `province`。原生规则迁移默认读取原配置。准备好控制台及真实白名单 SSH 来源后，可从候选版解压目录执行：

```bash
VPS_SECURE_LOCAL_BUNDLE=1 bash ./vps-secure.sh
```

选择 `6`、核对预览，输入 `FIREWALLD` 才应用。保持原连接，用新开的白名单 SSH 连接确认：

```bash
/usr/bin/python3 /usr/local/lib/fwguard-firewalld/fwguard-firewalld.py confirm
```

待确认时用现场控制台或原会话的同一命令改为 `rollback` 可主动恢复。事务期间不要在另一个面板修改防火墙配置。确认后可以在 firewalld 管理普通端口，修改时按需同时保存到永久配置：

```bash
firewall-cmd --get-default-zone
firewall-cmd --zone=public --add-port=9090/tcp
firewall-cmd --permanent --zone=public --add-port=9090/tcp
```

## 验收清单

在 Debian 12 和 13 分别验证：干净机激活；旧表与 firewalld 共存时仅撤下旧表和加载任务；白名单来源新连 SSH、非白名单来源新连被丢弃；已配置 `9090/tcp` 保留，其他未开放 TCP/UDP 丢弃；超时及关机重启触发回滚；确认后重启不再出现旧表；Docker 环境拒绝替换且规则不变。Windows 本地的单元测试与菜单模拟不能替代上述实机检查。
