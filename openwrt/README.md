# ImmortalWrt / OpenWrt 路由器自动加白

在 ImmortalWrt / OpenWrt / iStoreOS 路由器上部署 `po1fw`，由路由器统一维护家庭宽带公网 IP 的白名单，手机/电脑连入该路由器 Wi-Fi 后无需再定时刷新。

## 一键安装

SSH 登录路由器后执行（路由器端推荐使用**自动轮换链接**，不加 `@0~@4`，把固定槽位留给手机移动网络）：

```sh
curl -sSL https://raw.githubusercontent.com/schwarzgelben/ggyfw/main/openwrt/install-openwrt.sh | PO1FW_TOKENS="你的自动轮换token或分享链接" sh
```

如果路由器未预装 `curl`（脚本也会尝试自动安装 `curl` 与 `ca-bundle`）：
- ImmortalWrt 24.10 及以下：`opkg update && opkg install curl ca-bundle`
- 新版 apk 固件：`apk update && apk add curl ca-bundle`

### 安装后会自动配置

1. **主程序**：`/usr/bin/po1fw`
2. **配置文件**：`/etc/po1fw.conf`（权限 `600`）
3. **定时兜底**：`/etc/crontabs/root`，默认每 10 分钟执行一次（传入 `PO1FW_SKIP_TRAFFIC=1`，只做加白不重复查流量），日志写入 `/tmp/po1fw.log`
4. **WAN / PPPoE 即时触发**：`/etc/hotplug.d/iface/99-po1fw`，在 `wan*` / `pppoe*` 发生 `ifup` 或 `ifupdate`（重拨或续租换 IP）时延迟 5 秒立即触发加白
5. **固件升级保留**：自动将 `/usr/bin/po1fw`、`/etc/po1fw.conf`、`/etc/hotplug.d/iface/99-po1fw`、`/etc/crontabs/root` 写入 `/etc/sysupgrade.conf`，`sysupgrade` 升级固件后自动保留配置（卸载 `po1fw uninstall` 时会自动清理 3 条 `po1fw` 记录，保留 `/etc/crontabs/root`）

### 可选环境变量

```sh
PO1FW_TOKENS="token1,token2" \
PO1FW_CRON_MIN="15" \
PO1FW_TRAFFIC_TOKENS="ctecstr_xxx" \
sh install-openwrt.sh
```

- `PO1FW_CRON_MIN`：定时兜底间隔分钟数（默认 `10`，范围 `1~59`）
- `PO1FW_IFACE_PATTERN`：hotplug 监听的接口通配（默认 `wan*|pppoe*`）
- `PO1FW_SLOT` / `PO1FW_UA`：按需指定固定槽位或 UA 模式（默认留空）

## 重要：透明代理直连放行

如果路由器运行了 **OpenClash / HomeProxy / PassWall / Mihomo / SSRPlus** 等代理插件，请务必为 `www.guguyun.com` 添加直连分流，否则路由器上报的是代理节点 IP 而非家庭宽带 IP：

- **OpenClash / Mihomo / Clash**：规则添加 `DOMAIN,www.guguyun.com,DIRECT`
- **PassWall / HomeProxy**：将 `www.guguyun.com` 加入「直连域名列表」

## 配合 Surge 模块：连上路由器 Wi-Fi 免定时刷新

在 Surge 模块参数 `skip_wifi` 中填入本路由器的识别信息（多个用英文逗号分割）：

- **Wi-Fi 名称（支持 `*` 通配符）**：如 `MyHome-5G` 或 `MyHome*`（同时覆盖 2.4G / 5G；**注意：iOS 需在系统设置中授予 Surge 定位权限才能读取 SSID**）
- **路由器网关 IP（免定位权限，且兼容 Mac 有线网口）**：如 `ROUTER:192.168.1.1`（或直接填 `192.168.1.1`）
- **路由器无线 BSSID**：如 `BSSID:aa:bb:cc:dd:ee:ff`

连入匹配网络后：
- Surge 的 **10 分钟定时任务**、**`network-changed` 事件**、**面板 `update-interval` 自动刷新** 均会**静默跳过（0 网络请求）**；
- 面板会保留展示上次本地缓存流量；如需查看实时流量，**手动点击面板**即可单独刷新流量（仍不触发加白）；
- 一旦离开该路由器 Wi-Fi（切换到蜂窝或其他 Wi-Fi），自动恢复即时加白与定时保活。

## 常用运维命令

```sh
po1fw                  # 手动执行一次加白并查询流量
po1fw traffic          # 仅查询实例流量
cat /tmp/po1fw.log     # 查看最近一次定时/hotplug 执行日志
po1fw uninstall        # 彻底卸载脚本、配置、crontab 与 hotplug 触发器
```
