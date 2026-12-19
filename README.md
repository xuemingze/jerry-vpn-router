<p align="center">
  <img src="assets/jerry_icon.png" width="88" alt="Jerry 分流" />
</p>

<h1 align="center">Jerry 分流</h1>

<p align="center">
  一个专门为 <b>muse.ai 家庭住宅 IP</b> 打造的 Windows 分流代理工具，支持<b>以 <code>.exe</code> 应用为单位划分流量</b>。
</p>

---

## 这是什么

用住宅 VPN（如 Residential VPN）访问 `muse.ai` 时，官方客户端只有全局模式，开了以后刷国内网站慢、还容易和日常用的 Clash / PPVPN 冲突。

**Jerry 分流** 用来把不同软件和网站的流量各走各的路：
- **按 `.exe` 应用分流**：自定义哪些软件走住宅 IP、哪些走 Clash / PPVPN 等日常梯子、哪些按大陆 GeoIP 直连、哪些全部直连。
- **按网址分流**：支持「白名单模式（默认预置 `muse.ai`）」和「大陆 IP 直连模式（内置 `GeoIP2-CN` 国内 IP 表，支持一键在线更新）」。
- **开箱即用**：Release 绿色便携包内置全部运行依赖及 Residential VPN / Clash Verge 安装包，新电脑解压双击即可用。

---

## 快速上手（推荐下载 Release 绿色版）

1. 前往本仓库右侧 **[Releases](../../releases)** 下载最新 **`v1.0.6`** 的 `Jerry分流-绿色便携版.zip` 并解压。
2. 双击目录里的 **`Jerry分流.exe`** 启动（无需安装 Python，首次运行会自动接管本机代理 `127.0.0.1:17890`）。
3. 在首页右上/左上卡片中：
   - **Residential VPN**：已安装点击「打开 VPN」并连接节点；新电脑未安装时按钮会自动显示「安装 VPN」，点击即可用内置安装包一键安装。
   - **订阅协同**：点击 **「选择客户端 .exe」** 绑定你平时用的 **Clash Verge / PPVPN / 任意二开客户端**，再点 **「探测免密端口」** 自动识别免密可用端口并应用。

---

## 核心功能使用说明

### 1. 应用分流（按 `.exe` 划分流量）
点击左侧一级菜单 **「❖ 应用分流」**，可单独为任意 `.exe` 指定出口（优先级高于全局网址模式）：

| 策略 | 效果说明 | 典型用法 |
| --- | --- | --- |
| **住宅 VPN** | 该软件全部流量走 Residential VPN 家庭 IP | 专开 `msedge.exe` 访问 `muse.ai` |
| **Clash / PPVPN 协同代理** | 该软件转发至你绑定的本地代理端口（离线自动回退直连） | `chrome.exe` / 开发工具走日常梯子 |
| **大陆 IP 直连 (GeoIP)** | 命中大陆 IP 直连，海外 IP 走住宅 VPN | 兼顾国内外访问的浏览器或客户端 |
| **全部直连** | 强制直连本机网卡，不经过任何代理 | `WeChat.exe`、网盘、音乐、下载器 |

添加方式：
- 点 **「从运行中的应用选择」** 直接挑正在运行的软件；
- 点 **「浏览 .exe」** 从硬盘选择任意程序；
- 在下方 **「最近活跃应用」** 标签或 **「实时日志」** 里选中任意记录一键添加；
- 规则表里直接切换下拉框即实时生效。

> 提示：应用分流适用于遵循 Windows 系统代理（或手动填写代理 `127.0.0.1:17890`）的桌面软件与浏览器。

### 2. 首页分流模式（未配置应用规则时的默认策略）
- **白名单模式（推荐）**：只有「规则管理 → 白名单」里的域名（默认含 `muse.ai` 及子域名）走住宅 VPN，其余流量直连或交由你开启的「订阅协同」代理处理。
- **大陆 IP 直连模式**：内置 `GeoIP2-CN`（7,062 条国内 IP 段）自动直连，其余海外站点走住宅 VPN；可点「更新 GeoIP2-CN」一键更新规则表。

### 3. 实时日志与快捷加规则
进入左侧 **「≡ 实时日志」**，可实时看到每条请求的 **来源应用 (`.exe`)、路由去向、目标域名和命中原因**：
- 双击某行可快速将该域名加入白名单；
- 选中某行点 **「+ 按应用分流 ▾」** 可直接给该 `.exe` 指定出口。

### 4. 开机自启、后台常驻与安全退出
- **后台运行**：点击窗口右上角 `X` 默认最小化到右下角 Jerry 小老鼠托盘图标继续后台分流；单击/双击托盘图标随时唤出。
- **开机自启**：在首页「系统信息」或「系统设置」页一键开关，开机后自动静默后台启动到托盘。
- **彻底退出不断网**：在托盘右键选择 **「停止分流并彻底退出」** 或首页关闭分流时，会弹出进度条自动关闭住宅 VPN、清空系统代理残留、平滑交接回 Clash / PPVPN 并实测本地网络连通性。

---

## 从源码运行与打包（可选）

需要 Python 3.12+：

```bash
pip install -r requirements.txt
python app.py
```

重新打包便携版 `.exe`（如需内置客户端安装包，请将安装包放入 `deps/` 目录）：

```bash
build_exe.bat
```

---

## Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

- **Privacy / Telemetry**: This program does not upload user traffic or personal data to any external server. All split-routing rules and logs remain local.
- **Release Signing**: Official release binaries are built from source via GitHub Actions on GitHub-hosted runners and signed through SignPath Foundation.
