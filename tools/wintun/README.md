# wintun.dll（Windows 客户端虚拟网卡驱动）

- 文件：`wintun.dll`（427,552 字节）
  SHA-256 `E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE`
- 来源：WireGuard 官方 **Wintun 0.14.1（x64）**，与 C# 版 `linker` 仓库里的
  `src\linker\wintun-win-x64.dll`（及其发布包里的 `wintun.dll`）**是同一个文件**（逐字节同 SHA-256）。
- 许可证：Wintun 由 WireGuard LLC 发布，**GPL-2.0**。
- **谁需要它**：只有 **Windows 客户端**（`rlinker-agent`）创建虚拟网卡（TUN）时才用；
  服务端 `rlinker-signal` **不需要**；Linux 客户端用内核 `/dev/net/tun`，也不需要。
- **打包**：`tools\pack.ps1` 会用本目录的 `wintun.dll` 复制进 `dist\win-x64\`（全量包）与
  `dist\win-x64-client\`（纯客户端包），**服务端包 `dist\win-x64-server\` 不带**；
  打包结尾自检 `PACK-WINTUN-OK`（带 agent 的包必须有、服务端包必须没有）。
  也可 `-WintunDll <路径>` 临时指定别的来源。
- **运行期查找顺序**：`{exe 目录}\wintun.dll` → 环境变量 `RLINKER_WINTUN_DLL` → `PATH` / 系统目录。
  缺失时日志会明确报：`加载 wintun.dll 失败: 找不到指定的模块。 (os error 126)`
  （此时虚拟网卡 / 默认组网的 TUN 通道不可用，其余功能不受影响）。
