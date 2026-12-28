//! 服务端运行期配置（`rlinker-signal.config.json`，exe 同目录，**自生成 / 自愈**；不进仓库、不进发布包）。
//!
//! 对齐 C# `configs/server.json`（`ServicePort` / `ApiPort` / `SignIn` / `WhiteList` / `Relay` …）与
//! `ConfigCommonInfo`（更新源 / 间隔 / 开关）：服务端全部可配项落这一个 JSON 文件。
//! 优先级：**命令行参数 > 配置文件 > 内置默认值**；面板「保存配置」写回该文件（部分热更新，监听项重启生效）。

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// 服务端配置（`#[serde(default)]`：旧文件缺字段自动补默认值）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SignalConfig {
    /// 监听地址（`--host`）
    pub host: String,
    /// 控制端口 TCP/UDP（C# `ServicePort`；默认 61802）
    pub control_port: u16,
    /// 信标 / STUN 端口 UDP+TCP（默认 61803）
    pub beacon_port: u16,
    /// 备用信令地址（C# `ConfigServerInfo.Hosts`；`17 Exp` 下发给客户端，客户端存为 `Hosts` 候选）
    pub hosts: Vec<String>,
    /// 中继节点监听端口（C# `Relay`；0 = 不启用）
    pub relay_port: u16,
    /// 中继节点 ID（C# `RelayServerConfigInfo.NodeId`，GUID 36 位大写；空 → 首次启动随机生成并落盘）
    pub relay_node_id: String,
    /// 中继节点名（C# `RelayServerConfigInfo.Name`，默认 `default`）
    pub relay_name: String,
    /// 中继主密钥（C# `RelayServerConfigInfo.MasterKey`，32 位小写 hex；空 → 首次启动随机生成并落盘）
    /// 节点对外分享的 `shareKey` / `shareKeyManager` 由它 + node_id + host 推导（改密钥后旧 shareKey 失效）
    pub relay_master_key: String,
    /// C# `RelayServerNodeInfo.Protocol`（`TunnelProtocolType`：1=Tcp、2=Udp；默认 1）
    pub relay_protocol: u8,
    /// 第 172 步：C# `RelayServerNodeStoreInfo.Public`（节点是否公开给非 super 客户端）
    ///
    /// C# 只能由管理员经 `2140 UpdateForward` 置位（默认 false → 非 super `GetNodes` 恒空）；
    /// 本项目默认 **true**（主控与节点同进程，开箱即能中继），可在面板/配置关掉。
    pub relay_public: bool,
    /// C# `RelayServerNodeInfo.Connections`（并发连接数上限；0 = 不限）
    pub relay_connections: i32,
    /// C# `RelayServerNodeInfo.Bandwidth`（带宽上限 MB/s；0 = 不限）
    pub relay_bandwidth: i32,
    /// C# `RelayServerNodeInfo.DataEachMonth`（每月流量 GB；0 = 不限）
    pub relay_data_each_month: i32,
    /// C# `RelayServerNodeInfo.DataRemain`（本月剩余字节）
    pub relay_data_remain: i64,
    /// 第 172 步：C# `RelayServerConfigInfo.DataMonth`（上次结算的月份 1..12，0 = 未结算过）
    pub relay_data_month: i32,
    /// C# `RelayServerNodeInfo.Url`（默认 `https://linker.snltty.com`）
    pub relay_url: String,
    /// C# `RelayServerNodeInfo.Logo`（默认 `https://linker.snltty.com/img/logo.png`）
    pub relay_logo: String,
    /// 内网穿透 HTTP Host 路由端口（C# `WebPort`；0 = 不启用）
    pub reverse_web_port: u16,
    /// SQLite 文件（登录记录 + 白名单；默认 `signal.db`）
    pub db: String,
    /// 离线登录记录清理天数（C# `SignInConfigServerInfo.CleanDays`，默认 7）
    pub sign_clean_days: i32,
    /// 超级管理口令（C# `SignInConfigServerInfo.SuperKey/SuperPassword`；公网部署务必改）
    pub super_key: String,
    pub super_password: String,
    /// 白名单（C# `server.json` 的 `WhiteList{Type,Value}`）
    pub wlist_type: String,
    pub wlist_value: String,
    /// 更新源 / 间隔 / 是否自动检查（C# `ConfigCommonInfo`）
    pub update_url: String,
    pub update_interval: u64,
    pub update_check: bool,
    /// C# `SignInConfigServerInfo.Enabled`（false → 拒所有登录 `"sign in disabled"`）
    pub sign_in_enabled: bool,
    /// C# `SignInConfigServerInfo.Anonymous`（false 且非 super → `"need sign key and password"`）
    pub sign_in_anonymous: bool,
    /// flow 上报地址（`ip:port`；`off` / 空 = 关闭）
    pub flow_report: String,
    /// 服务端管理面板端口（HTTP/HTTPS 同端口；默认 61805）
    pub web_port: u16,
    /// 面板 HTTPS（自签证书；默认开）
    pub web_tls: bool,
    /// 写进证书 SAN 的额外名字（域名 / 云主机公网 IP）
    pub web_tls_sans: Vec<String>,
    /// 面板登录账号 / 口令（口令空 → 启动时随机生成并落盘）
    pub web_user: String,
    pub web_password: String,
    /// 国家过滤（C# `server.json` 的 `GeoRegistry{Url, WhiteCountry, BlackCountry, BlackMessengers}`，第 148 步）：
    /// 控制端口读到首字节 `ResolverType` 后用来源 IP 查 APNIC 网段国家；三条件全满足才拦（见 `core::country`）
    pub geo_registry: rlinker_core::country::GeoRegistryInfo,
    /// 第 170 步：C# `ConfigActionInfo.SignInActionUrl`（`server.json` 的 `Action.SignInActionUrl`）：
    /// 登录动作验证地址。非空时：登录 args 的 `SNLTTY_ACTION_ARGS` 不能为空，且要把它当 JSON 把
    /// `JsonArg{Signin{…}}` 塞进去 POST 到该地址，回 `ok` 才放行。空 = 不验证（默认）。
    pub action_signin_url: String,
    /// 第 171 步：C# `ConfigActionInfo.RelayActionUrl`（中继动作验证：`2103 Ask` 时 POST `JsonArg{Signin(from),Relay{…}}`）。
    /// 空 = 不验证。
    pub action_relay_url: String,
    /// 第 171 步：C# `ConfigActionInfo.ReverseActionUrl`（穿透动作验证：`2349 StartForward` 时 POST `JsonArg{Signin(cache),Reverse{…}}`）。
    /// 空 = 不验证。
    pub action_reverse_url: String,
}

impl Default for SignalConfig {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            control_port: 61802,
            beacon_port: 61803,
            hosts: Vec::new(),
            relay_port: 0,
            // 中继节点身份：C# 首次运行由 `Guid.NewGuid()` / `Guid.Md5()` 生成并写入 server.json；
            // 这里空串由 `load_or_init` 补随机值并落盘（重启不变，shareKey 稳定）
            relay_node_id: String::new(),
            relay_name: "default".to_string(),
            relay_master_key: String::new(),
            // C# `RelayServerNodeInfo` 的类默认值（Protocol = Tcp、Url/Logo 指 snltty.com）
            relay_protocol: 1,
            relay_public: true,
            relay_connections: 0,
            relay_bandwidth: 0,
            relay_data_each_month: 0,
            relay_data_remain: 0,
            relay_data_month: 0,
            relay_url: "https://linker.snltty.com".to_string(),
            relay_logo: "https://linker.snltty.com/img/logo.png".to_string(),
            reverse_web_port: 0,
            db: "signal.db".to_string(),
            sign_clean_days: crate::sign_store::DEFAULT_CLEAN_DAYS,
            // 对齐 C# Release（`SignInConfigServerInfo` 的 `#else` 分支）：默认不写死弱口令，首次启动随机生成
            // （C# DEBUG 才是 snltty）；空串由 `load_or_init` 补随机值并写盘。
            super_key: String::new(),
            super_password: String::new(),
            wlist_type: "ifdian".to_string(),
            wlist_value: String::new(),
            // 偏差（有意）：C# 默认指向作者服务器（static.snltty.com / linker.snltty.com）；
            // 本项目不自带第三方外连：默认不检查更新（update_url 空 + update_check=false）、flow 上报关（off），
            // 需要时在面板/配置里填自己的地址。
            update_url: rlinker_rt::updater::DEFAULT_UPDATE_URL.to_string(),
            update_interval: rlinker_rt::updater::DEFAULT_UPDATE_INTERVAL_SECONDS,
            update_check: false,
            sign_in_enabled: true,
            sign_in_anonymous: true,
            flow_report: "off".to_string(),
            web_port: 61805,
            web_tls: true,
            web_tls_sans: Vec::new(),
            web_user: "admin".to_string(),
            web_password: String::new(),
            geo_registry: rlinker_core::country::GeoRegistryInfo::default(),
            action_signin_url: String::new(),
            action_relay_url: String::new(),
            action_reverse_url: String::new(),
        }
    }
}

/// 配置路径：**部署根** `rlinker-signal.config.json`（与 agent 的 `rlinker-agent.config.json` 同处；
/// 影子目录下也落真实部署根，见 `crate::web::base_dir`）。
pub fn config_path() -> PathBuf {
    crate::web::base_dir().join("rlinker-signal.config.json")
}

/// 第 154 步：把 `SignalConfig` 的 `relay_*` 映射成 `RelayMaster` 用的节点属性（C# `RelayServerNodeInfo`）。
pub fn relay_node_cfg_of(cfg: &SignalConfig) -> crate::control::RelayNodeCfg {
    crate::control::RelayNodeCfg {
        protocol: cfg.relay_protocol,
        public: cfg.relay_public,
        connections: cfg.relay_connections,
        bandwidth: cfg.relay_bandwidth,
        data_each_month: cfg.relay_data_each_month,
        data_remain: cfg.relay_data_remain,
        data_month: cfg.relay_data_month,
        url: cfg.relay_url.clone(),
        logo: cfg.relay_logo.clone(),
    }
}


/// 读配置（自愈）：
/// - 文件不存在 → 内置默认值；解析失败 → 告警 + 默认值；
/// - 缺字段 → `#[serde(default)]` 补默认；
/// - 面板口令为空 → 随机 16 hex（打印到日志）；
/// - 写回文件（首次生成 / 补口令 / 补缺字段），失败的只告警不退出。
pub fn load_or_init() -> SignalConfig {
    let path = config_path();
    let mut cfg = match std::fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<SignalConfig>(&text) {
            Ok(c) => {
                log::info!("已加载配置：{}", path.display());
                c
            }
            Err(e) => {
                log::warn!(
                    "配置文件解析失败（{}），改用默认值（原文件将被覆盖）：{e}",
                    path.display()
                );
                SignalConfig::default()
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            log::info!("未找到配置文件，按默认值生成：{}", path.display());
            SignalConfig::default()
        }
        Err(e) => {
            log::warn!("读配置文件失败（{}），改用默认值：{e}", path.display());
            SignalConfig::default()
        }
    };
    if cfg.web_user.trim().is_empty() {
        cfg.web_user = "admin".to_string();
    }
    if cfg.web_password.trim().is_empty() {
        cfg.web_password = format!("{:016x}", rand::random::<u64>());
        log::warn!(
            "服务端面板未设口令，已随机生成：账号 {} / 口令 {}（已写入 {}）",
            cfg.web_user,
            cfg.web_password,
            path.display()
        );
    }
    if cfg.db.trim().is_empty() {
        cfg.db = "signal.db".to_string();
    }
    if cfg.relay_name.trim().is_empty() {
        cfg.relay_name = "default".to_string();
    }
    if cfg.relay_node_id.trim().is_empty() {
        // C# `RelayServerNodeInfo.NodeId = Guid.NewGuid().ToString().ToUpper()`
        let a = rand::random::<u32>();
        let b = rand::random::<u16>();
        let c = rand::random::<u16>();
        let d = rand::random::<u16>();
        let e = (rand::random::<u64>() & 0xffff_ffff_ffff) as u64;
        cfg.relay_node_id = format!("{a:08X}-{b:04X}-{c:04X}-{d:04X}-{e:012X}");
        log::info!("已生成中继节点 ID（写入 {}）：{}", path.display(), cfg.relay_node_id);
    }
    if cfg.relay_master_key.trim().is_empty() {
        // C# `RelayServerConfigInfo.MasterKey = Guid.NewGuid().ToString().Md5()`（32 位小写 hex）
        cfg.relay_master_key = format!(
            "{:08x}{:08x}{:08x}{:08x}",
            rand::random::<u32>(),
            rand::random::<u32>(),
            rand::random::<u32>(),
            rand::random::<u32>()
        );
        log::info!("已生成中继主密钥（写入 {}）：{}", path.display(), cfg.relay_master_key);
    }
    if cfg.super_key.trim().is_empty() || cfg.super_password.trim().is_empty() {
        cfg.super_key = format!("{:016X}{:016X}", rand::random::<u64>(), rand::random::<u64>());
        cfg.super_password = format!("{:016X}{:016X}", rand::random::<u64>(), rand::random::<u64>());
        log::warn!(
            "已随机生成超级管理口令（写入 {}）：super_key={} super_password={}",
            path.display(),
            cfg.super_key,
            cfg.super_password
        );
    }
    if let Err(e) = save(&cfg) {
        log::warn!("写配置文件失败（{e}）");
    }
    cfg
}

/// 写配置（pretty JSON，无 BOM）。
pub fn save(cfg: &SignalConfig) -> Result<(), String> {
    let path = config_path();
    let text = serde_json::to_string_pretty(cfg).map_err(|e| format!("序列化配置失败：{e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写 {} 失败：{e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_matches_documented_defaults() {
        let c = SignalConfig::default();
        assert_eq!(c.host, "0.0.0.0");
        assert_eq!(c.control_port, 61802);
        assert_eq!(c.beacon_port, 61803);
        assert_eq!(c.relay_port, 0);
        assert_eq!(c.reverse_web_port, 0);
        assert_eq!(c.db, "signal.db");
        assert_eq!(c.sign_clean_days, 7);
        assert_eq!(c.web_port, 61805);
        assert!(c.web_tls);
        assert_eq!(c.web_user, "admin");
        assert!(c.sign_in_enabled && c.sign_in_anonymous);
        // 默认不向第三方外连：更新源空、不自动检查、flow 上报 off
        assert_eq!(c.update_url, "");
        assert!(!c.update_check);
        assert_eq!(c.flow_report, "off");
        // 对齐 C# Release：默认不写死超管口令（由 load_or_init 随机生成）
        assert_eq!(c.super_key, "");
        assert_eq!(c.super_password, "");
        // 第 154 步：C# `RelayServerNodeInfo` 的类默认值（Protocol = Tcp(1)、Url/Logo 指 snltty.com、其余 0）
        assert_eq!(c.relay_protocol, 1, "TunnelProtocolType.Tcp");
        assert_eq!(c.relay_connections, 0);
        assert_eq!(c.relay_bandwidth, 0);
        assert_eq!(c.relay_data_each_month, 0);
        assert_eq!(c.relay_data_remain, 0);
        assert_eq!(c.relay_url, "https://linker.snltty.com");
        assert_eq!(c.relay_logo, "https://linker.snltty.com/img/logo.png");
        // 映射到 `RelayMaster` 的节点属性
        let n = relay_node_cfg_of(&c);
        assert_eq!(n.protocol, 1);
        assert_eq!(n.url, "https://linker.snltty.com");
        assert_eq!(n.logo, "https://linker.snltty.com/img/logo.png");
        // 旧配置文件（没有 relay_* 新字段）→ 自动补默认值
        let old: SignalConfig =
            serde_json::from_str(r#"{"relay_name":"n1","relay_port":18080}"#).unwrap();
        assert_eq!(old.relay_name, "n1");
        assert_eq!(old.relay_protocol, 1);
        assert_eq!(old.relay_url, "https://linker.snltty.com");
    }

    #[test]
    fn partial_json_fills_missing_fields_with_defaults() {
        let c: SignalConfig = serde_json::from_str(r#"{"control_port":62000,"web_tls":false}"#).unwrap();
        assert_eq!(c.control_port, 62000);
        assert!(!c.web_tls);
        // 缺字段回落默认
        assert_eq!(c.beacon_port, 61803);
        assert_eq!(c.web_port, 61805);
        assert_eq!(c.db, "signal.db");
        assert_eq!(c.super_key, "");
    }

    #[test]
    fn config_roundtrip_all_fields() {
        let mut c = SignalConfig::default();
        c.host = "127.0.0.1".into();
        c.control_port = 62002;
        c.beacon_port = 62003;
        c.relay_port = 62010;
        c.reverse_web_port = 62011;
        c.db = "x.db".into();
        c.sign_clean_days = 30;
        c.super_key = "k".into();
        c.super_password = "p".into();
        c.wlist_type = "t".into();
        c.wlist_value = "v".into();
        c.update_url = "http://u".into();
        c.update_interval = 120;
        c.update_check = false;
        c.sign_in_enabled = false;
        c.sign_in_anonymous = false;
        c.flow_report = "off".into();
        c.web_port = 62005;
        c.web_tls = false;
        c.web_tls_sans = vec!["1.2.3.4".into()];
        c.web_user = "root".into();
        c.web_password = "secret".into();
        let s = serde_json::to_string(&c).unwrap();
        let back: SignalConfig = serde_json::from_str(&s).unwrap();
        assert_eq!(back.host, "127.0.0.1");
        assert_eq!(back.control_port, 62002);
        assert_eq!(back.beacon_port, 62003);
        assert_eq!(back.relay_port, 62010);
        assert_eq!(back.reverse_web_port, 62011);
        assert_eq!(back.db, "x.db");
        assert_eq!(back.sign_clean_days, 30);
        assert_eq!(back.super_key, "k");
        assert_eq!(back.super_password, "p");
        assert_eq!(back.wlist_type, "t");
        assert_eq!(back.wlist_value, "v");
        assert_eq!(back.update_url, "http://u");
        assert_eq!(back.update_interval, 120);
        assert!(!back.update_check);
        assert!(!back.sign_in_enabled);
        assert!(!back.sign_in_anonymous);
        assert_eq!(back.flow_report, "off");
        assert_eq!(back.web_port, 62005);
        assert!(!back.web_tls);
        assert_eq!(back.web_tls_sans, vec!["1.2.3.4".to_string()]);
        assert_eq!(back.web_user, "root");
        assert_eq!(back.web_password, "secret");
    }
}
