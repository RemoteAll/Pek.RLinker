//! C# `linker.messenger.updater\UpdaterClientTransfer.cs`（客户端侧更新状态机）。
//!
//! - `GetUpdateInfo`（`2620 UpdateServer186`，`SendReply`）：同步服务端更新状态；`Sync2Server`（本机或服务端）
//!   且 `ServerVersion != APP_VERSION` → `UpdaterHelper.Confirm`；
//! - `UpdateTask`（`TimerHelper.SetIntervalLong(action, () => 活跃 5s 内 ? 3000 : 15000)`，**先跑一次**再定时）：
//!   `updateInfo.Updated` 时把状态经 `2615 UpdateForward170` 发给 15s 内订阅过的机，再 `Update(updateInfo)` 入本地表；
//! - `Update(UpdaterInfo)`（2602 入站）/ `Update(UpdaterInfo170)`（2616）/ `Subscribe(machineId)`（2610）/
//!   `Subscribe()`（自己正在下载/解压就通告）/ `Confirm` / `Check`（2612）。
//!
//! 与 `UpdaterHelper`（`rlinker_rt::updater`）共享同一份 `UpdaterState`（C# `UpdaterHelper.updateInfo`
//! 与 `UpdaterClientTransfer.updateInfo` 是同一个对象）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rlinker_core::signin_signal::APP_VERSION;
use rlinker_core::updater_signal::{
    UpdaterClientInfo170, UpdaterInfo, UpdaterInfo170, UPDATER_STATUS_CHECKED,
    UPDATER_STATUS_DOWNLOADING, UPDATER_STATUS_EXTRACTING,
};
use rlinker_rt::signaling::SignalClient;
use rlinker_rt::updater::{UpdaterHelper, UpdaterState};

/// C# `Environment.TickCount64` 的等价物（只用于差值，绝对值无所谓）。
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 客户端更新状态（`Clone` 共享同一份；对齐 C# `UpdaterClientTransfer`）。
#[derive(Clone)]
pub struct UpdaterClient {
    inner: Arc<Mutex<Inner>>,
    /// 与 `UpdaterHelper` 共享的 `UpdaterInfo`（C# 同一个对象）
    state: Arc<Mutex<UpdaterState>>,
    helper: UpdaterHelper,
    /// C# `ISignInClientStore.Id`（本机机 ID；配置留空时服务端首次登录分配 → `set_machine_id` 热更新）
    my_id: Arc<Mutex<String>>,
}

struct Inner {
    /// C# `updateInfos`：机 ID → 更新状态
    update_infos: HashMap<String, UpdaterInfo170>,
    /// C# `subscribes`：机 ID → `LastTicksManager`（创建时 = 当时时刻）
    subscribes: HashMap<String, i64>,
    /// C# `lastTicksManager`（`UpdateTask` 用来决定 3s / 15s 间隔）
    last_ticks: i64,
    /// C# `VersionManager`（每次 `Update(...)` 自增；`/api/updater/list` 的 `hash_code`）
    version: u64,
    /// C# `UpdaterClientStore.Info.Sync2Server`（默认 false）
    sync2_server: bool,
}

impl UpdaterClient {
    pub fn new(state: Arc<Mutex<UpdaterState>>, helper: UpdaterHelper, my_id: String) -> Self {
        let now = now_ms();
        Self {
            inner: Arc::new(Mutex::new(Inner {
                update_infos: HashMap::new(),
                subscribes: HashMap::new(),
                last_ticks: now,
                version: 0,
                sync2_server: false,
            })),
            state,
            helper,
            my_id: Arc::new(Mutex::new(my_id)),
        }
    }

    pub fn my_id(&self) -> String {
        self.my_id.lock().unwrap().clone()
    }

    /// 更新本机机 ID（C# `signInClientStore.SetId`：服务端首次分配后写回）。
    pub fn set_machine_id(&self, id: &str) {
        if !id.is_empty() {
            *self.my_id.lock().unwrap() = id.to_string();
        }
    }

    /// C# `Get()`：所有客户端的更新状态（拷贝）。
    pub fn get(&self) -> HashMap<String, UpdaterInfo170> {
        self.inner.lock().unwrap().update_infos.clone()
    }

    /// C# `UpdaterApiController.GetCurrent`：本机在 `updateInfos` 里的那条（没有 → `None`）。
    pub fn get_current(&self) -> Option<UpdaterInfo170> {
        self.inner
            .lock()
            .unwrap()
            .update_infos
            .get(&self.my_id())
            .cloned()
    }

    /// C# `VersionManager.Value`。
    pub fn version(&self) -> u64 {
        self.inner.lock().unwrap().version
    }

    pub fn sync2_server(&self) -> bool {
        self.inner.lock().unwrap().sync2_server
    }

    pub fn set_sync2_server(&self, v: bool) {
        self.inner.lock().unwrap().sync2_server = v;
    }

    /// C# `UpdaterInfo.Update()`（`counter++`）。
    pub fn touch(&self) {
        self.state.lock().unwrap().touch();
    }

    /// C# `UpdaterApiController.SetInterval` → `IUpdaterCommonStore.SetInterval`。
    pub fn set_interval(&self, sec: u64) {
        self.helper.set_interval(sec);
    }

    /// C# `IUpdaterCommonStore.UpdateIntervalSeconds`。
    pub fn interval_seconds(&self) -> u64 {
        self.helper.interval_seconds()
    }

    /// C# `Update(UpdaterInfo)`（`2602 Update` 入站 / `UpdateTask` 回灌）：
    /// `MachineId` 非空才入表，并 `Version.Increment()`。
    pub fn update(&self, info: &UpdaterInfo) {
        let Some(mid) = info
            .machine_id
            .clone()
            .filter(|m| !m.trim().is_empty())
        else {
            return;
        };
        let _info = UpdaterInfo170 {
            machine_id: Some(mid.clone()),
            version: info.version.clone(),
            status: info.status,
            length: info.length,
            current: info.current,
            server_version: None,
            sync2_server: false,
        };
        let mut g = self.inner.lock().unwrap();
        g.update_infos.insert(mid, _info);
        g.version = g.version.wrapping_add(1);
    }

    /// C# `Update(UpdaterInfo170)`（`2616 Update170` 入站）。
    pub fn update170(&self, info: &UpdaterInfo170) {
        let Some(mid) = info
            .machine_id
            .clone()
            .filter(|m| !m.trim().is_empty())
        else {
            return;
        };
        let mut g = self.inner.lock().unwrap();
        g.update_infos.insert(mid, info.clone());
        g.version = g.version.wrapping_add(1);
    }

    /// C# `Subscribe(string machineId)`（`2610 Subscribe` 入站 / API）：登记订阅；
    /// 新出现时 `updateInfo.Update()`；距离上次订阅 > 60s 再 `Update()` 一次。
    pub fn subscribe_machine(&self, machine_id: &str) {
        let now = now_ms();
        // 先拿 `inner`、放开后再动 `state`（锁序统一：state → inner，避免和 `get_update_info` 互锁）
        let (newly, need_update) = {
            let mut g = self.inner.lock().unwrap();
            let existed = g.subscribes.contains_key(machine_id);
            if !existed {
                g.subscribes.insert(machine_id.to_string(), now);
            }
            let last = *g.subscribes.get(machine_id).unwrap_or(&now);
            let need = now - last > 60_000;
            g.subscribes.insert(machine_id.to_string(), now);
            g.last_ticks = now;
            (!existed, need)
        };
        // C#：新加时 `updateInfo.Update()` 一次、超过 60s 时再一次；两者都只是 `counter++`，
        // 而 `Updated` 只看「是否 > 0」，所以合并成一次等价。
        if newly || need_update {
            self.state.lock().unwrap().touch();
        }
    }

    /// C# `Subscribe()`（无参，`UpdaterApiController.Subscribe` 调）：正在下载/解压时，
    /// 把自己的状态塞进本地表并 `Version.Increment()`。
    pub fn subscribe_self(&self) {
        let info = {
            let mut s = self.state.lock().unwrap();
            if s.status == UPDATER_STATUS_DOWNLOADING || s.status == UPDATER_STATUS_EXTRACTING {
                s.machine_id = Some(self.my_id());
                Some(s.to_info())
            } else {
                None
            }
        };
        if let Some(info) = info {
            self.update(&info);
            let mut g = self.inner.lock().unwrap();
            g.version = g.version.wrapping_add(1);
        }
    }

    /// C# `Confirm(string version)` → `UpdaterHelper.Confirm`。
    pub fn confirm(&self, version: &str) {
        self.helper.confirm(version);
    }

    /// C# `Check()`：立刻查一次（不等 `UpdateTask` 的间隔）。
    pub fn check(&self, signal: &SignalClient) {
        let me = self.clone();
        let sig = signal.clone();
        tokio::spawn(async move {
            me.get_update_info(&sig).await;
        });
    }

    /// C# `GetUpdateInfo()`（`2620 UpdateServer186`）：
    /// 1. 本机 `Status > Checked`（已在下载/解压）→ 直接返回；
    /// 2. 服务端状态 < `Downloading` 且本机也 < `Downloading` → 抄服务端的 `Status` / `Version` 并 `Update()`；
    /// 3. 本机 < `Downloading` 且（本机或服务端开了 `Sync2Server`）且 `ServerVersion != APP_VERSION` → `Confirm`。
    pub async fn get_update_info(&self, signal: &SignalClient) {
        if self.state.lock().unwrap().status > UPDATER_STATUS_CHECKED {
            return;
        }
        let Some(info) = signal.updater_update_server186().await else {
            return;
        };
        let need_confirm = {
            let mut s = self.state.lock().unwrap();
            if info.status < UPDATER_STATUS_DOWNLOADING && s.status < UPDATER_STATUS_DOWNLOADING {
                s.set_status(info.status);
                s.version = info.version.clone();
                s.touch();
            }
            let sync2 = self.inner.lock().unwrap().sync2_server || info.sync2_server;
            s.status < UPDATER_STATUS_DOWNLOADING
                && sync2
                && info.server_version.as_deref() != Some(APP_VERSION)
        };
        if need_confirm {
            let v = info.server_version.clone().unwrap_or_default();
            log::info!("updater GetUpdateInfo：服务端版本 {v:?} != 本机 {APP_VERSION} → Confirm");
            self.helper.confirm(&v);
        }
    }

    /// C# `UpdateTask()`：`TimerHelper.SetIntervalLong(async () => { await GetUpdateInfo(); if (Updated) … },
    /// () => lastTicksManager.DiffLessEqual(5000) ? 3000 : 15000)`——**先跑一次**再按间隔（每轮重算）。
    pub fn spawn_update_task(&self, signal: SignalClient) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                me.get_update_info(&signal).await;
                me.flush_updates(&signal).await;
                let delay = {
                    let g = me.inner.lock().unwrap();
                    if now_ms() - g.last_ticks <= 5000 {
                        3000
                    } else {
                        15000
                    }
                };
                tokio::time::sleep(Duration::from_millis(delay as u64)).await;
            }
        });
    }

    /// `UpdateTask` 里的 `if (updateInfo.Updated) { … }`：补 `MachineId` → 给 15s 内订阅过的机
    /// `2615 UpdateForward170`（`Info` 只带 4 个字段，C# 原样）→ `Update(updateInfo)` 入本地表。
    async fn flush_updates(&self, signal: &SignalClient) {
        if !self.state.lock().unwrap().take_updated() {
            return;
        }
        let info = {
            let mut s = self.state.lock().unwrap();
            s.machine_id = Some(self.my_id());
            s.to_info()
        };
        let targets: Vec<String> = {
            let g = self.inner.lock().unwrap();
            let now = now_ms();
            g.subscribes
                .iter()
                .filter(|(_, v)| now - **v <= 15000)
                .map(|(k, _)| k.clone())
                .collect()
        };
        if !targets.is_empty() {
            let payload = UpdaterClientInfo170 {
                to_machines: targets,
                info: UpdaterInfo170 {
                    machine_id: info.machine_id.clone(),
                    version: None,
                    status: info.status,
                    length: info.length,
                    current: info.current,
                    server_version: None,
                    sync2_server: false,
                },
            };
            if !signal.updater_update_forward170(&payload).await {
                log::debug!("updater UpdateForward170 发送失败（连接已断）");
            }
        }
        self.update(&info);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rlinker_rt::updater::UpdaterConfig;

    fn mk_client(dir: &std::path::Path) -> UpdaterClient {
        let state = Arc::new(Mutex::new(UpdaterState::default()));
        let cfg = Arc::new(Mutex::new(UpdaterConfig {
            update_url: "http://127.0.0.1:1/none".to_string(),
            interval_seconds: 3600,
            check_update: false,
        }));
        let helper = UpdaterHelper::new(state.clone(), cfg, dir.to_path_buf());
        UpdaterClient::new(state, helper, "ME".to_string())
    }

    /// C# `Update(UpdaterInfo)` / `Update(UpdaterInfo170)`：`MachineId` 非空才入表，每次 +1 版本；
    /// 空 `MachineId` 忽略（不清版本）。
    #[test]
    fn update_inserts_and_bumps_version_like_csharp() {
        let tmp = std::env::temp_dir().join(format!("rlinker-updc-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let c = mk_client(&tmp);
        assert_eq!(c.version(), 0);
        assert!(c.get().is_empty());

        c.update(&UpdaterInfo {
            machine_id: Some("B".to_string()),
            version: Some("1.0.0".to_string()),
            status: 3,
            length: 100,
            current: 40,
            ..Default::default()
        });
        assert_eq!(c.version(), 1);
        let b = c.get().remove("B").expect("B 应入表");
        assert_eq!(b.version.as_deref(), Some("1.0.0"));
        assert_eq!(b.status, 3);
        assert_eq!(b.length, 100);
        assert_eq!(b.current, 40);
        assert!(!b.sync2_server, "Update(UpdaterInfo) 转 170 时不带 Sync2Server");

        // 空 MachineId → 忽略（C# `IsNullOrWhiteSpace(info.MachineId)` → 不入表）
        c.update(&UpdaterInfo::default());
        assert_eq!(c.version(), 1, "空 MachineId 不加版本");
        assert_eq!(c.get().len(), 1);

        // Update170：原样入表 + 版本 +1
        c.update170(&UpdaterInfo170 {
            machine_id: Some("C".to_string()),
            version: Some("2.0.0".to_string()),
            status: 2,
            length: 0,
            current: 0,
            server_version: Some("v2.0.22".to_string()),
            sync2_server: true,
        });
        assert_eq!(c.version(), 2);
        let cc = c.get().remove("C").unwrap();
        assert_eq!(cc.status, 2);
        assert!(cc.sync2_server, "Update170 原样保留字段");
        // 空 MachineId → 忽略
        c.update170(&UpdaterInfo170::default());
        assert_eq!(c.version(), 2);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// C# `Subscribe(machineId)`：新订阅 → `updateInfo.Update()`；60s 内再订阅不再 `Update()`；
    /// 超过 60s → 再 `Update()` 一次；同时刷新 `lastTicksManager`（决定 `UpdateTask` 3s 间隔）。
    #[test]
    fn subscribe_machine_matches_csharp() {
        let tmp = std::env::temp_dir().join(format!("rlinker-updc2-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let c = mk_client(&tmp);
        // 新订阅 → 一次变化
        c.subscribe_machine("B");
        assert!(c.state.lock().unwrap().take_updated(), "新订阅应 Update() 一次");
        // 60s 内再订阅 → 不再 Update()
        c.subscribe_machine("B");
        assert!(!c.state.lock().unwrap().take_updated(), "60s 内不重复 Update()");
        // 把它当成 61s 前订阅的 → 需要 Update()
        {
            let mut g = c.inner.lock().unwrap();
            g.subscribes.insert("B".to_string(), now_ms() - 61_000);
        }
        c.subscribe_machine("B");
        assert!(c.state.lock().unwrap().take_updated(), "> 60s 应再 Update()");
        // last_ticks 被刷新 → 5s 内（UpdateTask 用 3s 间隔）
        {
            let g = c.inner.lock().unwrap();
            assert!(now_ms() - g.last_ticks <= 5000);
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// C# `Subscribe()`：只有正在下载/解压（`Downloading`/`Extracting`）时才把自己的状态入表并再 +1 版本。
    #[test]
    fn subscribe_self_only_when_downloading_or_extracting() {
        let tmp = std::env::temp_dir().join(format!("rlinker-updc3-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let c = mk_client(&tmp);
        c.state.lock().unwrap().set_status(2); // Checked
        c.subscribe_self();
        assert!(c.get().is_empty(), "Checked 时不上报");
        assert_eq!(c.version(), 0);

        c.state.lock().unwrap().set_status(UPDATER_STATUS_DOWNLOADING);
        c.subscribe_self();
        assert_eq!(c.version(), 2, "Update(updateInfo) 一次 + Subscribe() 再 +1");
        let me = c.get_current().expect("自己的状态应在表里");
        assert_eq!(me.machine_id.as_deref(), Some("ME"));
        assert_eq!(me.status, UPDATER_STATUS_DOWNLOADING);

        c.state.lock().unwrap().set_status(UPDATER_STATUS_EXTRACTING);
        c.subscribe_self();
        assert_eq!(c.get_current().unwrap().status, UPDATER_STATUS_EXTRACTING);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// `Sync2Server` 开关：默认关、可设。
    #[test]
    fn sync2_server_flag_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("rlinker-updc4-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let c = mk_client(&tmp);
        assert!(!c.sync2_server(), "C# `UpdaterConfigClientInfo.Sync2Server` 默认 false");
        c.set_sync2_server(true);
        assert!(c.sync2_server());
        // C# `UpdaterApiController.SetInterval` → `IUpdaterCommonStore.SetInterval`
        //（Rust 端是内存配置：无运行期配置文件）
        assert_eq!(c.interval_seconds(), 3600, "mk_client 传的 interval_seconds");
        c.set_interval(120);
        assert_eq!(c.interval_seconds(), 120);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
