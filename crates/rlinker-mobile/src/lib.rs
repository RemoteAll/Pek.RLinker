//! 手机端（Android / 鸿蒙）FFI 入口：把 `rlinker-agent` 引擎链进 App 进程（第 202 步）。
//!
//! 设计（与桌面/无头共用同一套引擎与 HTTP API）：
//! - `rlinker_mobile_start(base_dir)`：设置部署根（配置 `rlinker-agent.config.json` / 日志 / 证书 /
//!   `signal.db` 都落在这），起后台线程跑 `rlinker_agent::run()`。
//!   引擎自带内嵌 HTTP 面板（默认 `127.0.0.1:61804`，令牌鉴权 `x-token` / 面板账号登录），
//!   Flutter 或原生层直接对它发 `/api/*`（与桌面面板同一套 API）。
//! - `rlinker_mobile_set_tun_fd(fd)`：平台层（Android `VpnService.Builder.establish()` /
//!   鸿蒙 `VpnExtensionAbility` 的 tun fd）拿到 fd 后交进来；随后
//!   `POST /api/vnet/device {"kind":"fd","name":"..."}` 启动虚拟网卡桥接
//!   （地址/路由由平台层 Builder 配置好，引擎不执行 `ip` / `netsh`）。
//! - ★ 接管后 fd 的生命周期归引擎：关闭虚拟网卡（`/api/vnet/device/close`）会 close 它。
//! - 手机端默认 `vnet_auto=false`、`upgrade_auto=false`（见 `rlinker-agent` 的 `parse_args`）。

use std::ffi::{c_char, CStr};
use std::sync::atomic::{AtomicBool, Ordering};

static STARTED: AtomicBool = AtomicBool::new(false);

fn cstr_to_string(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(p) };
    let t = s.to_string_lossy().trim().to_string();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

/// 启动内嵌 agent 引擎（幂等）。
///
/// `base_dir`：App 私有目录（UTF-8 C 字符串，非空），配置/日志/证书/DB 的部署根。
/// 返回：`0` = 已启动（或本来就在跑）；`-1` = 参数非法（空指针/空串/非 UTF-8）；`-2` = 线程创建失败。
///
/// 阻塞仅发生在后台线程里（`rlinker_agent::run()` 自带 tokio 多线程运行时）。
#[no_mangle]
pub extern "C" fn rlinker_mobile_start(base_dir: *const c_char) -> i32 {
    let Some(dir) = cstr_to_string(base_dir) else {
        return -1;
    };
    // 部署根：`dhrust::io::app_base_dir` 首选 `RLINKER_AGENT_BASE`
    std::env::set_var("RLINKER_AGENT_BASE", &dir);
    // 手机端没有 `/etc/machine-id`：machine-id 文件落在部署根下（`rt::sys_id` 读写它，
    // 空 → 登录 `machineKey` 为空 → 服务端报 `get machine key fail`）
    std::env::set_var(
        "RLINKER_MACHINE_ID_FILE",
        std::path::Path::new(&dir)
            .join("machine-id.txt")
            .display()
            .to_string(),
    );
    if STARTED.swap(true, Ordering::SeqCst) {
        return 0;
    }
    let res = std::thread::Builder::new()
        .name("rlinker-agent".to_string())
        .spawn(move || {
            if let Err(e) = rlinker_agent::run() {
                log::error!("rlinker-mobile：agent 引擎退出：{e}");
            }
        });
    match res {
        Ok(_) => 0,
        Err(e) => {
            STARTED.store(false, Ordering::SeqCst);
            log::error!("rlinker-mobile：起 agent 线程失败：{e}");
            -2
        }
    }
}

/// 把平台层拿到的 tun fd 交给引擎（Android `VpnService.Builder.establish()` 的 fd /
/// 鸿蒙 `VpnExtensionAbility` 的 tun fd）。`fd >= 0`。
///
/// 返回：`0` = 已登记；`-1` = fd 非法。
/// 之后用 HTTP `POST /api/vnet/device {"kind":"fd","name":"..."}` 启动虚拟网卡（引擎接管并负责关闭）。
#[no_mangle]
pub extern "C" fn rlinker_mobile_set_tun_fd(fd: i32) -> i32 {
    if fd < 0 {
        return -1;
    }
    rlinker_rt::tun::set_external_fd(fd);
    0
}

/// 引擎是否已启动（1/0）。
#[no_mangle]
pub extern "C" fn rlinker_mobile_started() -> i32 {
    if STARTED.load(Ordering::SeqCst) {
        1
    } else {
        0
    }
}

/// 取走尚未被 `create("fd")` 消费的 tun fd（供上层排查/回滚；没消费时 `close` 由平台层负责）。
/// 返回 `>=0` 的 fd；没有则 `-1`。
#[no_mangle]
pub extern "C" fn rlinker_mobile_take_tun_fd() -> i32 {
    rlinker_rt::tun::take_external_fd().unwrap_or(-1)
}

/// 库版本（静态 NUL 结尾字符串，仅供展示，不需要释放）。
#[no_mangle]
pub extern "C" fn rlinker_mobile_version() -> *const c_char {
    // 末尾带 \0
    static VER: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");
    VER.as_ptr() as *const c_char
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn cstr_and_fd_guards() {
        assert_eq!(rlinker_mobile_set_tun_fd(-1), -1);
        assert_eq!(rlinker_mobile_take_tun_fd(), -1);
        assert_eq!(rlinker_mobile_start(std::ptr::null()), -1);
        let empty = CString::new("  ").unwrap();
        assert_eq!(rlinker_mobile_start(empty.as_ptr()), -1);
        let v = unsafe { CStr::from_ptr(rlinker_mobile_version()) };
        assert!(!v.to_string_lossy().is_empty());
    }

    #[test]
    fn set_and_take_tun_fd_roundtrip() {
        assert_eq!(rlinker_mobile_set_tun_fd(42), 0);
        assert_eq!(rlinker_mobile_take_tun_fd(), 42);
        assert_eq!(rlinker_mobile_take_tun_fd(), -1, "取走后应清空（只能消费一次）");
    }
}
