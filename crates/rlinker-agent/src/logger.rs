//! 内存环形日志 + 日志设置（对齐 C# `linker.messenger.logger`：`LoggerApiController` + `ILoggerStore`）。
//!
//! C# 侧：
//! - `LoggerHelper.OnLogger += logger => { loggers.Add(logger); if (loggers.Count > loggerStore.LoggerSize) loggers.RemoveAt(0); }`
//! - `Get(LoggerPageParamInfo{Page,Size,Type})` / `Clear` / `GetConfig` → `LoggerSetParamInfo{LoggerType,Size}` / `SetConfig`
//!
//! Rust 侧接线：本模块实现 `dhrust::logs::ILog`（作为一路 sink 挂到 `CompositeLog`），
//! 与「控制台 + `Log/` 按天文件」并行——**不替换**既有日志落点，只额外缓冲最近 `log_size` 条给面板查。
//! `LoggerTypes`（0=DEBUG 1=INFO 2=WARNING 3=ERROR 4=FATAL）与 dhrust `LogLevel` 互转在本文件。

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};

use dhrust::logs::{CompositeLog, ConsoleLog, ILog, LogLevel, TextFileLog};
use rlinker_core::logger_ring::{
    LoggerEntry, LoggerPage, LoggerRing, LOGGER_DEBUG, LOGGER_ERROR, LOGGER_FATAL, LOGGER_INFO,
    LOGGER_WARNING,
};

/// dhrust `LogLevel` → C# `LoggerTypes` 数值。
pub fn logger_type_of(level: LogLevel) -> i32 {
    match level {
        LogLevel::Debug | LogLevel::All => LOGGER_DEBUG,
        LogLevel::Info => LOGGER_INFO,
        LogLevel::Warn => LOGGER_WARNING,
        LogLevel::Error => LOGGER_ERROR,
        LogLevel::Fatal | LogLevel::Off => LOGGER_FATAL,
    }
}

/// C# `LoggerTypes` 数值 → dhrust `LogLevel`（越界按 `Info`）。
pub fn log_level_of(logger_type: i32) -> LogLevel {
    match logger_type {
        LOGGER_DEBUG => LogLevel::Debug,
        LOGGER_INFO => LogLevel::Info,
        LOGGER_WARNING => LogLevel::Warn,
        LOGGER_ERROR => LogLevel::Error,
        LOGGER_FATAL => LogLevel::Fatal,
        _ => LogLevel::Info,
    }
}

/// 本地毫秒时间戳（C# `LoggerInfo.Time = DateTime.Now`）。
pub fn now_local_ms() -> i64 {
    let utc = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    utc + rlinker_rt::tz::local_tz_offset_seconds() * 1000
}

/// 内存日志仓库（C# `LoggerApiController.loggers` + `ILoggerStore`）：既是 `ILog` sink，也是 `/api/logger/*` 的数据源。
pub struct LoggerStore {
    ring: Mutex<LoggerRing>,
    /// C# `ILoggerStore.LoggerType`（`LoggerTypes` 数值）
    logger_type: AtomicI32,
    enabled: AtomicBool,
}

impl LoggerStore {
    /// 建仓库：`logger_type` = C# `LoggerTypes` 数值（0~4），`size` = 环形条数上限。
    pub fn new(logger_type: i32, size: usize) -> Arc<Self> {
        Arc::new(Self {
            ring: Mutex::new(LoggerRing::new(size)),
            logger_type: AtomicI32::new(logger_type),
            enabled: AtomicBool::new(true),
        })
    }

    /// C# `LoggerApiController.Get`：`type_filter < 0` 不过滤 → 时间降序 → 分页。
    pub fn page(&self, page: usize, size: usize, type_filter: i32) -> LoggerPage {
        self.ring
            .lock()
            .map(|r| r.page(page, size, type_filter))
            .unwrap_or(LoggerPage {
                page,
                size,
                type_: type_filter,
                count: 0,
                list: Vec::new(),
            })
    }

    /// C# `Clear`。
    pub fn clear(&self) {
        if let Ok(mut r) = self.ring.lock() {
            r.clear();
        }
    }

    /// 当前缓冲条数（诊断/测试用）。
    pub fn len(&self) -> usize {
        self.ring.lock().map(|r| r.len()).unwrap_or(0)
    }

    /// C# `ILoggerStore.LoggerType`。
    pub fn logger_type(&self) -> i32 {
        self.logger_type.load(Ordering::Relaxed)
    }

    /// C# `ILoggerStore.LoggerSize`。
    pub fn size(&self) -> usize {
        self.ring.lock().map(|r| r.size()).unwrap_or(0)
    }

    /// C# `SetLevel`：改级别并同步 dhrust 全局级别（C# 是在属性 setter 里写 `LoggerHelper.Instance.LoggerLevel`）。
    pub fn set_logger_type(&self, logger_type: i32) {
        self.logger_type.store(logger_type, Ordering::Relaxed);
        dhrust::logs::set_level(log_level_of(logger_type));
    }

    /// C# `SetSize`：只改上限（裁剪在下一次写入，照抄 C#）。
    pub fn set_size(&self, size: usize) {
        if let Ok(mut r) = self.ring.lock() {
            r.set_size(size);
        }
    }
}

impl ILog for LoggerStore {
    fn write(&self, level: LogLevel, message: &str) {
        let t = logger_type_of(level);
        if let Ok(mut r) = self.ring.lock() {
            r.push(LoggerEntry {
                level: t,
                time: now_local_ms(),
                content: message.to_string(),
            });
        }
    }

    fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    fn level(&self) -> LogLevel {
        log_level_of(self.logger_type.load(Ordering::Relaxed))
    }

    fn set_level(&self, level: LogLevel) {
        self.logger_type.store(logger_type_of(level), Ordering::Relaxed);
    }
}

/// 初始化日志（替代 `dhrust::logs::bridge::init`）：控制台 + `Log/` 按天文件 + **内存环形**。
///
/// 与 `bridge::init` 的差别只有多挂一路 sink（`store`），其余（`install_log_bridge` + `set_level`）一致。
pub fn init(dir: impl AsRef<Path>, store: Arc<LoggerStore>) {
    dhrust::logs::bridge::install_log_bridge();
    let logs: Vec<Arc<dyn ILog>> = vec![
        Arc::new(ConsoleLog::new()),
        TextFileLog::create(dir.as_ref()) as Arc<dyn ILog>,
        store.clone() as Arc<dyn ILog>,
    ];
    dhrust::logs::set_log(Arc::new(CompositeLog::new(logs)));
    dhrust::logs::set_level(log_level_of(store.logger_type()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_mapping_roundtrip_matches_csharp_logger_types() {
        for (t, l) in [
            (LOGGER_DEBUG, LogLevel::Debug),
            (LOGGER_INFO, LogLevel::Info),
            (LOGGER_WARNING, LogLevel::Warn),
            (LOGGER_ERROR, LogLevel::Error),
            (LOGGER_FATAL, LogLevel::Fatal),
        ] {
            assert_eq!(log_level_of(t), l);
            assert_eq!(logger_type_of(l), t);
        }
        // 越界回落 Info（不 panic）
        assert_eq!(log_level_of(99), LogLevel::Info);
    }

    #[test]
    fn store_pages_filters_and_trims_like_csharp_controller() {
        let store = LoggerStore::new(LOGGER_INFO, 3);
        assert_eq!(store.logger_type(), LOGGER_INFO);
        assert_eq!(store.size(), 3);
        assert_eq!(store.level(), LogLevel::Info);

        // 通过 ILog sink 写入（真实路径）：dhrust 级别 → C# LoggerTypes
        store.write(LogLevel::Info, "i1");
        store.write(LogLevel::Warn, "w1");
        store.write(LogLevel::Error, "e1");
        store.write(LogLevel::Info, "i2"); // 第 4 条 → 顶掉最旧的 i1
        assert_eq!(store.len(), 3);

        let all = store.page(1, 100, -1);
        assert_eq!(all.count, 3);
        let mut contents: Vec<&str> = all.list.iter().map(|x| x.content.as_str()).collect();
        contents.sort_unstable();
        assert_eq!(contents, vec!["e1", "i2", "w1"]);

        // Type 过滤 + 分页
        let infos = store.page(1, 10, LOGGER_INFO);
        assert_eq!(infos.count, 1);
        assert_eq!(infos.list[0].content, "i2");
        let warns = store.page(1, 10, LOGGER_WARNING);
        assert_eq!(warns.list[0].level, LOGGER_WARNING);

        // SetConfig：改级别（同步 dhrust 全局）+ 改上限
        store.set_logger_type(LOGGER_DEBUG);
        assert_eq!(store.logger_type(), LOGGER_DEBUG);
        assert_eq!(store.level(), LogLevel::Debug);
        store.set_size(2);
        assert_eq!(store.size(), 2);
        assert_eq!(store.len(), 3); // 裁剪在下一次写入（照抄 C#）
        store.write(LogLevel::Debug, "d1");
        assert_eq!(store.len(), 2);

        store.clear();
        assert_eq!(store.page(1, 10, -1).count, 0);
    }
}
