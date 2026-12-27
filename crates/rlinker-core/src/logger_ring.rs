//! 内存环形日志（对齐 C# `linker.messenger.logger`：`LoggerApiController` 的 `List<LoggerInfo> loggers`）。
//!
//! C# 对应实现（`E:\GitHub\linker\src\linker.messenger.logger\LoggerApiController.cs`）：
//!
//! ```csharp
//! LoggerHelper.Instance.OnLogger += (LoggerInfo logger) => {
//!     loggers.Add(logger);
//!     if (loggers.Count > loggerStore.LoggerSize) loggers.RemoveAt(0);
//! };
//! // Get：Type >= 0 过滤 → OrderByDescending(Time) → Skip((Page-1)*Size).Take(Size)
//! ```
//!
//! 语义要点（照抄，不做"更合理"的改写）：
//! - 上限只在**写入时**裁（`push` 后 `while len > size { pop_front }`）——`set_size` 本身不立即裁剪；
//! - `page` 的 `type_filter < 0` = 不过滤；`count` 是**过滤后**的总数（不受分页影响）；
//! - `LoggerInfo.Time` 是 C# `DateTime.Now`，这里用本地毫秒时间戳（`AgentConfig` 侧统一用 `now_local_ms`）。

use std::collections::VecDeque;

/// C# `LoggerTypes.DEBUG`
pub const LOGGER_DEBUG: i32 = 0;
/// C# `LoggerTypes.INFO`
pub const LOGGER_INFO: i32 = 1;
/// C# `LoggerTypes.WARNING`
pub const LOGGER_WARNING: i32 = 2;
/// C# `LoggerTypes.ERROR`
pub const LOGGER_ERROR: i32 = 3;
/// C# `LoggerTypes.FATAL`
pub const LOGGER_FATAL: i32 = 4;

/// C# `ConfigCommonInfo.LoggerSize` 默认值
/// （`E:\GitHub\linker\src\linker.messenger.store.file\logger\Config.cs:22` = 100）。
pub const DEFAULT_LOGGER_SIZE: usize = 100;

/// 一条内存日志（C# `LoggerInfo{ Type, Time, Content }`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoggerEntry {
    /// C# `LoggerTypes`（0=DEBUG 1=INFO 2=WARNING 3=ERROR 4=FATAL）
    pub level: i32,
    /// 时间（本地毫秒时间戳；C# 是 `DateTime.Now`）
    pub time: i64,
    /// 正文（C# `Content`）
    pub content: String,
}

/// C# `LoggerPageInfo{ Page, Size, Type, Count, List }`（`LoggerApiController.Get` 的返回值）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoggerPage {
    pub page: usize,
    pub size: usize,
    pub type_: i32,
    pub count: usize,
    pub list: Vec<LoggerEntry>,
}

/// 内存环形日志（C# `LoggerApiController.loggers` + `ILoggerStore.LoggerSize`）。
pub struct LoggerRing {
    entries: VecDeque<LoggerEntry>,
    size: usize,
}

impl LoggerRing {
    /// 新建（`size` = C# `ILoggerStore.LoggerSize`，0 = 不缓存）。
    pub fn new(size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size,
        }
    }

    /// 当前上限（C# `ILoggerStore.LoggerSize`）。
    pub fn size(&self) -> usize {
        self.size
    }

    /// C# `ILoggerStore.SetSize`：只改上限（裁剪发生在下一次 `push`，照抄 C#）。
    pub fn set_size(&mut self, size: usize) {
        self.size = size;
    }

    /// 当前缓存条数。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// C# `OnLogger` 回调：`Add` 后 `if (Count > LoggerSize) RemoveAt(0)`（一次只摘一条，等价于 `while`）。
    pub fn push(&mut self, entry: LoggerEntry) {
        self.entries.push_back(entry);
        while self.entries.len() > self.size {
            self.entries.pop_front();
        }
    }

    /// C# `Clear`：清空。
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// C# `Get`：`Type >= 0` 过滤 → 按 `Time` **降序** → `Skip((Page-1)*Size).Take(Size)`。
    ///
    /// `page` 从 1 起（C# `(Page-1)*Size`）；`page == 0` 时按 1 处理（C# 会 Skip 负数 → 视为 0）。
    pub fn page(&self, page: usize, size: usize, type_filter: i32) -> LoggerPage {
        let mut result: Vec<&LoggerEntry> = self
            .entries
            .iter()
            .filter(|e| type_filter < 0 || e.level == type_filter)
            .collect();
        // OrderByDescending(Time)：稳定排序（同时间保持插入顺序，与 LINQ 稳定排序一致）
        result.sort_by(|a, b| b.time.cmp(&a.time));
        let count = result.len();
        let page = if page == 0 { 1 } else { page };
        let skip = (page - 1).saturating_mul(size);
        let list: Vec<LoggerEntry> = result.into_iter().skip(skip).take(size).cloned().collect();
        LoggerPage {
            page,
            size,
            type_: type_filter,
            count,
            list,
        }
    }
}

impl Default for LoggerRing {
    fn default() -> Self {
        Self::new(DEFAULT_LOGGER_SIZE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(level: i32, time: i64, content: &str) -> LoggerEntry {
        LoggerEntry {
            level,
            time,
            content: content.to_string(),
        }
    }

    #[test]
    fn push_trims_to_size_only_on_write_like_csharp() {
        let mut ring = LoggerRing::new(3);
        for i in 0..5 {
            ring.push(e(LOGGER_INFO, i, &format!("l{i}")));
        }
        assert_eq!(ring.len(), 3);
        // 保留最新的 3 条（RemoveAt(0) 摘最旧）
        let all = ring.page(1, 100, -1);
        assert_eq!(all.count, 3);
        let contents: Vec<&str> = all.list.iter().map(|x| x.content.as_str()).collect();
        assert_eq!(contents, vec!["l4", "l3", "l2"]); // Time 降序

        // 缩上限只改值，不立刻裁（C# 裁剪只在 Add 分支）
        ring.set_size(1);
        assert_eq!(ring.size(), 1);
        assert_eq!(ring.len(), 3);
        ring.push(e(LOGGER_INFO, 9, "last"));
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.page(1, 10, -1).list[0].content, "last");
    }

    #[test]
    fn page_filters_by_type_and_paginates_like_csharp() {
        let mut ring = LoggerRing::new(100);
        ring.push(e(LOGGER_DEBUG, 1, "d1"));
        ring.push(e(LOGGER_INFO, 2, "i1"));
        ring.push(e(LOGGER_WARNING, 3, "w1"));
        ring.push(e(LOGGER_INFO, 4, "i2"));
        ring.push(e(LOGGER_ERROR, 5, "e1"));

        // type < 0 不过滤
        let all = ring.page(1, 100, -1);
        assert_eq!(all.count, 5);
        assert_eq!(
            all.list.iter().map(|x| x.content.as_str()).collect::<Vec<_>>(),
            vec!["e1", "i2", "w1", "i1", "d1"]
        );

        // Type >= 0 过滤，count 是过滤后的总数
        let infos = ring.page(1, 100, LOGGER_INFO);
        assert_eq!(infos.count, 2);
        assert_eq!(
            infos.list.iter().map(|x| x.content.as_str()).collect::<Vec<_>>(),
            vec!["i2", "i1"]
        );

        // 分页：Skip((Page-1)*Size).Take(Size)
        let wide = ring.page(1, 2, LOGGER_INFO);
        assert_eq!(wide.count, 2);
        assert_eq!(wide.list.len(), 2); // 2 条 info，Size=2 → 第 1 页 2 条
        let p1 = ring.page(1, 1, LOGGER_INFO);
        let p2 = ring.page(2, 1, LOGGER_INFO);
        assert_eq!(p1.list[0].content, "i2");
        assert_eq!(p2.list[0].content, "i1");
        assert_eq!(p2.count, 2);
        // 越界页 → 空列表但 count 不变
        let p9 = ring.page(9, 1, LOGGER_INFO);
        assert!(p9.list.is_empty());
        assert_eq!(p9.count, 2);

        ring.clear();
        assert_eq!(ring.len(), 0);
        assert_eq!(ring.page(1, 10, -1).count, 0);
    }

    #[test]
    fn size_zero_keeps_nothing_and_default_size_is_csharp_100() {
        let mut ring = LoggerRing::new(0);
        ring.push(e(LOGGER_FATAL, 1, "boom"));
        assert!(ring.is_empty());

        assert_eq!(DEFAULT_LOGGER_SIZE, 100);
        assert_eq!(LoggerRing::default().size(), 100);
        // C# LoggerTypes 数值
        assert_eq!(
            (LOGGER_DEBUG, LOGGER_INFO, LOGGER_WARNING, LOGGER_ERROR, LOGGER_FATAL),
            (0, 1, 2, 3, 4)
        );
    }
}
