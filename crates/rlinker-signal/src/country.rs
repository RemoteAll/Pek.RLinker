//! 国家过滤的运行期任务（对齐 C# `linker.messenger.listen\CountryTransfer.cs` 的 `Worker` /
//! `LoadCidr` / `Read` / `Download` / `NeedRead` / `NeedUpdate`，第 148 步）。
//!
//! 每 3 秒一轮（C# `TimerHelper.SetIntervalLong(LoadCidr, 3000)`：**先跑一次**再每 3s）：
//! 1. `NeedRead`（文件在 && 还没读过）→ 读文件 → `load_text`；
//! 2. `NeedUpdate`（`!文件 || last == null || (last != 今天 && 现在 > 4 点)` 且 白/黑名单非空）→
//!    `GET {url}` 落盘 `{部署根}/configs/{url 最后段}`（C# `./configs/{url.Split('/').LastOrDefault()}`）→ 读文件。
//!
//! 每轮只做 `exists()` 元数据检查，不读文件、不下载（符合「非必要不做周期性全量劳作」）。
//! 判定本身（`Test`）在 `core::country::CountryTransfer`，由 `control.rs` 在读首字节后调用。

use std::path::PathBuf;

use crate::control::SignalState;

/// C# `CountryTransfer.Worker`：`SetIntervalLong(async () => LoadCidr(), 3000)`。
pub fn spawn_country_task(state: SignalState) {
    tokio::spawn(async move {
        loop {
            load_cidr(&state).await;
            tokio::time::sleep(std::time::Duration::from_millis(3000)).await;
        }
    });
}

/// C# `savePath = $"./configs/{url.Split('/').LastOrDefault()}"` → `{部署根}/configs/{文件名}`。
pub fn country_file_path(url: &str) -> PathBuf {
    let name = url.rsplit('/').next().unwrap_or("").trim();
    let name = if name.is_empty() {
        "delegated-apnic-latest"
    } else {
        name
    };
    crate::web::base_dir().join("configs").join(name)
}

/// C# `DateTime.Now` 的 `(yyyyMMdd, Hour)`（本地墙钟）。
fn local_ymd_hour() -> (String, u32) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
        + rlinker_rt::tz::local_tz_offset_seconds();
    let days = secs.div_euclid(86_400);
    let hour = (secs.rem_euclid(86_400) / 3600) as u32;
    let (y, m, d) = civil_from_days(days);
    (format!("{y:04}{m:02}{d:02}"), hour)
}

/// 天数（自 1970-01-01）→ `(年, 月, 日)`（Howard Hinnant 的 `civil_from_days`）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// C# `LoadCidr`。
async fn load_cidr(state: &SignalState) {
    let geo = state.geo_registry();
    let url = geo.url.trim().to_string();
    let path = country_file_path(&url);
    if state.country_need_read(path.exists()) {
        read_file(state, &path).await;
    }
    let (today, hour) = local_ymd_hour();
    if !state.country_need_update(path.exists(), &today, hour) {
        return;
    }
    if url.is_empty() {
        log::warn!("国家过滤：NeedUpdate 为真但 url 为空，跳过下载");
        return;
    }
    match download(&url, &path).await {
        Ok(n) => {
            log::info!("国家过滤：已下载 {url}（{n} 字节）→ {}", path.display());
            read_file(state, &path).await;
        }
        Err(e) => log::warn!("国家过滤：下载 {url} 失败: {e}"),
    }
}

/// C# `Download()`：`GET url`，内容写文件（不校链、不改写）。
async fn download(url: &str, path: &PathBuf) -> Result<u64, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| format!("构造 HTTP 客户端失败: {e}"))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("请求 {url} 失败: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("{url} 返回 HTTP {status}"));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("读 {url} 响应体失败: {e}"))?;
    if bytes.is_empty() {
        return Err(format!("{url} 返回空响应体"));
    }
    if let Some(dir) = path.parent() {
        if let Err(e) = std::fs::create_dir_all(dir) {
            return Err(format!("建目录 {} 失败: {e}", dir.display()));
        }
    }
    std::fs::write(path, &bytes).map_err(|e| format!("写 {} 失败: {e}", path.display()))?;
    Ok(bytes.len() as u64)
}

/// C# `Read()`：读文件 → `load_text`（解析 + 清缓存）。
async fn read_file(state: &SignalState, path: &PathBuf) {
    match tokio::fs::read_to_string(path).await {
        Ok(text) => {
            state.country_load_text(&text);
            log::info!(
                "国家过滤：已读 {}（{} 条网段，APNIC 日期 {:?}）",
                path.display(),
                state.country_records_len(),
                state.country_last()
            );
        }
        Err(e) => log::warn!("国家过滤：读 {} 失败: {e}", path.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_from_days_matches_known_dates() {
        // 1970-01-01 = 0；2000-01-01 = 10957；2026-01-01 = 20454、2026-12-27 = 20814
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(10_957), (2000, 1, 1));
        assert_eq!(civil_from_days(20_454), (2026, 1, 1));
        assert_eq!(civil_from_days(20_814), (2026, 12, 27));
        // 闰年 2 月 29 日
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(20_815), (2026, 12, 28));
    }

    #[test]
    fn country_file_path_takes_last_url_segment() {
        let p = country_file_path("http://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest");
        assert_eq!(p.file_name().unwrap().to_string_lossy(), "delegated-apnic-latest");
        assert_eq!(p.parent().unwrap().file_name().unwrap().to_string_lossy(), "configs");
        // 空 url → 默认文件名
        let p2 = country_file_path("");
        assert_eq!(p2.file_name().unwrap().to_string_lossy(), "delegated-apnic-latest");
    }
}
