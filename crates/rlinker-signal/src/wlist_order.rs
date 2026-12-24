//! C# `linker.messenger.wlist\order`（`OrderTransfer` / `IOrder` / `OrderIfdian`）：
//! 白名单订单 —— `3705 AddOrder` 与 `3704 Status` 的 `Enabled` 用它。
//!
//! 语义照抄：
//! - `OrderTransfer.AddOrder(userid, machineId, type, tradeNo)`：按 `Config.Type` 找实现（只有 `"ifdian"`）；
//!   找不到 → `order interface [{type}] is not implemented`；
//! - `OrderTransfer.CheckEnabled()`：`ifdian` 且 `Config.Value` 非空且按 `&` 切成 2 段；
//! - `OrderIfdian.ExecuteAsync`：查 `Get(tradeNo)`（已存在 → `Ifdian order is already in use`）→ POST
//!   `https://ifdian.net/api/open/query-order` 验单 → `Add(WhiteListInfo{TradeNo, UserId, MachineId, Remark,
//!   AddTime, Name, Nodes = ["*"], Type, UseTime, EndTime = Now.AddMonths(month), Bandwidth = int(PlanTitle)})`
//!   → `"success"`。

use rlinker_core::white_list::{add_months_ticks, now_utc_ticks, DotNetDateTime, WhiteListInfo};

use crate::white_list::WhiteListStore;

/// C# `OrderIfdian.api`。
const IFDIAN_API: &str = "https://ifdian.net/api/open/query-order";

/// C# `OrderTransfer.AddOrder`（`3705 AddOrder`）。
pub async fn add_order(
    wl: &WhiteListStore,
    userid: &str,
    machine_id: &str,
    type_: &str,
    trade_no: &str,
) -> String {
    let (cfg_type, cfg_value) = wl.config();
    match cfg_type.as_str() {
        "ifdian" => {
            order_ifdian_execute(wl, &cfg_value, userid, machine_id, type_, trade_no).await
        }
        other => format!("order interface [{other}] is not implemented"),
    }
}

/// C# `OrderTransfer.CheckEnabled`。
pub fn check_enabled(wl: &WhiteListStore) -> bool {
    let (cfg_type, cfg_value) = wl.config();
    match cfg_type.as_str() {
        // C# `OrderIfdian.CheckEnabled`：`Value` 非空且按 `&`（RemoveEmptyEntries）切成 2 段
        "ifdian" => {
            !cfg_value.trim().is_empty()
                && cfg_value.split('&').filter(|s| !s.is_empty()).count() == 2
        }
        _ => false,
    }
}

/// C# `OrderIfdian.ExecuteAsync`。
async fn order_ifdian_execute(
    wl: &WhiteListStore,
    cfg_value: &str,
    userid: &str,
    machine_id: &str,
    type_: &str,
    trade_no: &str,
) -> String {
    if cfg_value.trim().is_empty() {
        return "Ifdian userid and token not found".to_string();
    }
    let arr: Vec<&str> = cfg_value.split('&').filter(|s| !s.is_empty()).collect();
    if arr.len() != 2 {
        return "Ifdian userid and token config error".to_string();
    }
    if wl.get_by_trade_no(trade_no).is_some() {
        return "Ifdian order is already in use".to_string();
    }
    let (data, error) = ifdian_get(arr[0], arr[1], trade_no).await;
    if !error.trim().is_empty() {
        return format!("Ifdian query order error {error}");
    }
    let Some(data) = data else {
        return "Ifdian order not found".to_string();
    };
    if data.list.is_empty() {
        return "Ifdian order not found".to_string();
    }
    let item = &data.list[0];
    // C# `int.Parse(data.List[0].Plan_title)` 抛异常 → 外层 catch → 返回 `ex.Message`
    let bandwidth = match item.plan_title.trim().parse::<i32>() {
        Ok(v) => v as f64,
        Err(e) => return format!("Plan_title 不是整数: {e}"),
    };
    let now = now_utc_ticks();
    let info = WhiteListInfo {
        id: 0,
        r#type: type_.to_string(),
        user_id: userid.to_string(),
        machine_id: machine_id.to_string(),
        name: item.user_name.clone(),
        remark: item.remark.clone(),
        add_time: DotNetDateTime::local(now),
        use_time: DotNetDateTime::local(now),
        end_time: DotNetDateTime::local(add_months_ticks(now, item.month)),
        trade_no: item.out_trade_no.clone(),
        nodes: vec!["*".to_string()],
        bandwidth,
    };
    wl.add(&info);
    "success".to_string()
}

/// `IfdianOrderData`（C# `OrderIfdian.IfdianOrderData`）。
/// `total_count`/`total_page` 只为了跟 C# DTO 同形状（C# 也不读），Rust 只看 `list`。
#[allow(dead_code)]
pub struct IfdianOrderData {
    pub total_count: i32,
    pub total_page: i32,
    pub list: Vec<IfdianOrderItem>,
}

/// `IfdianOrderItem`（C# `OrderIfdian.IfdianOrderItem`）；`user_id` 只为跟 C# DTO 同形状。
#[derive(Clone, Debug, Default)]
#[allow(dead_code)]
pub struct IfdianOrderItem {
    pub out_trade_no: String,
    pub user_id: String,
    pub month: i32,
    pub remark: String,
    pub plan_title: String,
    pub user_name: String,
}

fn jstr(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// C# `OrderIfdian.Get(userid, token, tradeNo)`：返回 `(data, error)`；`error` 空串表示成功。
async fn ifdian_get(
    userid: &str,
    token: &str,
    trade_no: &str,
) -> (Option<IfdianOrderData>, String) {
    // C# `JsonSerializer.Serialize(new { page = 1, per_page = 1, out_trade_no = tradeNo })`
    // —— System.Text.Json 按声明顺序写（page, per_page, out_trade_no），**不能**用 serde_json 的 Map（会按字典序）
    let param = format!(
        "{{\"page\":1,\"per_page\":1,\"out_trade_no\":{}}}",
        jstr(trade_no)
    );
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        .to_string();
    // C#：`$"{token}params{param}ts{ts}user_id{userid}".Md5()`（MD5 小写十六进制）
    let sign = md5_hex(&format!("{token}params{param}ts{ts}user_id{userid}"));
    // C# `JsonContent.Create(new Dictionary<string, object>{{"user_id",...},{"ts",...},{"sign",...},{"params",...}})`
    let body = format!(
        "{{\"user_id\":{},\"ts\":{},\"sign\":{},\"params\":{}}}",
        jstr(userid),
        jstr(&ts),
        jstr(&sign),
        jstr(&param)
    );
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
    {
        Ok(c) => c,
        Err(e) => return (None, format!("http client error: {e}")),
    };
    let resp = match client
        .post(IFDIAN_API)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return (None, format!("{e}")),
    };
    let status = resp.status();
    if !status.is_success() {
        // C# `$"Ifdian api http error {resp.StatusCode}"`（枚举名）；这里给数字 + 文本（偏差）
        return (
            None,
            format!(
                "Ifdian api http error {} {}",
                status.as_u16(),
                status.canonical_reason().unwrap_or("")
            ),
        );
    }
    let text = match resp.text().await {
        Ok(t) => t,
        Err(e) => return (None, format!("{e}")),
    };
    let v: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => return (None, format!("{e}")),
    };
    let ec = v.get("ec").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
    let em = v
        .get("em")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let data = v.get("data").and_then(|d| {
        if d.is_null() {
            return None;
        }
        let list = d
            .get("list")
            .and_then(|l| l.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|it| IfdianOrderItem {
                        out_trade_no: it
                            .get("out_trade_no")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string(),
                        user_id: it
                            .get("user_id")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string(),
                        month: it.get("month").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
                        remark: it
                            .get("remark")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string(),
                        plan_title: it
                            .get("plan_title")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string(),
                        user_name: it
                            .get("user_name")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(IfdianOrderData {
            total_count: d
                .get("total_count")
                .and_then(|x| x.as_i64())
                .unwrap_or(0) as i32,
            total_page: d.get("total_page").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
            list,
        })
    });
    (data, if ec == 200 { String::new() } else { em })
}

/// C# `Helper.Md5`（`MD5.HashData` → 小写十六进制）。
fn md5_hex(s: &str) -> String {
    use md5::{Digest, Md5};
    let mut h = Md5::new();
    h.update(s.as_bytes());
    let out = h.finalize();
    out.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `CheckEnabled`：`ifdian` 且 `Value` 非空且按 `&` 切 2 段（`RemoveEmptyEntries`）。
    #[test]
    fn check_enabled_matches_csharp() {
        let wl = WhiteListStore::new();
        // 默认：Type = "ifdian", Value = ""
        assert!(!check_enabled(&wl), "Value 空 → 不启用");
        wl.set_config("ifdian", "u1");
        assert!(!check_enabled(&wl), "只有 1 段 → 不启用");
        wl.set_config("ifdian", "u1&tok");
        assert!(check_enabled(&wl), "2 段 → 启用");
        wl.set_config("ifdian", "u1&tok&extra");
        assert!(!check_enabled(&wl), "3 段 → 不启用");
        wl.set_config("ifdian", "u1&&tok");
        assert!(check_enabled(&wl), "空段被 RemoveEmptyEntries 丢掉 → 2 段");
        wl.set_config("other", "u1&tok");
        assert!(!check_enabled(&wl), "不认识的 Type → 不启用");
    }

    /// `AddOrder`：不认识的 Type → `order interface [x] is not implemented`；
    /// `ifdian` 的三种配置错误文案；重复订单（`TradeNo` 已在表里）→ `Ifdian order is already in use`。
    #[tokio::test]
    async fn add_order_error_paths_match_csharp() {
        let wl = WhiteListStore::new();
        wl.set_config("other", "");
        assert_eq!(
            add_order(&wl, "u1", "m1", "Reverse", "TT1").await,
            "order interface [other] is not implemented"
        );

        let wl = WhiteListStore::new();
        wl.set_config("ifdian", "");
        assert_eq!(
            add_order(&wl, "u1", "m1", "Reverse", "TT1").await,
            "Ifdian userid and token not found"
        );
        wl.set_config("ifdian", "u1");
        assert_eq!(
            add_order(&wl, "u1", "m1", "Reverse", "TT1").await,
            "Ifdian userid and token config error"
        );
        // 已有同 TradeNo（不看时间窗口）→ already in use（不发 HTTP）
        wl.set_config("ifdian", "u1&tok");
        let mut info = WhiteListInfo::default();
        info.r#type = "Reverse".to_string();
        info.trade_no = "TT1".to_string();
        info.use_time = DotNetDateTime::utc(0);
        info.end_time = DotNetDateTime::utc(0);
        wl.add(&info);
        assert_eq!(
            add_order(&wl, "u1", "m1", "Reverse", "TT1").await,
            "Ifdian order is already in use"
        );
    }

    /// MD5 签名：`MD5(token + "params" + param + "ts" + ts + "user_id" + userid)`，小写十六进制。
    #[test]
    fn md5_hex_matches_dotnet() {
        // `MD5("abc")` = 900150983cd24fb0d6963f7d28e17f72
        assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
    }
}
