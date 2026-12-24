//! 公网信息探测（I/O 层），对齐 C# `TunnelNetworkTransfer`（`TunnelNetworkTransfer.cs:151-247`）。
//!
//! | C# | 这里 |
//! |---|---|
//! | `GetIsp`：`GET http://ip-api.com/json` → `isp`/`countryCode`/`lat`/`lon` | [`get_isp`] |
//! | `GetPosition`：`GET https://api.myip.la/en?json` → `location.city`/`latitude`/`longitude` | [`get_position`] |
//! | `GetNat`：`StunClient.DiscoverNatBehaviorAsync("stunserver2025.stunprotocol.org",3478)` → `P2PSummary` | [`get_nat`] |
//! | `RefreshNet`：三路并行（30s 上限），任一路本轮成功 → `UploadNet()`；全成功退出，否则 10s 重试 | [`spawn_refresh_net`] |
//! | `UploadNet`：`15 PushArg{Key:"tunnelNet", Value:"{Lat,Lon,City}"}`（`SendOnly`） | `SignalClient::signin_push_arg` |

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rlinker_core::net_info::{parse_ip_api, parse_myip_la, IspInfo, PositionInfo, TunnelNetInfo};
use rlinker_core::stun::nat::p2p_summary;

use crate::signaling::SignalClient;
use crate::stun_client::{discover_nat_behavior_mode, AddressFamilyMode, StunServer};

/// C# `GetIsp` 的 URL。
pub const ISP_URL: &str = "http://ip-api.com/json";
/// C# `GetPosition` 的 URL。
pub const POSITION_URL: &str = "https://api.myip.la/en?json";
/// C# `GetNat` 的 STUN 服务器（`DiscoverNatBehaviorAsync("stunserver2025.stunprotocol.org", 3478, …)`）。
pub const NAT_STUN_HOST: &str = "stunserver2025.stunprotocol.org";
/// C# `GetNat` 的 STUN 端口。
pub const NAT_STUN_PORT: u16 = 3478;
/// C# `RefreshNet` 的 `CancellationTokenSource(30000)`：一轮的总上限。
pub const ROUND_TIMEOUT: Duration = Duration::from_secs(30);
/// C# `GetNat` 的 `StunClientOptions.MaxAttempts = 3`（默认 7；RTO 从 500ms 起每次翻倍）。
pub const NAT_MAX_ATTEMPTS: u32 = 3;
/// C# `RefreshNet` 每轮之间的 `Task.Delay(10000)`。
pub const RETRY_DELAY: Duration = Duration::from_secs(10);

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let t: String = s.chars().take(n).collect();
    format!("{t}…")
}

async fn http_get(client: &reqwest::Client, url: &str) -> Result<String, String> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("GET {url} 请求失败: {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("GET {url} 读响应失败（HTTP {status}）: {e}"))?;
    if !status.is_success() {
        return Err(format!(
            "GET {url} 回 HTTP {status}，响应片段：{}",
            truncate(text.trim(), 200)
        ));
    }
    Ok(text)
}

/// C# `GetIsp`：`GET http://ip-api.com/json` → `isp` / `countryCode` / `lat` / `lon`。
/// 解析不出来时和 C# 一样算「本轮失败」（返回 0，10s 后重试）。
pub async fn get_isp(client: &reqwest::Client) -> Result<IspInfo, String> {
    let text = http_get(client, ISP_URL).await?;
    parse_ip_api(&text).ok_or_else(|| {
        format!(
            "解析 {ISP_URL} 响应失败（缺 isp/countryCode/lat/lon 或不是 JSON），响应片段：{}",
            truncate(text.trim(), 200)
        )
    })
}

/// C# `GetPosition`：`GET https://api.myip.la/en?json` → `location.city` / `latitude` / `longitude`。
pub async fn get_position(client: &reqwest::Client) -> Result<PositionInfo, String> {
    let text = http_get(client, POSITION_URL).await?;
    parse_myip_la(&text).ok_or_else(|| {
        format!(
            "解析 {POSITION_URL} 响应失败（缺 location.city/latitude/longitude 或不是 JSON），响应片段：{}",
            truncate(text.trim(), 200)
        )
    })
}

/// C# `GetNat`：STUN 行为发现（`stunserver2025.stunprotocol.org:3478`，`AddressFamilyMode = Ipv6Preferred`），
/// 成功时回 `StunNatBehaviorResult.P2PSummary`（形如 `EndpointIndependent/EndpointIndependent/IPV4-95%`）。
pub async fn get_nat() -> Result<String, String> {
    let server = StunServer::new(NAT_STUN_HOST, NAT_STUN_PORT);
    // C# `new StunClientOptions { AddressFamilyMode = Ipv6Preferred, MaxAttempts = 3 }` + 30s cts
    let d = match tokio::time::timeout(
        ROUND_TIMEOUT,
        discover_nat_behavior_mode(
            &server,
            ROUND_TIMEOUT,
            AddressFamilyMode::Ipv6Preferred,
            NAT_MAX_ATTEMPTS,
        ),
    )
    .await
    {
        Ok(v) => v,
        Err(_) => {
            return Err(format!(
                "STUN 行为发现超时（{NAT_STUN_HOST}:{NAT_STUN_PORT}，上限 {}s）",
                ROUND_TIMEOUT.as_secs()
            ))
        }
    };
    if d.udp_blocked {
        return Err(format!(
            "STUN 行为发现失败：Binding 无响应或 UDP 被阻断（{NAT_STUN_HOST}:{NAT_STUN_PORT}）"
        ));
    }
    let Some(refl) = d.reflexive else {
        return Err(format!(
            "STUN 行为发现失败：绑定成功但响应里没有 XOR-MAPPED/MAPPED 地址（{NAT_STUN_HOST}:{NAT_STUN_PORT}）"
        ));
    };
    Ok(p2p_summary(
        d.mapping,
        d.filtering,
        Some(refl.is_ipv6()),
        d.estimate.map(|e| e.score),
    ))
}

/// C# `TunnelNetworkTransfer.RefreshNet()`（+ `UploadNet()`）的完整循环。
///
/// - 三路（ISP / 位置 / NAT）并行、一轮 30s 上限；已成功过的那一路后面不再查（C# 的 `NetInfo.Flag`）；
/// - 任一路本轮成功 → 发 `15 PushArg{Key:"tunnelNet", Value:"{Lat,Lon,City}"}`（`SendOnly`）；
/// - 三路全成功 → 退出；否则 10s 后再来一轮（C# `Task.Delay(10000)`，同样是无限重试）。
///
/// `signal`：登录成功前是 `None`（此时不上报 —— 登录参数里的 `tunnelNet` 已带上当时快照，
/// 等价于 C# 的登录参数；C# 那边 `Connection` 为空时 `SendOnly` 抛异常后同样 10s 重试）。
pub fn spawn_refresh_net(
    net: Arc<Mutex<TunnelNetInfo>>,
    signal: Arc<Mutex<Option<SignalClient>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let client = match reqwest::Client::builder().timeout(ROUND_TIMEOUT).build() {
            Ok(c) => c,
            Err(e) => {
                log::warn!("公网信息刷新：建 HTTP 客户端失败（{e}），回落默认客户端（超时 30s）");
                reqwest::Client::new()
            }
        };
        let mut isp_done = false;
        let mut pos_done = false;
        let mut nat_done = false;
        // 每路连续失败计数：第 1 次 `warn!`、之后重复只 `debug!`（自己按「日志规范」压重复，不是为了对齐 C#）
        let mut fail_isp = 0u32;
        let mut fail_pos = 0u32;
        let mut fail_nat = 0u32;
        loop {
            let round = tokio::time::timeout(ROUND_TIMEOUT, async {
                tokio::join!(
                    async {
                        if isp_done {
                            None
                        } else {
                            Some(get_isp(&client).await)
                        }
                    },
                    async {
                        if pos_done {
                            None
                        } else {
                            Some(get_position(&client).await)
                        }
                    },
                    async {
                        if nat_done {
                            None
                        } else {
                            Some(get_nat().await)
                        }
                    },
                )
            })
            .await;

            let (isp_r, pos_r, nat_r) = match round {
                Ok(v) => v,
                Err(_) => {
                    log::warn!(
                        "公网信息刷新：本轮 3 路查询超过 {}s 上限（C# `CancellationTokenSource(30000)`），{}s 后重试",
                        ROUND_TIMEOUT.as_secs(),
                        RETRY_DELAY.as_secs()
                    );
                    (None, None, None)
                }
            };

            let mut any = false;
            if let Some(r) = isp_r {
                match r {
                    Ok(v) => {
                        let mut n = net.lock().unwrap();
                        n.isp = v.isp;
                        n.country_code = v.country_code;
                        n.lat = v.lat;
                        n.lon = v.lon;
                        isp_done = true;
                        any = true;
                    }
                    Err(e) => {
                        fail_isp += 1;
                        if fail_isp == 1 {
                            log::warn!(
                                "公网信息刷新：ISP 一路失败（首次）：{e}；{}s 后重试",
                                RETRY_DELAY.as_secs()
                            );
                        } else {
                            log::debug!("公网信息刷新：ISP 一路仍失败（第 {fail_isp} 次）：{e}");
                        }
                    }
                }
            }
            if let Some(r) = pos_r {
                match r {
                    Ok(v) => {
                        let mut n = net.lock().unwrap();
                        n.city = v.city;
                        n.lat = v.lat;
                        n.lon = v.lon;
                        pos_done = true;
                        any = true;
                    }
                    Err(e) => {
                        fail_pos += 1;
                        if fail_pos == 1 {
                            log::warn!(
                                "公网信息刷新：位置一路失败（首次）：{e}；{}s 后重试",
                                RETRY_DELAY.as_secs()
                            );
                        } else {
                            log::debug!("公网信息刷新：位置一路仍失败（第 {fail_pos} 次）：{e}");
                        }
                    }
                }
            }
            if let Some(r) = nat_r {
                match r {
                    Ok(v) => {
                        net.lock().unwrap().nat = v;
                        nat_done = true;
                        any = true;
                    }
                    Err(e) => {
                        fail_nat += 1;
                        if fail_nat == 1 {
                            log::warn!(
                                "公网信息刷新：NAT 一路失败（首次）：{e}；{}s 后重试",
                                RETRY_DELAY.as_secs()
                            );
                        } else {
                            log::debug!("公网信息刷新：NAT 一路仍失败（第 {fail_nat} 次）：{e}");
                        }
                    }
                }
            }

            if any {
                let json = net.lock().unwrap().args_net_json();
                let sig = signal.lock().unwrap().clone();
                match sig {
                    Some(sig) => {
                        // C# `UploadNet()`：`OnChange()` + `15 PushArg`（SendOnly，Key = "tunnelNet"）
                        let ok = sig.signin_push_arg("tunnelNet", &json).await;
                        log::info!("公网信息已更新并上报（15 PushArg ok={ok}）：tunnelNet={json}");
                    }
                    None => {
                        log::info!(
                            "公网信息已更新（尚未登录，登录参数 tunnelNet 会带上这份快照）：tunnelNet={json}"
                        );
                    }
                }
            }

            if isp_done && pos_done && nat_done {
                log::info!("公网信息刷新完成（三路均成功），刷新任务结束");
                break;
            }
            tokio::time::sleep(RETRY_DELAY).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 常量对齐 C#（`ip-api.com` / `api.myip.la` / STUN 主机）+ `truncate` 是字符数不是字节数。
    #[test]
    fn constants_match_csharp_and_truncate_is_char_based() {
        assert_eq!(ISP_URL, "http://ip-api.com/json");
        assert_eq!(POSITION_URL, "https://api.myip.la/en?json");
        assert_eq!(NAT_STUN_HOST, "stunserver2025.stunprotocol.org");
        assert_eq!(NAT_STUN_PORT, 3478);
        assert_eq!(ROUND_TIMEOUT.as_secs(), 30);
        assert_eq!(RETRY_DELAY.as_secs(), 10);
        assert_eq!(truncate("中文截断测试", 3), "中文截…");
        assert_eq!(truncate("ab", 5), "ab");
    }
}
