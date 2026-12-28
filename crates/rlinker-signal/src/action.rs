//! 第 170 步：C# `ActionServerStore` 的「登录动作验证」（`SignInActionUrl`）+ `ActionTransfer.ExcuteActions`。
//!
//! 对齐 `linker.messenger.action\ActionTransfer.cs:20`：
//! - 空 URL → `""`（不做验证）；
//! - `POST {url}`（`Content-Type: application/json; charset=utf-8`，body 是替换后的 JSON）；
//! - 2xx：响应体（忽略大小写）== `ok` → `""`；否则 `post {url} fail->{响应体}`；
//! - 非 2xx：`post {url} fail->{状态}`（C# 写 `resp.StatusCode`，即枚举名如 `NotFound`）；
//! - 异常：`post {url} fail->{异常消息}`。
//!
//! ★ C# `new HttpClient()` 默认超时 100s（这里同）；★ 未移植：像 `RelayActionUrl` /
//! `RelayNodeUrl` / `ReverseActionUrl` 三个验证器（`SignInArgsAction.cs` 的 `RelayValidatorAction` /
//! `ReverseValidatorAction`），它们的配置项与挂点见 `docs/C#一致性审计.md`。

use std::time::Duration;

/// C# `new HttpClient()` 的默认 `Timeout`（100 秒）。
pub const EXCUTE_TIMEOUT_SECS: u64 = 100;

/// C# `HttpStatusCode` 枚举名（`resp.StatusCode.ToString()` 的值；只列常用码，其余退回数字）。
pub fn http_status_name(code: u16) -> String {
    let name = match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "NoContent",
        300 => "MultipleChoices",
        301 => "MovedPermanently",
        302 => "Found",
        304 => "NotModified",
        400 => "BadRequest",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "NotFound",
        405 => "MethodNotAllowed",
        408 => "RequestTimeout",
        409 => "Conflict",
        413 => "RequestEntityTooLarge",
        415 => "UnsupportedMediaType",
        429 => "TooManyRequests",
        500 => "InternalServerError",
        501 => "NotImplemented",
        502 => "BadGateway",
        503 => "ServiceUnavailable",
        504 => "GatewayTimeout",
        _ => return code.to_string(),
    };
    name.to_string()
}

/// C# `ActionTransfer.ExcuteActions(actionJson, url)`（`ActionTransfer.cs:20`）。
/// 返回空串 = 通过；非空 = 拒绝原因（原样当登录 `Msg` 回给客户端）。
pub async fn excute_actions(action_json: &str, url: &str) -> String {
    if url.trim().is_empty() {
        return String::new();
    }
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(EXCUTE_TIMEOUT_SECS))
        .build()
    {
        Ok(c) => c,
        Err(e) => return format!("post {url} fail->{e}"),
    };
    // C# `JsonContent.Create(JsonObject.Parse(actionJson))` → `application/json; charset=utf-8`
    let resp = match client
        .post(url)
        .header("Content-Type", "application/json; charset=utf-8")
        .body(action_json.to_string())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            log::warn!("动作验证 POST {url} 失败：{e}");
            return format!("post {url} fail->{e}");
        }
    };
    let status = resp.status();
    if status.is_success() {
        match resp.text().await {
            Ok(text) => {
                if text.eq_ignore_ascii_case("ok") {
                    log::info!("动作验证 {url} 通过");
                    String::new()
                } else {
                    log::warn!("动作验证 {url} 返回非 ok：{text}");
                    format!("post {url} fail->{text}")
                }
            }
            Err(e) => {
                log::warn!("动作验证 {url} 读响应体失败：{e}");
                format!("post {url} fail->{e}")
            }
        }
    } else {
        let name = http_status_name(status.as_u16());
        log::warn!("动作验证 {url} HTTP {}({name})", status.as_u16());
        format!("post {url} fail->{name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// 起一个只回一次响应的小 HTTP 服务器，返回 URL 与「收到的请求原文」的读取句柄。
    async fn one_shot_server(
        resp: &'static str,
    ) -> (String, tokio::sync::oneshot::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
                let _ = tx.send(req);
            }
        });
        (format!("http://127.0.0.1:{port}/action"), rx)
    }

    /// 第 170 步：`ExcuteActions` 的口径（200+`ok` → 空串；非 ok / 非 2xx / 空 URL）。
    #[tokio::test]
    async fn excute_actions_matches_csharp() {
        // 空 URL → 空串（不发起任何请求）
        assert_eq!(excute_actions("{}", "").await, "");
        assert_eq!(excute_actions("{}", "   ").await, "");

        // 200 + `OK`（大小写不敏感）→ 空串；请求头/体要被送到
        let (url, rx) = one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
        )
        .await;
        assert_eq!(excute_actions("{\"a\":1}", &url).await, "");
        let req = rx.await.unwrap();
        assert!(req.starts_with("POST /action HTTP/1.1"), "req={req}");
        assert!(
            req.to_ascii_lowercase().contains("content-type: application/json"),
            "req={req}"
        );
        assert!(req.contains("{\"a\":1}"), "req={req}");

        // 200 + 非 ok → `post {url} fail->{响应体}`
        let (url, _rx) = one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
        )
        .await;
        assert_eq!(excute_actions("{}", &url).await, format!("post {url} fail->no"));

        // 404 → `post {url} fail->NotFound`（C# `resp.StatusCode.ToString()`）
        let (url, _rx) = one_shot_server(
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(
            excute_actions("{}", &url).await,
            format!("post {url} fail->NotFound")
        );

        // 连不上 → `post {url} fail->…`（前缀一致即可）
        let dead = "http://127.0.0.1:1/action";
        let msg = excute_actions("{}", dead).await;
        assert!(msg.starts_with(&format!("post {dead} fail->")), "msg={msg}");
    }
}
