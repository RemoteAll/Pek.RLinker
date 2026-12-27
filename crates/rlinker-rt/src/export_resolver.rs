//! C# `linker.messenger.store.file\ExportResolver` 的**客户端侧**（第 158 步）。
//!
//! C# 用法：
//! - `ConfigApiController.Save` → `exportResolver.Save(signInClientState.Connection.Address, value)`（存 → 回键）；
//! - `ConfigApiController.InstallSave` → `exportResolver.Get(info.Server, info.Value)`（用键取 → 回值）。
//!
//! 线格式：TCP 连对端控制端口 → 首字节 `ResolverType.Export = 222` → `[u32 LE len][MemoryPack 字符串]`；
//! 应答是 `MemoryPack 字符串`（无长度前缀），读完全部字节再解。
//!
//! ★ 不复制 C# 缺陷：C# 客户端 `Get` 漏发 4 字节长度前缀（与它自己的 `Resolve` 对不上），
//!   这里 `save` / `get` 都走 `export_request_frame`。

use std::net::SocketAddr;
use std::time::Duration;

use rlinker_core::config_export::{
    export_request_frame, parse_export_reply, EXPORT_GET, EXPORT_RESOLVER_TYPE, EXPORT_SAVE,
};

/// C# `CancellationTokenSource(5000)`：连接 / 写 / 读各 5 秒上限。
pub const EXPORT_RESOLVER_TIMEOUT: Duration = Duration::from_secs(5);

async fn exchange(addr: SocketAddr, kind: u8, value: &str) -> Result<String, String> {
    let mut stream = tokio::time::timeout(EXPORT_RESOLVER_TIMEOUT, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| format!("连接 {addr} 超时（5s）"))?
        .map_err(|e| format!("连接 {addr} 失败：{e}"))?;
    let frame = export_request_frame(kind, value);
    let mut out = Vec::with_capacity(1 + frame.len());
    out.push(EXPORT_RESOLVER_TYPE);
    out.extend_from_slice(&frame);
    tokio::time::timeout(EXPORT_RESOLVER_TIMEOUT, {
        use tokio::io::AsyncWriteExt;
        stream.write_all(&out)
    })
    .await
    .map_err(|_| format!("向 {addr} 写请求超时（5s）"))?
    .map_err(|e| format!("向 {addr} 写请求失败：{e}"))?;

    let mut buf = Vec::new();
    tokio::time::timeout(EXPORT_RESOLVER_TIMEOUT, {
        use tokio::io::AsyncReadExt;
        stream.read_to_end(&mut buf)
    })
    .await
    .map_err(|_| format!("等 {addr} 应答超时（5s）"))?
    .map_err(|e| format!("读 {addr} 应答失败：{e}"))?;
    if buf.is_empty() {
        return Err(format!(
            "{addr} 未回包（ExportResolver：Get 未命中 / 已过期，或 Value 为空）"
        ));
    }
    parse_export_reply(&buf)
        .ok_or_else(|| format!("{addr} 的应答不是 MemoryPack 字符串（{} 字节）", buf.len()))
}

/// C# `ExportResolver.Save(server, value)`：把 `value` 存到对端的内存缓存，返回键（失败 → 具体原因）。
pub async fn save(addr: SocketAddr, value: &str) -> Result<String, String> {
    exchange(addr, EXPORT_SAVE, value).await
}

/// C# `ExportResolver.Get(server, key)`：用键取回 `value`（对端**取走即删**）。
pub async fn get(addr: SocketAddr, key: &str) -> Result<String, String> {
    exchange(addr, EXPORT_GET, key).await
}

/// 把 `installSaveInfo.Server`（C# `NetworkHelper.GetEndPoint(server, 1802)`）解析成地址。
///
/// C# 语义：`host.Split(':')`，长度 2 → `int.Parse(hostArr[1])` 作端口、`hostArr[0]` 作域名；
/// 否则端口用 `defaultPort`、整个串作域名；解析失败/坏端口 → `null`（`try/catch` 吞掉）。
/// 这里额外先试 `SocketAddr` 直解（含 IPv6 `[::1]:port`，C# 的 `Split(':')` 对 IPv6 不成立 —— 比 C# 宽容）。
pub fn parse_server_addr(server: &str, default_port: u16) -> Option<SocketAddr> {
    let s = server.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a);
    }
    let parts: Vec<&str> = s.split(':').collect();
    let (domain, port) = match parts.len() {
        1 => (s, default_port),
        // 坏端口 → `None`（C# `int.Parse` 抛 → 整个 `GetEndPoint` 返回 null）
        2 => (parts[0], parts[1].trim().parse::<u16>().ok()?),
        _ => return None,
    };
    use std::net::ToSocketAddrs;
    (domain, port).to_socket_addrs().ok()?.next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_server_addr_takes_default_port_like_csharp_getendpoint() {
        // 无端口 → 默认端口（C# `GetEndPoint(server, defaultPort)`）
        let a = parse_server_addr("127.0.0.1", 61802).unwrap();
        assert_eq!(a, "127.0.0.1:61802".parse::<SocketAddr>().unwrap());
        // 写了端口 → 用它
        let b = parse_server_addr("127.0.0.1:1802", 61802).unwrap();
        assert_eq!(b, "127.0.0.1:1802".parse::<SocketAddr>().unwrap());
        // 空 / 坏端口 → None（C# `int.Parse` 抛 → `GetEndPoint` 返回 null）
        assert!(parse_server_addr("  ", 61802).is_none());
        assert!(
            parse_server_addr("127.0.0.1:notaport", 61802).is_none(),
            "坏端口 → None（照 C#）"
        );
        assert!(parse_server_addr("127.0.0.1:1:2", 61802).is_none(), "多冒号 → None");
        // IPv6 字面量：先直解（比 C# 宽容，C# 的 Split(':') 走不通）
        assert!(parse_server_addr("[::1]:61802", 61802).is_some());
    }
}
