//! ICMP Echo（对齐 C# `System.Net.NetworkInformation.Ping.SendPingAsync(ip, timeout)`）。
//!
//! 用途：`TuntapPingTransfer.Ping()` —— 对每个在线对端发一次 ICMP Echo，把往返毫秒写进 `TuntapInfo.Delay`
//! （超时/失败写 `-1`）。
//!
//! 平台实现：
//! - Windows：`iphlpapi.dll` 的 `IcmpSendEcho`（.NET `Ping` 走的同一条路，**不需要管理员权限**）；
//! - Unix：`SOCK_DGRAM` ICMP（Linux/macOS 的非特权 ping）；建不出来再退回 `SOCK_RAW`（需要 root / `CAP_NET_RAW`）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 发一次 ICMP Echo（**v4 / v6 双栈**，对应 C# `Ping.SendPingAsync(IPAddress, timeout)`）。
pub async fn ping_ip(ip: IpAddr, timeout_ms: u64) -> Option<u32> {
    match ip {
        IpAddr::V4(v4) => ping(v4, timeout_ms).await,
        IpAddr::V6(v6) => ping6(v6, timeout_ms).await,
    }
}

/// 发一次 ICMPv6 Echo（Windows `Icmp6SendEcho2` / Unix `SOCK_DGRAM` ICMPv6）。
/// 成功返回往返毫秒，超时/失败返回 `None`。
pub async fn ping6(ip: Ipv6Addr, timeout_ms: u64) -> Option<u32> {
    match tokio::task::spawn_blocking(move || ping6_blocking(ip, timeout_ms)).await {
        Ok(v) => v,
        Err(e) => {
            log::warn!("ICMPv6 ping 任务异常（{ip}）: {e}");
            None
        }
    }
}

/// 发一次 ICMP Echo（**同步**，阻塞当前线程 ≤ `timeout_ms`）。
///
/// 对应 C# 里同步的 `Ping.Send(ip, 1000)` 用法（`LinkerDstProxy.Ping`：ICMP 探活门控写网卡）。
/// 成功（收到 Echo Reply）返回 `true`。
pub fn ping_sync(ip: Ipv4Addr, timeout_ms: u64) -> bool {
    ping_blocking(ip, timeout_ms).is_some()
}

/// 发一次 ICMP Echo（`timeout_ms` 毫秒超时）。成功返回往返毫秒，超时/失败返回 `None`。
///
/// C# 对应：`PingReply.Status == IPStatus.Success ? (int)pingReply.RoundtripTime : -1`。
pub async fn ping(ip: Ipv4Addr, timeout_ms: u64) -> Option<u32> {
    match tokio::task::spawn_blocking(move || ping_blocking(ip, timeout_ms)).await {
        Ok(v) => v,
        Err(e) => {
            log::warn!("ICMP ping 任务异常（{ip}）: {e}");
            None
        }
    }
}

/// 带 TTL 的 ICMP Echo 回包（C# `PingReply` 的 `Status`/`Address`/`RoundtripTime` 三件套）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PingTtlReply {
    /// C# `IPStatus` 数值：`0` = `Success`（TTL 到期时 Windows 回 `11013` 等，不等于 0）
    pub status: u32,
    /// 回包来源地址（C# `PingReply.Address`）
    pub addr: Ipv4Addr,
    pub rtt_ms: u32,
}

/// 带 TTL 的 ICMP Echo：C# `Ping.Send(target, timeout, data, new PingOptions { Ttl = ttl, DontFragment = true })`。
///
/// 供 `route_level`（C# `NetworkHelper.GetRouteLevel`）用。
pub async fn ping_ttl(ip: Ipv4Addr, timeout_ms: u64, ttl: u8) -> Option<PingTtlReply> {
    match tokio::task::spawn_blocking(move || ping_ttl_blocking(ip, timeout_ms, ttl)).await {
        Ok(v) => v,
        Err(e) => {
            log::warn!("ICMP ping_ttl 任务异常（{ip}）: {e}");
            None
        }
    }
}

#[cfg(windows)]
fn ping6_blocking(ip: Ipv6Addr, timeout_ms: u64) -> Option<u32> {
    use std::ffi::c_void;
    type Handle = *mut c_void;

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }
    /// `IPV6_ADDRESS_EX`：sin6_port(2) + sin6_flowinfo(4，对齐后有 2 字节填充) + sin6_addr(16) + scope(4)
    #[repr(C)]
    struct Ipv6AddressEx {
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u16; 8],
        sin6_scope_id: u32,
    }
    /// `ICMPV6_ECHO_REPLY`
    #[repr(C)]
    struct Icmp6EchoReply {
        address: Ipv6AddressEx,
        status: u32,
        round_trip_time: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn Icmp6CreateFile() -> Handle;
        fn Icmp6SendEcho2(
            icmp_handle: Handle,
            event: Handle,
            apc_routine: *mut c_void,
            apc_context: *mut c_void,
            source_address: *mut SockAddrIn6,
            destination_address: *mut SockAddrIn6,
            request_data: *mut c_void,
            request_size: u16,
            request_options: *mut c_void,
            reply_buffer: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
        fn IcmpCloseHandle(icmp_handle: Handle) -> i32;
    }

    let handle = unsafe { Icmp6CreateFile() };
    if handle.is_null() || handle as isize == -1 {
        log::warn!("ICMPv6 ping {ip}：Icmp6CreateFile 失败");
        return None;
    }

    let mut data = *b"rlinker-ping";
    #[repr(C, align(8))]
    struct Aligned([u8; 256]);
    let mut reply = Aligned([0u8; 256]);
    // `AF_INET6` = 23；源地址用未指定 `::`（.NET `Ping` 同样不带 source）
    let mut src = SockAddrIn6 {
        sin6_family: 23,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: [0u8; 16],
        sin6_scope_id: 0,
    };
    let mut dst = SockAddrIn6 {
        sin6_family: 23,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: ip.octets(),
        sin6_scope_id: 0,
    };
    let n = unsafe {
        Icmp6SendEcho2(
            handle,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut src,
            &mut dst,
            data.as_mut_ptr() as *mut c_void,
            data.len() as u16,
            std::ptr::null_mut(),
            reply.0.as_mut_ptr() as *mut c_void,
            reply.0.len() as u32,
            timeout_ms.min(u32::MAX as u64) as u32,
        )
    };
    unsafe {
        IcmpCloseHandle(handle);
    }
    if n == 0 {
        log::debug!("ICMPv6 ping {ip}：超时或无回包（{}ms）", timeout_ms);
        return None;
    }
    let r = unsafe { &*(reply.0.as_ptr() as *const Icmp6EchoReply) };
    if r.status == 0 {
        Some(r.round_trip_time)
    } else {
        log::debug!("ICMPv6 ping {ip} 失败：status={}", r.status);
        None
    }
}

#[cfg(unix)]
fn ping6_blocking(ip: Ipv6Addr, timeout_ms: u64) -> Option<u32> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::SocketAddrV6;
    use std::time::{Duration, Instant};

    let sock = match Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::ICMPV6)) {
        Ok(s) => s,
        Err(e) => {
            log::debug!("SOCK_DGRAM ICMPv6 不可用（{e}），改用 SOCK_RAW（校验和需自行处理）");
            match Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)) {
                Ok(s) => s,
                Err(e) => {
                    log::warn!("ICMPv6 ping {ip}：建套接字失败（{e}）");
                    return None;
                }
            }
        }
    };
    let id = (std::process::id() & 0xffff) as u16;
    // ICMPv6 Echo Request：type=128、code=0；校验和由内核（DGRAM 套接字）补齐
    let mut pkt = vec![128u8, 0, 0, 0];
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(b"rlinker-ping");
    let dest = socket2::SockAddr::from(SocketAddrV6::new(ip, 0, 0, 0));
    let t0 = Instant::now();
    if let Err(e) = sock.send_to(&pkt, &dest) {
        log::debug!("ICMPv6 ping {ip}：发送失败（{e}）");
        return None;
    }
    if let Err(e) = sock.set_read_timeout(Some(Duration::from_millis(timeout_ms))) {
        log::debug!("ICMPv6 ping {ip}：设置超时失败（{e}）");
        return None;
    }
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 256];
    let n = match sock.recv_from(&mut buf) {
        Ok((n, _)) => n,
        Err(e) => {
            log::debug!("ICMPv6 ping {ip}：收包超时/失败（{e}）");
            return None;
        }
    };
    let data = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
    // RAW 套接字收到的是「IPv6 头(40) + ICMPv6」；DGRAM 收到的是纯 ICMPv6
    let icmp = if data.first().map(|b| b >> 4) == Some(6) && n >= 40 {
        &data[40..]
    } else {
        data
    };
    if icmp.len() >= 8 && icmp[0] == 129 {
        Some(t0.elapsed().as_millis() as u32)
    } else {
        log::debug!("ICMPv6 ping {ip}：收到非 Echo Reply（{} 字节）", icmp.len());
        None
    }
}

#[cfg(not(any(windows, unix)))]
fn ping6_blocking(_ip: Ipv6Addr, _timeout_ms: u64) -> Option<u32> {
    None
}

#[cfg(windows)]
fn ping_ttl_blocking(ip: Ipv4Addr, timeout_ms: u64, ttl: u8) -> Option<PingTtlReply> {
    use std::ffi::c_void;
    type Handle = *mut c_void;

    #[repr(C)]
    struct IpOptionInformation {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        options_data: *mut u8,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn IcmpCreateFile() -> Handle;
        fn IcmpSendEcho(
            icmp_handle: Handle,
            destination_address: u32,
            request_data: *mut c_void,
            request_size: u16,
            request_options: *mut IpOptionInformation,
            reply_buffer: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
        fn IcmpCloseHandle(icmp_handle: Handle) -> i32;
    }

    let handle = unsafe { IcmpCreateFile() };
    if handle.is_null() || handle as isize == -1 {
        return None;
    }
    let mut data = *b"rlinker-ping";
    #[repr(C, align(8))]
    struct Aligned([u8; 256]);
    let mut reply = Aligned([0u8; 256]);
    // `flags = 2` = `IP_FLAG_DF`（C# `DontFragment = true`）
    let mut opt = IpOptionInformation {
        ttl,
        tos: 0,
        flags: 2,
        options_size: 0,
        options_data: std::ptr::null_mut(),
    };
    let dest = u32::from_ne_bytes(ip.octets());
    let n = unsafe {
        IcmpSendEcho(
            handle,
            dest,
            data.as_mut_ptr() as *mut c_void,
            data.len() as u16,
            &mut opt as *mut IpOptionInformation,
            reply.0.as_mut_ptr() as *mut c_void,
            reply.0.len() as u32,
            timeout_ms.min(u32::MAX as u64) as u32,
        )
    };
    unsafe {
        IcmpCloseHandle(handle);
    }
    if n == 0 {
        return None;
    }
    // ICMP_ECHO_REPLY：Address@0、Status@4、RoundTripTime@8
    let addr = Ipv4Addr::from([
        reply.0[0], reply.0[1], reply.0[2], reply.0[3],
    ]);
    let status = u32::from_ne_bytes([reply.0[4], reply.0[5], reply.0[6], reply.0[7]]);
    let rtt = u32::from_ne_bytes([reply.0[8], reply.0[9], reply.0[10], reply.0[11]]);
    Some(PingTtlReply {
        status,
        addr,
        rtt_ms: rtt,
    })
}

#[cfg(unix)]
fn ping_ttl_blocking(ip: Ipv4Addr, timeout_ms: u64, ttl: u8) -> Option<PingTtlReply> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::SocketAddrV4;
    use std::time::{Duration, Instant};

    let sock = match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)) {
        Ok(s) => s,
        Err(_) => Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)).ok()?,
    };
    // C# `PingOptions.Ttl`
    if let Err(e) = sock.set_ttl(ttl as u32) {
        log::debug!("ICMP ping_ttl {ip}：设 TTL 失败（{e}）");
        return None;
    }
    let id = (std::process::id() & 0xffff) as u16;
    let mut pkt = vec![8u8, 0, 0, 0];
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(b"rlinker-ping");
    let sum = checksum(&pkt);
    pkt[2..4].copy_from_slice(&sum.to_be_bytes());
    let dest = socket2::SockAddr::from(SocketAddrV4::new(ip, 0));
    let t0 = Instant::now();
    sock.send_to(&pkt, &dest).ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(timeout_ms))).ok()?;
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 256];
    let (n, from) = sock.recv_from(&mut buf).ok()?;
    let data = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
    let icmp = if data.first().map(|b| b >> 4) == Some(4) && n >= 20 {
        let ihl = (data[0] & 0x0f) as usize * 4;
        if ihl >= 20 && ihl <= n {
            &data[ihl..]
        } else {
            return None;
        }
    } else {
        data
    };
    let addr = match from.as_socket() {
        Some(std::net::SocketAddr::V4(v4)) => *v4.ip(),
        _ => ip,
    };
    // 只有 Echo Reply（type 0）算 Success；Unix DGRAM ICMP 也收不到 TTL 到期的报文
    let status = if icmp.len() >= 8 && icmp[0] == 0 { 0 } else { 1 };
    Some(PingTtlReply {
        status,
        addr,
        rtt_ms: t0.elapsed().as_millis() as u32,
    })
}

#[cfg(not(any(windows, unix)))]
fn ping_ttl_blocking(_ip: Ipv4Addr, _timeout_ms: u64, _ttl: u8) -> Option<PingTtlReply> {
    None
}

#[cfg(windows)]
fn ping_blocking(ip: Ipv4Addr, timeout_ms: u64) -> Option<u32> {
    use std::ffi::c_void;
    type Handle = *mut c_void;

    #[repr(C)]
    struct IpOptionInformation {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        options_data: *mut u8,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn IcmpCreateFile() -> Handle;
        fn IcmpSendEcho(
            icmp_handle: Handle,
            destination_address: u32,
            request_data: *mut c_void,
            request_size: u16,
            request_options: *mut IpOptionInformation,
            reply_buffer: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
        fn IcmpCloseHandle(icmp_handle: Handle) -> i32;
    }

    let handle = unsafe { IcmpCreateFile() };
    if handle.is_null() || handle as isize == -1 {
        log::warn!("ICMP ping {ip}：IcmpCreateFile 失败");
        return None;
    }

    let mut data = *b"rlinker-ping";
    // 8 字节对齐的回包缓冲：ICMP_ECHO_REPLY(40) + 数据 + 8
    #[repr(C, align(8))]
    struct Aligned([u8; 256]);
    let mut reply = Aligned([0u8; 256]);
    // `IcmpSendEcho` 的目的地址是网络字节序（`inet_addr` 的 u32）
    let dest = u32::from_ne_bytes(ip.octets());
    let n = unsafe {
        IcmpSendEcho(
            handle,
            dest,
            data.as_mut_ptr() as *mut c_void,
            data.len() as u16,
            std::ptr::null_mut(),
            reply.0.as_mut_ptr() as *mut c_void,
            reply.0.len() as u32,
            timeout_ms.min(u32::MAX as u64) as u32,
        )
    };
    unsafe {
        IcmpCloseHandle(handle);
    }
    if n == 0 {
        log::debug!("ICMP ping {ip}：超时或无回包（{}ms）", timeout_ms);
        return None;
    }
    // ICMP_ECHO_REPLY 布局（小端）：Address@0、Status@4、RoundTripTime@8
    let status = u32::from_ne_bytes([reply.0[4], reply.0[5], reply.0[6], reply.0[7]]);
    let rtt = u32::from_ne_bytes([reply.0[8], reply.0[9], reply.0[10], reply.0[11]]);
    if status == 0 {
        Some(rtt)
    } else {
        log::debug!("ICMP ping {ip} 失败：status={status}");
        None
    }
}

#[cfg(unix)]
fn ping_blocking(ip: Ipv4Addr, timeout_ms: u64) -> Option<u32> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::SocketAddrV4;
    use std::time::{Duration, Instant};

    let sock = match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)) {
        Ok(s) => s,
        Err(e) => {
            // 非特权 ping 不可用时退回 RAW（需要 root / CAP_NET_RAW）
            log::debug!("SOCK_DGRAM ICMP 不可用（{e}），改用 SOCK_RAW");
            match Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)) {
                Ok(s) => s,
                Err(e) => {
                    log::warn!("ICMP ping {ip}：建套接字失败（{e}）");
                    return None;
                }
            }
        }
    };

    let id = (std::process::id() & 0xffff) as u16;
    let mut pkt = vec![8u8, 0, 0, 0];
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(b"rlinker-ping");
    let sum = checksum(&pkt);
    pkt[2..4].copy_from_slice(&sum.to_be_bytes());

    let dest = socket2::SockAddr::from(SocketAddrV4::new(ip, 0));
    let t0 = Instant::now();
    if let Err(e) = sock.send_to(&pkt, &dest) {
        log::debug!("ICMP ping {ip}：发送失败（{e}）");
        return None;
    }
    if let Err(e) = sock.set_read_timeout(Some(Duration::from_millis(timeout_ms))) {
        log::debug!("ICMP ping {ip}：设置超时失败（{e}）");
        return None;
    }
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 256];
    let n = match sock.recv_from(&mut buf) {
        Ok((n, _)) => n,
        Err(e) => {
            log::debug!("ICMP ping {ip}：收包超时/失败（{e}）");
            return None;
        }
    };
    let data = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
    // RAW 套接字收到的是「IPv4 头 + ICMP」；DGRAM 收到的是纯 ICMP
    let icmp = if data.first().map(|b| b >> 4) == Some(4) && n >= 20 {
        let ihl = (data[0] & 0x0f) as usize * 4;
        if ihl >= 20 && ihl <= n {
            &data[ihl..]
        } else {
            return None;
        }
    } else {
        data
    };
    if icmp.len() >= 8 && icmp[0] == 0 {
        Some(t0.elapsed().as_millis() as u32)
    } else {
        log::debug!("ICMP ping {ip}：收到非 Echo Reply（{} 字节）", icmp.len());
        None
    }
}

/// ICMP 头校验和（反码和）。
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_matches_reference() {
        // RFC 1071 例子：Echo 请求 `08 00 00 00 00 01 00 00` 的校验和为 0xF7FE（补码）
        let pkt = [8u8, 0, 0, 0, 0, 1, 0, 0];
        let sum = checksum(&pkt);
        // 把校验和填回后整体再算一次应为 0xFFFF 的补码结果 0
        let mut full = pkt;
        full[2..4].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(checksum(&full), 0);
    }

    #[tokio::test]
    async fn ping_loopback_returns_rtt() {
        let r = ping(Ipv4Addr::new(127, 0, 0, 1), 500).await;
        assert!(r.is_some(), "回环地址 127.0.0.1 应能 ping 通（拿到往返毫秒）");
    }

    /// 第 107 步：ICMPv6（C# `Ping.SendPingAsync` 双栈）—— `::1` 应能 ping 通；
    /// `ping_ip` 按地址族分发。
    #[tokio::test]
    async fn ping6_loopback_returns_rtt_and_ping_ip_dispatches() {
        let r = ping6(Ipv6Addr::LOCALHOST, 500).await;
        assert!(
            r.is_some(),
            "回环地址 ::1 应能 ping 通（走 Icmp6SendEcho2 / SOCK_DGRAM ICMPv6）"
        );
        assert!(ping_ip(IpAddr::V6(Ipv6Addr::LOCALHOST), 500).await.is_some());
        assert!(ping_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), 500).await.is_some());
    }
}
