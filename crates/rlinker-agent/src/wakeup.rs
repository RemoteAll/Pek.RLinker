//! C# `linker.messenger.wakeup.WakeupTransfer` 的执行层（2026-12-24 补）：
//! WOL 魔术包（UDP 广播 → 端口 9）、COM/HID 继电器写设备、设备枚举、按 `Id` 互斥。
//!
//! ★ 与 C# 的偏差（记录在 `docs/决策记录.md`）：
//! - 设备枚举不依赖 HidSharp：Windows 串口用 `COM1..COM256` 试探打开，Linux/macOS 扫 `/dev`；
//!   **返回的设备名与 C# HidSharp 的 `DevicePath` 字符串不同**（C# 是 `\\?\usb#...` 这类），
//!   互相操作时 `Value` 要按本机返回的路径填。
//! - Windows HID 枚举需要 SetupAPI（未移植）→ 返回空列表；Linux/macOS 扫 `/dev/hidraw*`。
//! - 串口未设波特率/termios（Windows 用系统默认 DCB，Linux 用设备默认设置）。

use rlinker_core::wakeup_signal::{
    WakeupSendInfo, WAKEUP_TYPE_COM, WAKEUP_TYPE_HID, WAKEUP_TYPE_WOL,
};
use std::io::Write;
use std::sync::Arc;

/// `WakeupSendInfo` 执行（C# `WakeupTransfer.Send`：同 `Id` 正在跑就直接返回 false）。
pub async fn wakeup_send_exec(state: &Arc<crate::web::AppState>, info: &WakeupSendInfo) -> bool {
    let key = info.id.clone();
    {
        let mut g = state.wakeup_running.lock().unwrap();
        if !g.insert(key.clone()) {
            log::debug!("Wakeup Send：id={key} 正在运行中，忽略（C# OperatingMultipleManager）");
            return false;
        }
    }
    let ok = match info.kind {
        WAKEUP_TYPE_WOL => send_wol(info),
        WAKEUP_TYPE_COM => send_com(info).await,
        WAKEUP_TYPE_HID => send_hid(info).await,
        other => {
            log::warn!("Wakeup Send：未知 Type={other}（C# 只认 Wol1/Com2/Hid4）");
            false
        }
    };
    state.wakeup_running.lock().unwrap().remove(&key);
    log::info!(
        "Wakeup Send：id={} type={} value={:?} content={:?} ms={} → {ok}",
        info.id,
        info.kind,
        info.value,
        info.content,
        info.ms
    );
    ok
}

fn hex_nibble(c: char) -> u8 {
    match c.to_ascii_uppercase() {
        '0'..='9' => c as u8 - b'0',
        'A'..='F' => c as u8 - b'A' + 10,
        _ => 0,
    }
}

/// C# `SendWol`：102 字节魔术包（6×0xFF + 16×MAC）UDP 广播到 `Content`（默认 `255.255.255.255`）的 9 端口。
/// ★ C# 该方法**无论成败都 `return false`**（照抄）。
fn send_wol(info: &WakeupSendInfo) -> bool {
    let content = if info.content.trim().is_empty() {
        "255.255.255.255"
    } else {
        info.content.trim()
    };
    // MAC 解析：按 ascii hex 两两成字节，跳过其它字符（C# 逐字符扫）
    let chars: Vec<char> = info.value.trim().chars().collect();
    let mut mac = [0u8; 6];
    let mut idx = 0usize;
    let mut i = 0usize;
    while i < chars.len() && idx < 6 {
        if chars[i].is_ascii_hexdigit()
            && i + 1 < chars.len()
            && chars[i + 1].is_ascii_hexdigit()
        {
            mac[idx] = (hex_nibble(chars[i]) << 4) | hex_nibble(chars[i + 1]);
            idx += 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    let mut pkt = [0u8; 102];
    pkt[..6].fill(0xFF);
    for k in 1..=16 {
        pkt[k * 6..k * 6 + 6].copy_from_slice(&mac);
    }
    let ip: std::net::IpAddr = match content.parse() {
        Ok(v) => v,
        Err(e) => {
            log::warn!("Wakeup Wol：Content 不是 IP（{content:?}）: {e}");
            return false;
        }
    };
    // 用 UDP 发（阻塞短操作，放进 spawn_blocking 之外直接 std socket 也行；这里用 std 的 UdpSocket）
    match std::net::UdpSocket::bind("0.0.0.0:0") {
        Ok(sock) => {
            if let Err(e) = sock.set_broadcast(true) {
                log::warn!("Wakeup Wol：set_broadcast 失败: {e}");
            }
            match sock.send_to(&pkt, (ip, 9)) {
                Ok(n) => log::info!("Wakeup Wol：魔术包 {n} 字节 → {ip}:9（mac={:02x?}）", mac),
                Err(e) => log::warn!("Wakeup Wol：发送失败（{ip}:9）: {e}"),
            }
        }
        Err(e) => log::warn!("Wakeup Wol：绑定本地 UDP 失败: {e}"),
    }
    false
}

/// Windows 上 `COM3` 要写成 `\\.\COM3` 才能被 `CreateFile` 打开。
fn serial_path(v: &str) -> String {
    if cfg!(windows)
        && v.to_ascii_uppercase().starts_with("COM")
        && !v.starts_with("\\\\.\\")
        && !v.starts_with("\\\\?\\")
    {
        format!("\\\\.\\{v}")
    } else {
        v.to_string()
    }
}

/// C# `SendCom`：`Content` = 继电器路号（byte）、`Value` = 设备路径；
/// 写 `[0xA0, road, 0x01, 0xA0+road+1]` → 等 `Ms` → 写 `[0xA0, road, 0x00, 0xA0+road]`。
async fn send_com(info: &WakeupSendInfo) -> bool {
    let road: u8 = match info.content.trim().parse::<u8>() {
        Ok(v) => v,
        Err(e) => {
            log::warn!(
                "Wakeup Com：Content 不是继电器路号（{:?}）: {e}",
                info.content
            );
            return false;
        }
    };
    let path = serial_path(info.value.trim());
    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) => {
            log::warn!("Wakeup Com：打开串口设备 {path:?} 失败: {e}");
            return false;
        }
    };
    let on = [0xA0u8, road, 0x01, 0xA0u8.wrapping_add(road).wrapping_add(1)];
    let off = [0xA0u8, road, 0x00, 0xA0u8.wrapping_add(road)];
    if let Err(e) = f.write_all(&on) {
        log::warn!("Wakeup Com：写设备 {path:?} 失败: {e}");
        return false;
    }
    let _ = f.flush();
    tokio::time::sleep(std::time::Duration::from_millis(info.ms.max(0) as u64)).await;
    if let Err(e) = f.write_all(&off) {
        log::warn!("Wakeup Com：写设备 {path:?}（复位）失败: {e}");
        return false;
    }
    let _ = f.flush();
    true
}

/// C# `SendHid`：`[0x00, 0xA0, road, 0x01, 0xA0+road+1]` → 等 `Ms` → `[0x00, 0xA0, road, 0x00, 0xA0+road]`。
async fn send_hid(info: &WakeupSendInfo) -> bool {
    let road: u8 = match info.content.trim().parse::<u8>() {
        Ok(v) => v,
        Err(e) => {
            log::warn!(
                "Wakeup Hid：Content 不是继电器路号（{:?}）: {e}",
                info.content
            );
            return false;
        }
    };
    let path = info.value.trim();
    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    {
        Ok(f) => f,
        Err(e) => {
            log::warn!("Wakeup Hid：打开 HID 设备 {path:?} 失败: {e}");
            return false;
        }
    };
    let on = [
        0x00u8,
        0xA0u8,
        road,
        0x01,
        0xA0u8.wrapping_add(road).wrapping_add(1),
    ];
    let off = [0x00u8, 0xA0u8, road, 0x00, 0xA0u8.wrapping_add(road)];
    if let Err(e) = f.write_all(&on) {
        log::warn!("Wakeup Hid：写设备 {path:?} 失败: {e}");
        return false;
    }
    let _ = f.flush();
    tokio::time::sleep(std::time::Duration::from_millis(info.ms.max(0) as u64)).await;
    if let Err(e) = f.write_all(&off) {
        log::warn!("Wakeup Hid：写设备 {path:?}（复位）失败: {e}");
        return false;
    }
    let _ = f.flush();
    true
}

/// C# `ComNames`：串口设备路径列表（Windows 用 `COM1..COM256` 试探；Linux/macOS 扫 `/dev`）。
pub fn com_names() -> Vec<String> {
    let mut out = Vec::new();
    if cfg!(windows) {
        for n in 1..=256u32 {
            let name = format!("COM{n}");
            let path = format!("\\\\.\\{name}");
            if std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .is_ok()
            {
                out.push(name);
            }
        }
    } else {
        if let Ok(rd) = std::fs::read_dir("/dev") {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with("ttyS")
                    || name.starts_with("ttyUSB")
                    || name.starts_with("ttyACM")
                    || name.starts_with("cu.")
                {
                    out.push(format!("/dev/{name}"));
                }
            }
        }
    }
    out.sort();
    out
}

/// C# `HidIds`：HID 设备路径列表（Linux/macOS 扫 `/dev/hidraw*`；Windows 未移植 SetupAPI → 空）。
pub fn hid_ids() -> Vec<String> {
    let mut out = Vec::new();
    if !cfg!(windows) {
        if let Ok(rd) = std::fs::read_dir("/dev") {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with("hidraw") {
                    out.push(format!("/dev/{name}"));
                }
            }
        }
    }
    out.sort();
    out
}
