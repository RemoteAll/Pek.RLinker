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
    // 串口配置：Windows 设 DCB / Unix 设 termios（9600 8N1、原始模式；C# 走 HidSharp `SerialDevice.Open()`）
    if let Err(e) = configure_serial(&f) {
        log::warn!("Wakeup Com：设备 {path:?} 串口配置失败（仍尝试写入）: {e}");
    }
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

/// C# `ComNames`：串口设备路径列表（Windows 走注册表 `SERIALCOMM` → `\.\COMn`；Linux/macOS 扫 `/dev`）。
pub fn com_names() -> Vec<String> {
    let mut out = Vec::new();
    if cfg!(windows) {
        // 实测（`artifacts/hidprobe`，真 HidSharp 2.1.0）：`GetSerialDevices()` 的 `DevicePath` 是
        //   `\\.\COM4` 这种（不是 SetupAPI 设备接口路径）→ 读注册表 `HARDWARE\DEVICEMAP\SERIALCOMM`
        #[cfg(windows)]
        {
            out = win_com::com_devices();
        }
        if out.is_empty() {
            // 回落：`COM1..COM256` 试探（注册表拿不到时）
            for n in 1..=256u32 {
                let path = format!("\\\\.\\COM{n}");
                if std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .is_ok()
                {
                    out.push(path);
                }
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
    if cfg!(windows) {
        // C# `HidSharp.DeviceList.Local.GetHidDevices()` → Windows 用 SetupAPI 枚举
        // `GUID_DEVINTERFACE_HID` 的设备接口路径（`\\?\hid#vid_..#pid_..#..`）
        #[cfg(windows)]
        {
            out = win::device_paths(&win::GUID_DEVINTERFACE_HID);
        }
    } else {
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

/// 串口设备配置：Windows 设 DCB、Unix 设 termios（9600 8N1 + 原始模式）。
/// C# 侧是 `HidSharp.SerialDevice.Open()` 内部做的事（`SendCom` 调 `device.Open()`）。
fn configure_serial(f: &std::fs::File) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        return win::configure_comm(f.as_raw_handle() as isize);
    }
    #[cfg(unix)]
    {
        return configure_tty(f);
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = f;
        Ok(())
    }
}

#[cfg(unix)]
fn configure_tty(f: &std::fs::File) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    unsafe {
        let fd = f.as_raw_fd();
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut t) != 0 {
            return Err("tcgetattr 失败".to_string());
        }
        t.c_iflag &= !(libc::IGNBRK
            | libc::BRKINT
            | libc::PARMRK
            | libc::ISTRIP
            | libc::INLCR
            | libc::IGNCR
            | libc::ICRNL
            | libc::IXON);
        t.c_oflag &= !libc::OPOST;
        t.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG | libc::IEXTEN);
        t.c_cflag &= !(libc::CSIZE | libc::PARENB);
        t.c_cflag |= libc::CS8 | libc::CREAD | libc::CLOCAL;
        if libc::cfsetispeed(&mut t, libc::B9600) != 0
            || libc::cfsetospeed(&mut t, libc::B9600) != 0
        {
            return Err("cfsetispeed/cfsetospeed B9600 失败".to_string());
        }
        if libc::tcsetattr(fd, libc::TCSANOW, &t) != 0 {
            return Err("tcsetattr 失败".to_string());
        }
    }
    Ok(())
}

/// Windows SetupAPI 设备枚举 + 串口 DCB（不依赖 HidSharp；`extern "system"` 直接用系统 DLL）。
#[cfg(windows)]
mod win {
    use std::ffi::c_void;

    #[link(name = "setupapi")]
    extern "system" {
        fn SetupDiGetClassDevsW(
            class_guid: *const u8,
            enumerator: *const u16,
            hwnd_parent: isize,
            flags: u32,
        ) -> isize;
        fn SetupDiEnumDeviceInterfaces(
            dev_info: isize,
            dev_info_data: *const c_void,
            interface_class_guid: *const u8,
            member_index: u32,
            dev_interface_data: *mut SpDeviceInterfaceData,
        ) -> i32;
        fn SetupDiGetDeviceInterfaceDetailW(
            dev_info: isize,
            dev_interface_data: *mut SpDeviceInterfaceData,
            dev_interface_detail: *mut c_void,
            detail_size: u32,
            required_size: *mut u32,
            device_info_data: *mut c_void,
        ) -> i32;
        fn SetupDiDestroyDeviceInfoList(dev_info: isize) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCommState(handle: *mut c_void, dcb: *mut Dcb) -> i32;
        fn SetCommState(handle: *mut c_void, dcb: *const Dcb) -> i32;
    }

    #[repr(C)]
    pub struct SpDeviceInterfaceData {
        pub cb_size: u32,
        pub interface_class_guid: [u8; 16],
        pub flags: u32,
        pub reserved: usize,
    }

    #[repr(C)]
    pub struct Dcb {
        pub dcb_length: u32,
        pub baud_rate: u32,
        pub flags: u32,
        pub w_reserved: u16,
        pub xon_lim: u16,
        pub xoff_lim: u16,
        pub byte_size: u8,
        pub parity: u8,
        pub stop_bits: u8,
        pub xon_char: u8,
        pub xoff_char: u8,
        pub error_char: u8,
        pub eof_char: u8,
        pub evt_char: u8,
        pub w_reserved1: u16,
    }

    const DIGCF_PRESENT: u32 = 0x02;
    const DIGCF_DEVICEINTERFACE: u32 = 0x10;
    const INVALID_HANDLE_VALUE: isize = -1;

    /// `GUID_DEVINTERFACE_HID` = `{4D1E55B2-F16F-11CF-88CB-001111000030}`（内存字节序）
    pub const GUID_DEVINTERFACE_HID: [u8; 16] = [
        0xB2, 0x55, 0x1E, 0x4D, 0x6F, 0xF1, 0xCF, 0x11, 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30,
    ];
    /// 枚举一类设备接口的 `DevicePath`（`SetupDiGetClassDevsW` + `SetupDiEnumDeviceInterfaces` +
    /// `SetupDiGetDeviceInterfaceDetailW`）。与 HidSharp `Device.DevicePath` 同源。
    pub fn device_paths(guid: &[u8; 16]) -> Vec<String> {
        let mut out = Vec::new();
        unsafe {
            let h = SetupDiGetClassDevsW(
                guid.as_ptr(),
                std::ptr::null(),
                0,
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            );
            if h == INVALID_HANDLE_VALUE || h == 0 {
                return out;
            }
            for idx in 0..512u32 {
                let mut did: SpDeviceInterfaceData = std::mem::zeroed();
                did.cb_size = std::mem::size_of::<SpDeviceInterfaceData>() as u32;
                if SetupDiEnumDeviceInterfaces(
                    h,
                    std::ptr::null(),
                    guid.as_ptr(),
                    idx,
                    &mut did,
                ) == 0
                {
                    break;
                }
                let mut req: u32 = 0;
                SetupDiGetDeviceInterfaceDetailW(
                    h,
                    &mut did,
                    std::ptr::null_mut(),
                    0,
                    &mut req,
                    std::ptr::null_mut(),
                );
                if req == 0 {
                    continue;
                }
                let mut buf: Vec<u8> = vec![0u8; req as usize];
                // `SP_DEVICE_INTERFACE_DETAIL_DATA_W.cbSize`：x64 = 8、x86 = 6
                let cb: u32 = if std::mem::size_of::<usize>() == 8 { 8 } else { 6 };
                std::ptr::copy_nonoverlapping(cb.to_le_bytes().as_ptr(), buf.as_mut_ptr(), 4);
                if SetupDiGetDeviceInterfaceDetailW(
                    h,
                    &mut did,
                    buf.as_mut_ptr() as *mut c_void,
                    req,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ) == 0
                {
                    continue;
                }
                // 细节数据 = cbSize(4) + 以 0 结尾的宽字符串
                let wide: Vec<u16> = buf[4..]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|c| *c != 0)
                    .collect();
                if !wide.is_empty() {
                    out.push(String::from_utf16_lossy(&wide));
                }
            }
            SetupDiDestroyDeviceInfoList(h);
        }
        out
    }

    /// 给已打开的串口句柄设 DCB（9600 8N1、二进制模式）。
    /// 实测（`artifacts/hidprobe`，真 HidSharp 2.1.0）：`SerialStream` 默认
    /// `BaudRate=9600 DataBits=8 Parity=None StopBits=1` → 与本实现一致。
    pub fn configure_comm(handle: isize) -> Result<(), String> {
        unsafe {
            let mut dcb: Dcb = std::mem::zeroed();
            dcb.dcb_length = std::mem::size_of::<Dcb>() as u32;
            if GetCommState(handle as *mut c_void, &mut dcb) == 0 {
                return Err("GetCommState 失败".to_string());
            }
            dcb.baud_rate = 9600;
            dcb.byte_size = 8;
            dcb.parity = 0;
            dcb.stop_bits = 0;
            dcb.flags = 1; // fBinary
            if SetCommState(handle as *mut c_void, &dcb) == 0 {
                return Err("SetCommState 失败".to_string());
            }
            Ok(())
        }
    }
}

/// Windows 串口枚举：读注册表 `HKLM\HARDWARE\DEVICEMAP\SERIALCOMM`（值的数据是 `COM4` 这种串）
/// → `\\.\COM4`（与实测的 HidSharp `DevicePath` 一致）。
#[cfg(windows)]
mod win_com {
    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            subkey: *const u16,
            options: u32,
            sam: u32,
            result: *mut isize,
        ) -> i32;
        fn RegEnumValueW(
            hkey: isize,
            index: u32,
            value_name: *mut u16,
            name_len: *mut u32,
            reserved: *mut u32,
            ty: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    const HKEY_LOCAL_MACHINE: isize = 0x80000002u32 as i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const ERROR_SUCCESS: i32 = 0;
    const ERROR_MORE_DATA: i32 = 234;
    const ERROR_NO_MORE_ITEMS: i32 = 259;

    /// 返回 `\\.\COMx`（同 HidSharp `GetSerialDevices()` 的 `DevicePath`）。
    pub fn com_devices() -> Vec<String> {
        let mut out = Vec::new();
        unsafe {
            let sub: Vec<u16> = "HARDWARE\\DEVICEMAP\\SERIALCOMM"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut key: isize = 0;
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.as_ptr(), 0, KEY_READ, &mut key)
                != ERROR_SUCCESS
            {
                return out;
            }
            for idx in 0..64u32 {
                let mut name = [0u16; 256];
                let mut name_len = name.len() as u32;
                let mut ty: u32 = 0;
                let mut data = [0u8; 256];
                let mut data_len = data.len() as u32;
                let rc = RegEnumValueW(
                    key,
                    idx,
                    name.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    &mut ty,
                    data.as_mut_ptr(),
                    &mut data_len,
                );
                if rc == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
                    continue;
                }
                // REG_SZ：UTF-16LE 宽串（以 0 结尾）
                let wide: Vec<u16> = data[..data_len as usize]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|c| *c != 0)
                    .collect();
                if wide.is_empty() {
                    continue;
                }
                let name = String::from_utf16_lossy(&wide);
                out.push(format!("\\\\.\\{}", name.trim()));
            }
            RegCloseKey(key);
        }
        out.sort();
        out.dedup();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 设备枚举冒烟：打印实际结果；Windows 上断言路径形态 = HidSharp 实测的形态
    /// （串口 `\\.\COMn`、HID `\\?\hid#...`）。
    #[test]
    fn enum_smoke_prints_devices() {
        let coms = com_names();
        let hids = hid_ids();
        println!("com_names({})={coms:?}", coms.len());
        println!("hid_ids({})={hids:?}", hids.len());
        if cfg!(windows) {
            for c in &coms {
                assert!(c.starts_with(r"\\.\"), "com path should start with dot-backslash-dot-backslash: {c:?}");
            }
            for h in &hids {
                assert!(h.starts_with(r"\\?\hid#"), "hid path should look like \\?\\hid#...: {h:?}");
            }
        }
    }
}
