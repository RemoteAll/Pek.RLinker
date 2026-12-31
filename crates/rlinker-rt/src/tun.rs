//! 虚拟网卡设备适配（L3）：Linux `/dev/net/tun`、Windows `wintun.dll`，以及进程内回环设备（测试/诊断）。
//!
//! 职责边界：本模块只做「操作系统设备 ↔ IP 包」的平台 I/O 与地址/路由配置；
//! 路由判定（最长前缀匹配、TTL 递减等）在 `rlinker-core::vnet`（纯逻辑，与 Zig 端对齐）。

use std::collections::VecDeque;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;
#[cfg(windows)]
use tokio::sync::mpsc;

/// 统一虚拟网卡设备（系统 TUN / 进程内回环 / 外部 fd）。
pub enum VnetDevice {
    #[cfg(target_os = "linux")]
    Tun(LinuxTun),
    #[cfg(windows)]
    Wintun(WintunDevice),
    /// 外部 fd：Android `VpnService.Builder.establish()` / 鸿蒙 `VpnExtensionAbility` 建好的 tun fd
    /// （raw IP 包读写，无 4 字节前缀）。平台层先 `set_external_fd(fd)`，再 `create("fd", name)` 接管。
    #[cfg(unix)]
    ExternalFd(ExternalFdTun),
    Loopback(LoopbackDevice),
}

impl VnetDevice {
    /// 创建设备：`kind` 为 `"os"`（系统 TUN）或 `"loopback"`（进程内回环，测试用）。
    pub async fn create(kind: &str, name: &str) -> io::Result<Self> {
        match kind {
            "loopback" => Ok(VnetDevice::Loopback(LoopbackDevice::new(name))),
            "os" => {
                #[cfg(target_os = "linux")]
                {
                    return Ok(VnetDevice::Tun(LinuxTun::create(name)?));
                }
                #[cfg(windows)]
                {
                    return Ok(VnetDevice::Wintun(WintunDevice::create(name)?));
                }
                #[cfg(not(any(target_os = "linux", windows)))]
                {
                    let _ = name;
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "当前平台尚未实现系统 TUN 设备（已支持 Linux /dev/net/tun 与 Windows wintun）",
                    ))
                }
            }
            // 手机端（Android VpnService / 鸿蒙 VpnExtensionAbility）：平台层把 tun fd 交给
            // `set_external_fd(fd)`，这里接管该 fd 作为虚拟网卡设备（地址/路由由平台层配置，不走 `ip`）。
            "fd" => {
                #[cfg(unix)]
                {
                    let fd = take_external_fd().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            "未收到外部 TUN fd：平台层需先调用 set_external_fd(fd)\n· Android：VpnService.Builder.establish() 的 fd\n· 鸿蒙：VpnExtensionAbility 的 tun fd",
                        )
                    })?;
                    return Ok(VnetDevice::ExternalFd(ExternalFdTun::from_raw_fd(fd, name)?));
                }
                #[cfg(not(unix))]
                {
                    let _ = name;
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "当前平台不支持外部 fd 虚拟网卡（kind=fd 仅 unix 版 Android/鸿蒙/桌面可用）",
                    ))
                }
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("未知虚拟网卡类型 {other:?}（可选 os / fd / loopback）"),
            )),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            #[cfg(target_os = "linux")]
            VnetDevice::Tun(_) => "os",
            #[cfg(windows)]
            VnetDevice::Wintun(_) => "os",
            #[cfg(unix)]
            VnetDevice::ExternalFd(_) => "fd",
            VnetDevice::Loopback(_) => "loopback",
        }
    }

    pub fn name(&self) -> String {
        match self {
            #[cfg(target_os = "linux")]
            VnetDevice::Tun(t) => t.name.clone(),
            #[cfg(windows)]
            VnetDevice::Wintun(w) => w.name.clone(),
            #[cfg(unix)]
            VnetDevice::ExternalFd(t) => t.name.clone(),
            VnetDevice::Loopback(l) => l.name.clone(),
        }
    }

    pub fn is_closed(&self) -> bool {
        match self {
            #[cfg(target_os = "linux")]
            VnetDevice::Tun(t) => t.closed.load(Ordering::Relaxed),
            #[cfg(windows)]
            VnetDevice::Wintun(w) => w.closed.load(Ordering::Relaxed),
            #[cfg(unix)]
            VnetDevice::ExternalFd(t) => t.closed.load(Ordering::Relaxed),
            VnetDevice::Loopback(l) => l.closed.load(Ordering::Relaxed),
        }
    }

    /// 异步读取一个 IP 包（阻塞到有包或设备关闭）。
    pub async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(target_os = "linux")]
            VnetDevice::Tun(t) => t.read_packet(buf).await,
            #[cfg(windows)]
            VnetDevice::Wintun(w) => w.read_packet(buf).await,
            #[cfg(unix)]
            VnetDevice::ExternalFd(t) => t.read_packet(buf).await,
            VnetDevice::Loopback(l) => l.read_packet(buf).await,
        }
    }

    /// 写入一个 IP 包（由本端 OS 发出）。
    pub async fn write_packet(&self, pkt: &[u8]) -> io::Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            VnetDevice::Tun(t) => t.write_packet(pkt).await,
            #[cfg(windows)]
            VnetDevice::Wintun(w) => w.write_packet(pkt).await,
            #[cfg(unix)]
            VnetDevice::ExternalFd(t) => t.write_packet(pkt).await,
            VnetDevice::Loopback(l) => l.write_packet(pkt).await,
        }
    }

    pub fn as_loopback(&self) -> Option<&LoopbackDevice> {
        match self {
            VnetDevice::Loopback(l) => Some(l),
            _ => None,
        }
    }

    pub fn close(&self) {
        match self {
            #[cfg(target_os = "linux")]
            VnetDevice::Tun(t) => t.close(),
            #[cfg(windows)]
            VnetDevice::Wintun(w) => w.close(),
            #[cfg(unix)]
            VnetDevice::ExternalFd(t) => t.close(),
            VnetDevice::Loopback(l) => l.close(),
        }
    }
}

// ---------------------------------------------------------------------------
// Linux: /dev/net/tun
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
pub struct LinuxTun {
    name: String,
    file: tokio::io::unix::AsyncFd<std::fs::File>,
    closed: AtomicBool,
}

#[cfg(target_os = "linux")]
const TUNSETIFF: u32 = 0x4004_54ca;
#[cfg(target_os = "linux")]
const IFF_TUN: i16 = 0x0001;
#[cfg(target_os = "linux")]
const IFF_NO_PI: i16 = 0x1000;

#[cfg(target_os = "linux")]
impl LinuxTun {
    pub fn create(name: &str) -> io::Result<Self> {
        use std::os::unix::io::FromRawFd;
        let path = b"/dev/net/tun\0";
        let fd = unsafe {
            libc::open(
                path.as_ptr() as *const libc::c_char,
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "打开 /dev/net/tun 失败: {e}（需要 root 或 CAP_NET_ADMIN 权限，且内核启用 tun 模块）"
                ),
            ));
        }
        // struct ifreq: [0..16] ifr_name，[16..18] ifr_flags（i16 本机序）
        let mut ifr = [0u8; 40];
        let nb = name.as_bytes();
        let n = nb.len().min(15);
        if n > 0 {
            ifr[..n].copy_from_slice(&nb[..n]);
        }
        let flags = IFF_TUN | IFF_NO_PI;
        ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
        let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, ifr.as_mut_ptr()) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(io::Error::new(
                e.kind(),
                format!("创建 TUN 设备 {name:?} 失败: {e}（需要 root/CAP_NET_ADMIN；名称需合法且不重名）"),
            ));
        }
        let end = ifr[..16].iter().position(|&b| b == 0).unwrap_or(16);
        let actual = String::from_utf8_lossy(&ifr[..end]).to_string();
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        // SAFETY: File 拥有有效 fd，且在 AsyncFd 存活期间不会被替换/关闭。
        let afd = unsafe { tokio::io::unix::AsyncFd::register(file) }.map_err(|e| {
            let (_, cause) = e.into_parts();
            io::Error::new(
                cause.kind(),
                format!("注册 TUN 设备 {actual} 到 tokio 失败: {cause}"),
            )
        })?;
        Ok(Self {
            name: actual,
            file: afd,
            closed: AtomicBool::new(false),
        })
    }

    pub async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        use std::io::Read;
        loop {
            if self.closed.load(Ordering::Relaxed) {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "TUN 设备已关闭"));
            }
            let mut guard = self.file.readable().await?;
            match guard.try_io(|inner| {
                let mut f = inner.get_ref();
                f.read(buf)
            }) {
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    pub async fn write_packet(&self, pkt: &[u8]) -> io::Result<()> {
        use std::io::Write;
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "TUN 设备已关闭"));
            }
            let mut guard = self.file.writable().await?;
            match guard.try_io(|inner| {
                let mut f = inner.get_ref();
                f.write(pkt)
            }) {
                Ok(Ok(n)) if n == pkt.len() => return Ok(()),
                Ok(Ok(n)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        format!("TUN 写包不完整: {n}/{} 字节", pkt.len()),
                    ))
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    pub fn close(&self) {
        // 非持久化 tun：fd 关闭即销毁设备；这里只置标志让桥接任务退出。
        self.closed.store(true, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------
// 外部 fd 的 TUN 设备（Android VpnService / 鸿蒙 VpnExtensionAbility）
//
// 与 LinuxTun 的唯一区别：fd 不是自己 `open(/dev/net/tun)+TUNSETIFF` 建的，而是平台层
// （Kotlin 的 `VpnService.Builder.establish()` / ArkTS 的 VpnExtensionAbility）建好后交过来。
// 包格式同为 raw IP（IFF_NO_PI），所以读写逻辑一致。fd 的生命周期移交本库（close 时关闭）。
// ---------------------------------------------------------------------------

/// 待消费的外部 TUN fd（平台层 `set_external_fd` 写入，`create("fd", name)` 取走）。
static PENDING_EXTERNAL_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// 把平台层拿到的 tun fd 交给本库；之后 `VnetDevice::create("fd", name)` 会接管它。
pub fn set_external_fd(fd: i32) {
    PENDING_EXTERNAL_FD.store(fd, Ordering::SeqCst);
}

/// 取走并清空待用的外部 fd。
pub fn take_external_fd() -> Option<i32> {
    let fd = PENDING_EXTERNAL_FD.swap(-1, Ordering::SeqCst);
    if fd >= 0 {
        Some(fd)
    } else {
        None
    }
}

#[cfg(unix)]
pub struct ExternalFdTun {
    name: String,
    file: tokio::io::unix::AsyncFd<std::fs::File>,
    closed: AtomicBool,
}

#[cfg(unix)]
impl ExternalFdTun {
    /// 接管外部 tun fd（raw IP 包读写）。需要 fd 有效；本函数会把它置为 `O_NONBLOCK`。
    pub fn from_raw_fd(fd: i32, name: &str) -> io::Result<Self> {
        use std::os::unix::io::FromRawFd;
        if fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("外部 TUN fd 非法: {fd}"),
            ));
        }
        // AsyncFd 要求非阻塞：VpnService 的 fd 默认是阻塞的，这里置 O_NONBLOCK
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        // SAFETY: File 拥有有效 fd，且在 AsyncFd 存活期间不会被替换/关闭。
        let afd = unsafe { tokio::io::unix::AsyncFd::register(file) }.map_err(|e| {
            let (_, cause) = e.into_parts();
            io::Error::new(
                cause.kind(),
                format!("注册外部 TUN fd {fd} 到 tokio 失败: {cause}"),
            )
        })?;
        Ok(Self {
            name: name.to_string(),
            file: afd,
            closed: AtomicBool::new(false),
        })
    }

    pub async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        use std::io::Read;
        loop {
            if self.closed.load(Ordering::Relaxed) {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "TUN 设备已关闭"));
            }
            let mut guard = self.file.readable().await?;
            match guard.try_io(|inner| {
                let mut f = inner.get_ref();
                f.read(buf)
            }) {
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    pub async fn write_packet(&self, pkt: &[u8]) -> io::Result<()> {
        use std::io::Write;
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "TUN 设备已关闭"));
            }
            let mut guard = self.file.writable().await?;
            match guard.try_io(|inner| {
                let mut f = inner.get_ref();
                f.write(pkt)
            }) {
                Ok(Ok(n)) if n == pkt.len() => return Ok(()),
                Ok(Ok(n)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        format!("TUN 写包不完整: {n}/{} 字节", pkt.len()),
                    ))
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------
// Windows: wintun.dll（动态加载，不引入额外 crate）
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub mod wintun_ffi {
    use std::ffi::c_void;
    use std::io;
    use std::sync::Arc;

    pub type Handle = *mut c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lpfilename: *const u16) -> Handle;
        fn GetProcAddress(hmodule: Handle, lpprocname: *const u8) -> *mut c_void;
        fn FreeLibrary(hmodule: Handle) -> i32;
        fn WaitForSingleObject(hhandle: Handle, dwmilliseconds: u32) -> u32;
    }

    /// 原始句柄包装（wintun 句柄跨线程使用是安全的，按文档）。
    #[derive(Clone, Copy)]
    pub struct SendPtr(pub Handle);
    unsafe impl Send for SendPtr {}
    unsafe impl Sync for SendPtr {}

    impl SendPtr {
        /// 取原始句柄。闭包内一律用本方法访问：直接写 `p.0` 会被 2021 版闭包按字段（裸指针）捕获。
        pub fn raw(&self) -> Handle {
            self.0
        }
    }

    pub fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn wait_for_single_object(h: Handle, ms: u32) -> u32 {
        unsafe { WaitForSingleObject(h, ms) }
    }

    pub type CreateAdapterFn =
        unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> Handle;
    pub type OpenAdapterFn = unsafe extern "system" fn(*const u16) -> Handle;
    pub type CloseAdapterFn = unsafe extern "system" fn(Handle);
    pub type StartSessionFn = unsafe extern "system" fn(Handle, u32) -> Handle;
    pub type EndSessionFn = unsafe extern "system" fn(Handle);
    pub type GetReadWaitEventFn = unsafe extern "system" fn(Handle) -> Handle;
    pub type ReceivePacketFn = unsafe extern "system" fn(Handle, *mut u32) -> *mut u8;
    pub type ReleaseReceivePacketFn = unsafe extern "system" fn(Handle, *const u8);
    pub type AllocateSendPacketFn = unsafe extern "system" fn(Handle, u32) -> *mut u8;
    pub type SendPacketFn = unsafe extern "system" fn(Handle, *const u8);

    /// 已加载的 wintun.dll 与导出函数表（Drop 时 FreeLibrary）。
    pub struct WintunLib {
        module: Handle,
        pub create_adapter: CreateAdapterFn,
        pub open_adapter: OpenAdapterFn,
        pub close_adapter: CloseAdapterFn,
        pub start_session: StartSessionFn,
        pub end_session: EndSessionFn,
        pub get_read_wait_event: GetReadWaitEventFn,
        pub receive_packet: ReceivePacketFn,
        pub release_receive_packet: ReleaseReceivePacketFn,
        pub allocate_send_packet: AllocateSendPacketFn,
        pub send_packet: SendPacketFn,
    }
    unsafe impl Send for WintunLib {}
    unsafe impl Sync for WintunLib {}

    impl Drop for WintunLib {
        fn drop(&mut self) {
            unsafe { FreeLibrary(self.module) };
        }
    }

    impl WintunLib {
        /// 查找顺序：环境变量 `RLINKER_WINTUN_DLL` → 程序同目录 `wintun.dll` → 系统/PATH。
        pub fn load() -> io::Result<Arc<Self>> {
            let mut tried: Vec<String> = Vec::new();
            let mut module: Handle = std::ptr::null_mut();
            if let Ok(p) = std::env::var("RLINKER_WINTUN_DLL") {
                let p = p.trim().to_string();
                if !p.is_empty() {
                    tried.push(format!("环境变量 RLINKER_WINTUN_DLL={p}"));
                    let w = wide(&p);
                    module = unsafe { LoadLibraryW(w.as_ptr()) };
                }
            }
            if module.is_null() {
                if let Ok(exe) = std::env::current_exe() {
                    if let Some(dir) = exe.parent() {
                        let cand = dir.join("wintun.dll");
                        tried.push(cand.display().to_string());
                        if cand.exists() {
                            let w = wide(&cand.to_string_lossy());
                            module = unsafe { LoadLibraryW(w.as_ptr()) };
                        }
                    }
                }
            }
            if module.is_null() {
                tried.push("PATH/系统目录 wintun.dll".to_string());
                let w = wide("wintun.dll");
                module = unsafe { LoadLibraryW(w.as_ptr()) };
            }
            if module.is_null() {
                let e = io::Error::last_os_error();
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "加载 wintun.dll 失败: {e}（已尝试: {}；请把 wintun.dll 放到程序目录，或设置 RLINKER_WINTUN_DLL 指向它）",
                        tried.join(" ; ")
                    ),
                ));
            }

            macro_rules! sym {
                ($name:literal, $ty:ty) => {{
                    let ptr = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
                    if ptr.is_null() {
                        unsafe { FreeLibrary(module) };
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            concat!("wintun.dll 缺少导出函数 ", $name, "（文件过旧或不是 Wintun 官方 dll）"),
                        ));
                    }
                    unsafe { std::mem::transmute::<*mut c_void, $ty>(ptr) }
                }};
            }

            let lib = WintunLib {
                module,
                create_adapter: sym!("WintunCreateAdapter", CreateAdapterFn),
                open_adapter: sym!("WintunOpenAdapter", OpenAdapterFn),
                close_adapter: sym!("WintunCloseAdapter", CloseAdapterFn),
                start_session: sym!("WintunStartSession", StartSessionFn),
                end_session: sym!("WintunEndSession", EndSessionFn),
                get_read_wait_event: sym!("WintunGetReadWaitEvent", GetReadWaitEventFn),
                receive_packet: sym!("WintunReceivePacket", ReceivePacketFn),
                release_receive_packet: sym!("WintunReleaseReceivePacket", ReleaseReceivePacketFn),
                allocate_send_packet: sym!("WintunAllocateSendPacket", AllocateSendPacketFn),
                send_packet: sym!("WintunSendPacket", SendPacketFn),
            };
            Ok(Arc::new(lib))
        }
    }
}

#[cfg(windows)]
pub struct WintunDevice {
    name: String,
    lib: Arc<wintun_ffi::WintunLib>,
    session: wintun_ffi::SendPtr,
    adapter: wintun_ffi::SendPtr,
    rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    closed: Arc<AtomicBool>,
    reader: Mutex<Option<std::thread::JoinHandle<()>>>,
}

#[cfg(windows)]
const WINTUN_RING_SIZE: u32 = 0x40000; // 256 KiB（wintun 要求 2 的幂且 >= 128 KiB）

#[cfg(windows)]
impl WintunDevice {
    pub fn create(name: &str) -> io::Result<Self> {
        use wintun_ffi::{wide, SendPtr};
        let lib = wintun_ffi::WintunLib::load()?;
        let name_w = wide(name);
        let tunnel_w = wide("Pek.RLinker");
        let mut adapter = unsafe { (lib.open_adapter)(name_w.as_ptr()) };
        if adapter.is_null() {
            adapter = unsafe {
                (lib.create_adapter)(name_w.as_ptr(), tunnel_w.as_ptr(), std::ptr::null())
            };
        }
        if adapter.is_null() {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(
                e.kind(),
                format!("创建 wintun 网卡 {name:?} 失败: {e}（需要管理员权限；若存在同名但无法打开的网卡请先删除）"),
            ));
        }
        let session = unsafe { (lib.start_session)(adapter, WINTUN_RING_SIZE) };
        if session.is_null() {
            let e = io::Error::last_os_error();
            unsafe { (lib.close_adapter)(adapter) };
            return Err(io::Error::new(
                e.kind(),
                format!("启动 wintun 会话失败（网卡 {name}）: {e}"),
            ));
        }
        let event = unsafe { (lib.get_read_wait_event)(session) };
        if event.is_null() {
            let e = io::Error::last_os_error();
            unsafe {
                (lib.end_session)(session);
                (lib.close_adapter)(adapter);
            }
            return Err(io::Error::new(
                e.kind(),
                format!("获取 wintun 读事件失败（网卡 {name}）: {e}"),
            ));
        }

        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        let closed = Arc::new(AtomicBool::new(false));
        let closed_t = closed.clone();
        let lib_t = lib.clone();
        let session_p = SendPtr(session);
        let event_p = SendPtr(event);
        let thread_name = format!("wintun-{name}");
        let reader = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                while !closed_t.load(Ordering::Relaxed) {
                    // 200ms 超时用于感知关闭标志
                    let w = wintun_ffi::wait_for_single_object(event_p.raw(), 200);
                    if w != 0 {
                        continue; // WAIT_TIMEOUT(258) 或失败
                    }
                    loop {
                        if closed_t.load(Ordering::Relaxed) {
                            break;
                        }
                        let mut size: u32 = 0;
                        let ptr = unsafe { (lib_t.receive_packet)(session_p.raw(), &mut size) };
                        if ptr.is_null() {
                            break; // ERROR_NO_MORE_ITEMS：本轮读空
                        }
                        let pkt =
                            unsafe { std::slice::from_raw_parts(ptr, size as usize).to_vec() };
                        unsafe { (lib_t.release_receive_packet)(session_p.raw(), ptr) };
                        if tx.blocking_send(pkt).is_err() {
                            closed_t.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }
            })
            .map_err(|e| {
                io::Error::new(e.kind(), format!("启动 wintun 接收线程失败: {e}"))
            })?;

        Ok(Self {
            name: name.to_string(),
            lib,
            session: SendPtr(session),
            adapter: SendPtr(adapter),
            rx: tokio::sync::Mutex::new(rx),
            closed,
            reader: Mutex::new(Some(reader)),
        })
    }

    pub async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        let pkt = { self.rx.lock().await.recv().await };
        match pkt {
            Some(p) => {
                if p.len() > buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("wintun 收到的包 {} 字节超过缓冲区 {} 字节", p.len(), buf.len()),
                    ));
                }
                buf[..p.len()].copy_from_slice(&p);
                Ok(p.len())
            }
            None => Err(io::Error::new(io::ErrorKind::NotConnected, "wintun 设备已关闭")),
        }
    }

    pub async fn write_packet(&self, pkt: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "wintun 设备已关闭"));
        }
        let ptr = unsafe { (self.lib.allocate_send_packet)(self.session.raw(), pkt.len() as u32) };
        if ptr.is_null() {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("wintun 分配发送缓冲失败（环形缓冲满或会话已结束）: {e}"),
            ));
        }
        unsafe {
            std::ptr::copy_nonoverlapping(pkt.as_ptr(), ptr, pkt.len());
            (self.lib.send_packet)(self.session.raw(), ptr);
        }
        Ok(())
    }

    pub fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let reader = self.reader.lock().unwrap().take();
        let lib = self.lib.clone();
        let session = self.session;
        let adapter = self.adapter;
        // 接收线程在 200ms 内自行退出；清理放到独立线程，避免阻塞 async 调用方
        std::thread::spawn(move || {
            if let Some(t) = reader {
                let _ = t.join();
            }
            unsafe {
                (lib.end_session)(session.raw());
                (lib.close_adapter)(adapter.raw());
            }
        });
    }
}

#[cfg(windows)]
impl Drop for WintunDevice {
    fn drop(&mut self) {
        self.close();
    }
}

// ---------------------------------------------------------------------------
// 进程内回环设备（验证路由/桥接逻辑，不需要管理员/驱动）
// ---------------------------------------------------------------------------

pub struct LoopbackDevice {
    name: String,
    closed: AtomicBool,
    /// 「OS 侧」注入、等待 bridge 读取的包
    in_q: Mutex<VecDeque<Vec<u8>>>,
    in_notify: Notify,
    /// bridge 写入、「OS 侧」通过 API 取走的包
    out_q: Mutex<VecDeque<Vec<u8>>>,
}

impl LoopbackDevice {
    pub fn new(name: &str) -> Self {
        let name = if name.trim().is_empty() {
            "loopback".to_string()
        } else {
            name.to_string()
        };
        Self {
            name,
            closed: AtomicBool::new(false),
            in_q: Mutex::new(VecDeque::new()),
            in_notify: Notify::new(),
            out_q: Mutex::new(VecDeque::new()),
        }
    }

    /// 模拟 OS 发出一个 IP 包（进入 bridge 的读取队列）。
    pub fn os_inject(&self, pkt: Vec<u8>) -> io::Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "回环设备已关闭"));
        }
        self.in_q.lock().unwrap().push_back(pkt);
        self.in_notify.notify_one();
        Ok(())
    }

    /// 取走 bridge 写入「OS 侧」的全部 IP 包。
    pub fn os_drain(&self) -> Vec<Vec<u8>> {
        let mut q = self.out_q.lock().unwrap();
        std::mem::take(&mut *q).into_iter().collect()
    }

    pub async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            {
                let mut q = self.in_q.lock().unwrap();
                if let Some(p) = q.pop_front() {
                    if p.len() > buf.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("回环包 {} 字节超过缓冲区 {} 字节", p.len(), buf.len()),
                        ));
                    }
                    buf[..p.len()].copy_from_slice(&p);
                    return Ok(p.len());
                }
            }
            if self.closed.load(Ordering::Relaxed) {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "回环设备已关闭"));
            }
            self.in_notify.notified().await;
        }
    }

    pub async fn write_packet(&self, pkt: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "回环设备已关闭"));
        }
        let mut q = self.out_q.lock().unwrap();
        if q.len() >= 1024 {
            q.pop_front(); // 限制堆积，避免无界增长
        }
        q.push_back(pkt.to_vec());
        Ok(())
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        // notify_one 会留下一个许可，保证正在等待的 read_packet 能醒来看到关闭标志
        self.in_notify.notify_one();
    }
}

/// 关闭回环/系统设备的统一入口（供持有 Arc<VnetDevice> 处调用）。
pub fn close_device(device: &Arc<VnetDevice>) {
    device.close();
}

// ---------------------------------------------------------------------------
// 地址与路由配置（Linux: ip / Windows: netsh，需要 root / 管理员）
// ---------------------------------------------------------------------------

/// Windows `CREATE_NO_WINDOW`（`0x08000000`）—— 对齐 C# `CommandHelper.Execute` 的 `CreateNoWindow = true`。
///
/// 父进程没有可见控制台（被星尘 / `Start-Process -WindowStyle Hidden` / 服务方式启动）时，
/// `netsh` / `powershell` / `cmd` 这类控制台子进程会**新建一个可见的 conhost 窗口** → 每调一次闪一个黑框
/// （用户现场「经常性的弹出控制台，很影响使用」）。加上这个标志子进程同样有控制台但不显示窗口。
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 起一个**不弹控制台窗口**的 tokio 子进程命令（Windows 设 `CREATE_NO_WINDOW`；其它平台原样）。
pub fn hidden_tokio_command(program: &str) -> tokio::process::Command {
    let mut c = tokio::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c
}

/// 同上，`std::process::Command` 版（`sys_id` 的 `whoami` / `cmd /C ver` 等一次性调用）。
pub fn hidden_std_command(program: &str) -> std::process::Command {
    let mut c = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c
}

async fn run_cmd(program: &str, args: &[String], what: &str) -> io::Result<String> {
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        hidden_tokio_command(program).args(args).output(),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{what} 超时（10s）：{program} {}", args.join(" ")),
        )
    })?
    .map_err(|e| io::Error::new(e.kind(), format!("{what} 启动 {program} 失败: {e}")))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        let snippet: String = format!("{stdout} {stderr}").chars().take(300).collect();
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "{what} 失败（{program} {} 退出码 {:?}）：{}",
                args.join(" "),
                out.status.code(),
                snippet.trim()
            ),
        ));
    }
    Ok(stdout)
}

/// 第 211 步：虚拟网卡默认 MTU —— C# `TuntapConfigTransfer.Mtu` = `Info.Mtu>0 ? … : networkInfo.Mtu>0 ? … : 1420`。
/// C# `LinkerTunDeviceAdapter.Setup` 末尾 `linkerTunDevice.SetMtu(info.Mtu)`（Windows: `netsh interface ipv4/ipv6
/// set subinterface {n} mtu=1420 store=persistent` + `Set-NetConnectionProfile … Private`）。
/// 不设（wintun 默认 1500）→ 远程桌面这类大包走隧道会超过公网 MTU（常见 1492）→ 被分片/丢弃 → 卡、3 FPS。
pub const DEFAULT_MTU: u32 = 1420;

/// Windows `netsh interface ipv4/ipv6 set subinterface {device} mtu={mtu} store=persistent`（两条，C# 同）。
pub fn mtu_netsh_commands(device: &str, mtu: u32) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for family in ["ipv4", "ipv6"] {
        out.push(vec![
            "interface".to_string(),
            family.to_string(),
            "set".to_string(),
            "subinterface".to_string(),
            device.to_string(),
            format!("mtu={mtu}"),
            "store=persistent".to_string(),
        ]);
    }
    out
}

/// 设置虚拟网卡 MTU（Windows: `netsh … set subinterface`；Linux: `ip link set dev … mtu`）。
pub async fn set_mtu(device_name: &str, mtu: u32) -> io::Result<()> {
    let what = format!("设置网卡 {device_name} MTU {mtu}");
    #[cfg(windows)]
    {
        for args in mtu_netsh_commands(device_name, mtu) {
            run_cmd("netsh", &args, &what).await?;
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let args = vec![
            "link".to_string(),
            "set".to_string(),
            "dev".to_string(),
            device_name.to_string(),
            "mtu".to_string(),
            mtu.to_string(),
        ];
        run_cmd("ip", &args, &what).await?;
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (device_name, mtu);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "当前平台不支持设置虚拟网卡 MTU".to_string(),
        ))
    }
}

/// 配置系统 TUN 设备的 IPv4 地址（Linux: `ip`；Windows: `netsh`）。需要 root/管理员权限。
pub async fn configure_address(device_name: &str, ip: Ipv4Addr, prefix: u8) -> io::Result<()> {
    let prefix = prefix.min(32);
    let what = format!("配置网卡 {device_name} 地址 {ip}/{prefix}");
    #[cfg(windows)]
    {
        let mask = rlinker_core::vnet::prefix_to_mask(prefix);
        let args = vec![
            "interface".to_string(),
            "ipv4".to_string(),
            "set".to_string(),
            "address".to_string(),
            format!("name={device_name}"),
            "source=static".to_string(),
            format!("address={ip}"),
            format!("mask={mask}"),
        ];
        run_cmd("netsh", &args, &what).await?;
        // 第 211 步：C# `LinkerTunDeviceAdapter.Setup` 末尾 `linkerTunDevice.SetMtu(info.Mtu)`
        if let Err(e) = set_mtu(device_name, DEFAULT_MTU).await {
            log::warn!("虚拟网卡 {device_name} 设 MTU {DEFAULT_MTU} 失败（不影响连通，大包可能分片）：{e}");
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let add = vec![
            "addr".to_string(),
            "add".to_string(),
            format!("{ip}/{prefix}"),
            "dev".to_string(),
            device_name.to_string(),
        ];
        run_cmd("ip", &add, &what).await?;
        let up = vec![
            "link".to_string(),
            "set".to_string(),
            "dev".to_string(),
            device_name.to_string(),
            "up".to_string(),
        ];
        run_cmd("ip", &up, &format!("启用网卡 {device_name}")).await?;
        // 第 211 步：同 C# `SetMtu`（Linux 实现是 `ip link set dev … mtu`）
        if let Err(e) = set_mtu(device_name, DEFAULT_MTU).await {
            log::warn!("虚拟网卡 {device_name} 设 MTU {DEFAULT_MTU} 失败：{e}");
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (ip, prefix);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("当前平台不支持自动配置虚拟网卡地址（设备 {device_name}）"),
        ))
    }
}

/// 为系统 TUN 设备添加一条网段路由（网段 → 该设备）。需要 root/管理员权限。
pub async fn add_route(device_name: &str, network: Ipv4Addr, prefix: u8) -> io::Result<()> {
    let prefix = prefix.min(32);
    let what = format!("添加路由 {network}/{prefix} → {device_name}");
    #[cfg(windows)]
    {
        let args = vec![
            "interface".to_string(),
            "ipv4".to_string(),
            "add".to_string(),
            "route".to_string(),
            format!("prefix={network}/{prefix}"),
            format!("interface={device_name}"),
            "store=active".to_string(),
        ];
        run_cmd("netsh", &args, &what).await?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let args = vec![
            "route".to_string(),
            "add".to_string(),
            format!("{network}/{prefix}"),
            "dev".to_string(),
            device_name.to_string(),
        ];
        run_cmd("ip", &args, &what).await?;
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (network, prefix);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("当前平台不支持自动添加虚拟网卡路由（设备 {device_name}）"),
        ))
    }
}

/// 删除系统 TUN 设备上的一条网段路由（对应 C# `AddRoute` 里的 `RemoveRoute(removeItems)`）。
/// Windows 用 `netsh interface ipv4 delete route`（C# 用 `route delete <网段>`），Linux 用 `ip route del`。
/// 需要 root/管理员权限。
pub async fn remove_route(device_name: &str, network: Ipv4Addr, prefix: u8) -> io::Result<()> {
    let prefix = prefix.min(32);
    let what = format!("删除路由 {network}/{prefix}（设备 {device_name}）");
    #[cfg(windows)]
    {
        let args = vec![
            "interface".to_string(),
            "ipv4".to_string(),
            "delete".to_string(),
            "route".to_string(),
            format!("prefix={network}/{prefix}"),
            format!("interface={device_name}"),
            "store=active".to_string(),
        ];
        run_cmd("netsh", &args, &what).await?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let args = vec![
            "route".to_string(),
            "del".to_string(),
            format!("{network}/{prefix}"),
            "dev".to_string(),
            device_name.to_string(),
        ];
        run_cmd("ip", &args, &what).await?;
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (network, prefix);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("当前平台不支持自动删除虚拟网卡路由（设备 {device_name}）"),
        ))
    }
}

// ——————————————————————————————————————————————————————————————————————————————
// Windows 防火墙放行（1:1 移植 C# `linker.libs\FireWallHelper.cs`，第 193 步）
//
// 为什么必须有：wintun 虚拟网卡在 Windows 上默认被防火墙当作「公用网络」，
// 入站 ICMP 回显（以及任何入站）会被拦 → 对端 `TuntapPingTransfer` 的 ping 超时 →
// 面板显示「ICMP 不通」。C# 在 `linker\Program.cs:18`（启动）与
// `TuntapAdapter.SetupSuccess()`（虚拟网卡起来后）各写一遍规则，Rust 侧此前完全没移植。
// ——————————————————————————————————————————————————————————————————————————————

/// C# `FireWallHelper.Windows(fileName)` / `Windows(fileName, ip, prefixLength, lans)` 展开成 netsh 命令序列。
///
/// 两条重载在 C# 里都是「先删 6 个可能的旧规则名，再加 `program={exe}` 全协议入站放行」，
/// 网卡那条再额外给虚拟 IP 与每个 LAN 网段各加一条 `localip={ip}/{prefix}`。
/// 这里合并成一个纯函数：`nets` 为空 = 启动时那条（`Program.cs:18`）；非空 = `SetupSuccess` 那条。
pub fn firewall_netsh_commands(exe: &str, nets: &[(Ipv4Addr, u8)]) -> Vec<Vec<String>> {
    // C# `string name = Path.GetFileNameWithoutExtension(fileName);`
    let name = std::path::Path::new(exe)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("rlinker-agent")
        .to_string();
    let head = |verb: &str| {
        vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            verb.to_string(),
            "rule".to_string(),
        ]
    };
    let mut out: Vec<Vec<String>> = Vec::new();
    // C#：delete name="{name}" / "{name}.exe" / "{name}-any" / "{name}-tcp" / "{name}-udp" / "{name}-icmp"
    for del in [
        name.clone(),
        format!("{name}.exe"),
        format!("{name}-any"),
        format!("{name}-tcp"),
        format!("{name}-udp"),
        format!("{name}-icmp"),
    ] {
        let mut c = head("delete");
        c.push(format!("name={del}"));
        out.push(c);
    }
    let add = |extra: Vec<String>| {
        let mut c = head("add");
        c.push(format!("name={name}-any"));
        c.push("dir=in".to_string());
        c.push("action=allow".to_string());
        c.push("protocol=any".to_string());
        c.extend(extra);
        c.push("enable=yes".to_string());
        c
    };
    out.push(add(vec![format!("program={exe}")]));
    for (ip, prefix) in nets {
        out.push(add(vec![format!("localip={ip}/{prefix}")]));
    }
    out
}

/// C# `FireWallHelper.Write(...)`：按 [`firewall_netsh_commands`] 逐条跑 `netsh`（Windows；其它平台空操作）。
///
/// 需要管理员权限。C# 用 `CommandHelper.Windows` 逐条执行并吞掉异常；这里按日志规范：
/// `add` 失败 → `warn!`（带命令与输出片段 + 需管理员提示），`delete` 失败（规则本来不存在，正常）→ `debug!`。
pub async fn firewall_write(nets: &[(Ipv4Addr, u8)]) -> io::Result<()> {
    #[cfg(windows)]
    {
        // C# `Process.GetCurrentProcess().MainModule.FileName`：当前 exe 全路径
        let exe = match std::env::current_exe() {
            Ok(p) => {
                let s = p.to_string_lossy().to_string();
                // `current_exe` 在 Windows 上可能带 `\\?\` 前缀，netsh 不认
                s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
            }
            Err(e) => {
                log::warn!("写防火墙规则：取当前 exe 路径失败（需 program= 参数）：{e}");
                return Ok(());
            }
        };
        let cmds = firewall_netsh_commands(&exe, nets);
        let total = cmds.len();
        let mut add_failed = 0usize;
        for (i, args) in cmds.iter().enumerate() {
            let is_add = args.get(2).map(|s| s == "add").unwrap_or(false);
            let what = format!("Windows 防火墙规则（{}/{total} 条）", i + 1);
            if let Err(e) = run_cmd("netsh", args, &what).await {
                if is_add {
                    add_failed += 1;
                    log::warn!(
                        "写防火墙规则失败（需管理员权限，否则对端 ping 不通会显示「ICMP 不通」）；cmd: netsh {} → {e}",
                        args.join(" ")
                    );
                } else {
                    // 旧规则不存在时 netsh 返回非 0 —— C# 同样忽略
                    log::debug!("清理旧防火墙规则（忽略）：netsh {} → {e}", args.join(" "));
                }
            }
        }
        if add_failed == 0 {
            log::info!(
                "防火墙规则已写入：{total} 条（program + {} 个网段，C# FireWallHelper.Write）",
                nets.len()
            );
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = nets;
        log::debug!("防火墙规则：仅 Windows 需要（C# FireWallHelper 也是只处理 Windows）");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rlinker_core::vnet;

    #[tokio::test]
    async fn loopback_bridge_rw() {
        let dev = LoopbackDevice::new("t");
        let pkt = vnet::build_ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            b"hello",
        );
        dev.os_inject(pkt.clone()).unwrap();
        let mut buf = vec![0u8; 2048];
        let n = dev.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &pkt[..]);
        dev.write_packet(&buf[..n]).await.unwrap();
        let out = dev.os_drain();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], pkt);
        dev.close();
        let mut buf2 = vec![0u8; 128];
        assert!(dev.read_packet(&mut buf2).await.is_err());
    }

    #[tokio::test]
    async fn device_create_kinds() {
        let d = VnetDevice::create("loopback", "loop").await.unwrap();
        assert_eq!(d.kind(), "loopback");
        assert_eq!(d.name(), "loop");
        assert!(d.as_loopback().is_some());
        let e = VnetDevice::create("bogus", "x").await;
        assert!(e.is_err());
    }

    /// 第 202 步：外部 fd 设备（Android VpnService / 鸿蒙 VpnExtensionAbility 同形态）。
    /// 没给 fd 时 `create("fd")` 报错；`set_external_fd` 后接管该 fd，读写 raw 包（无 4 字节前缀）。
    #[cfg(unix)]
    #[tokio::test]
    async fn external_fd_device_roundtrip() {
        use std::os::unix::io::IntoRawFd;
        // 没给 fd → 明确报错（不能悄悄回落）
        let e = VnetDevice::create("fd", "vpn0").await;
        assert!(e.is_err(), "未 set_external_fd 时 create(\"fd\") 应报错");
        // 用 UnixDatagram pair 模拟「平台层给的 tun fd」：对端写一个包 → 设备读出 → 设备写回 → 对端收到
        let (a, b) = std::os::unix::net::UnixDatagram::pair().unwrap();
        b.send(b"pkt-from-os").unwrap();
        set_external_fd(a.into_raw_fd());
        let dev = VnetDevice::create("fd", "vpn0").await.unwrap();
        assert_eq!(dev.kind(), "fd");
        assert_eq!(dev.name(), "vpn0");
        let mut buf = [0u8; 128];
        let n = dev.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pkt-from-os");
        dev.write_packet(b"pkt-to-os").await.unwrap();
        let mut b2 = [0u8; 128];
        let m = b.recv(&mut b2).unwrap();
        assert_eq!(&b2[..m], b"pkt-to-os");
        dev.close();
        assert!(dev.read_packet(&mut buf).await.is_err(), "close 后读应报错");
    }

    /// 第 193 步：`firewall_netsh_commands` 逐字对齐 C# `FireWallHelper`。
    /// 启动那条（nets 空）= 6 delete + 1 add(program)；虚拟网卡那条再每网段加一条 `localip=`。
    #[test]
    fn firewall_netsh_commands_match_csharp_firewall_helper() {
        let exe = r"C:\Apps\rlinker-agent.exe";
        let program_only = firewall_netsh_commands(exe, &[]);
        assert_eq!(program_only.len(), 7, "6 条 delete + 1 条 add(program)");
        // C# 的 6 个旧规则名
        let dels: Vec<String> = program_only[..6]
            .iter()
            .map(|c| c[4].clone())
            .collect();
        assert_eq!(
            dels,
            vec![
                "name=rlinker-agent".to_string(),
                "name=rlinker-agent.exe".to_string(),
                "name=rlinker-agent-any".to_string(),
                "name=rlinker-agent-tcp".to_string(),
                "name=rlinker-agent-udp".to_string(),
                "name=rlinker-agent-icmp".to_string(),
            ]
        );
        for c in &program_only[..6] {
            assert_eq!(c[0], "advfirewall");
            assert_eq!(c[1], "firewall");
            assert_eq!(c[2], "delete");
            assert_eq!(c[3], "rule");
        }
        let add = &program_only[6];
        assert_eq!(
            add,
            &vec![
                "advfirewall".to_string(),
                "firewall".to_string(),
                "add".to_string(),
                "rule".to_string(),
                "name=rlinker-agent-any".to_string(),
                "dir=in".to_string(),
                "action=allow".to_string(),
                "protocol=any".to_string(),
                format!("program={exe}"),
                "enable=yes".to_string(),
            ]
        );
        // 虚拟网卡那条：vnet 网段 + 一个 LAN 网段 → 6 delete + 3 add
        let nets = vec![
            (Ipv4Addr::new(10, 18, 18, 3), 24u8),
            (Ipv4Addr::new(192, 168, 1, 0), 24u8),
        ];
        let with_net = firewall_netsh_commands(exe, &nets);
        assert_eq!(with_net.len(), 9);
        assert_eq!(with_net[7][4], "name=rlinker-agent-any");
        assert!(with_net[7].contains(&"localip=10.18.18.3/24".to_string()));
        assert!(with_net[8].contains(&"localip=192.168.1.0/24".to_string()));
        // program 规则与网段规则都必须 dir=in / action=allow / protocol=any / enable=yes
        for c in &with_net[6..] {
            assert!(c.contains(&"dir=in".to_string()));
            assert!(c.contains(&"action=allow".to_string()));
            assert!(c.contains(&"protocol=any".to_string()));
            assert!(c.contains(&"enable=yes".to_string()));
        }
    }

    /// 第 201 步：C# `CommandHelper.Execute` 是 `CreateNoWindow = true` —— 我们的 netsh/powershell/cmd
    /// 子进程同样不得弹控制台窗口（否则每次 netsh 闪一个黑框，用户「经常性的弹出控制台」）。
    #[test]
    fn child_processes_do_not_flash_console_windows() {
        let src = include_str!("tun.rs");
        assert!(src.contains("pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;"));
        assert!(src.contains("c.creation_flags(CREATE_NO_WINDOW);"));
        // 全文件只能在 `hidden_*_command` 里裸起一次（用 concat! 拆开，免得断言自己的字面量被算进去）
        let bare = concat!("tokio::process::Command", "::new");
        assert_eq!(
            src.matches(bare).count(),
            1,
            "netsh/route/ip 必须走 hidden_tokio_command"
        );
        assert!(src.contains("hidden_tokio_command(program).args(args).output()"));
        // sys_id 的 whoami / cmd /C ver 也走 hidden_std_command
        let sys = include_str!("sys_id.rs");
        assert!(sys.contains("hidden_std_command(\"whoami\")"));
        assert!(sys.contains("hidden_std_command(\"cmd\")"));
        assert!(!sys.contains("Command::new(\"cmd\")"), "cmd /C ver 不能裸起");
    }
}

#[cfg(test)]
mod mtu_tests {
    use super::*;

    /// 第 211 步：C# 默认 1420；netsh 命令与 C# `LinkerWinTunDevice.SetMtu` 同形（ipv4+ipv6 两条，store=persistent）。
    #[test]
    fn mtu_netsh_commands_match_csharp_set_mtu() {
        assert_eq!(DEFAULT_MTU, 1420, "C# `TuntapConfigTransfer.Mtu` 默认 1420");
        let cmds = mtu_netsh_commands("rlinker", 1420);
        assert_eq!(cmds.len(), 2, "ipv4 + ipv6");
        assert_eq!(
            cmds[0],
            vec![
                "interface".to_string(),
                "ipv4".to_string(),
                "set".to_string(),
                "subinterface".to_string(),
                "rlinker".to_string(),
                "mtu=1420".to_string(),
                "store=persistent".to_string(),
            ]
        );
        assert_eq!(cmds[1][1], "ipv6");
    }
}
