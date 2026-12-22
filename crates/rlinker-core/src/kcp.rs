//! KCP 可靠 UDP 协议（对齐 linker `linker.kcp.Kcp`）。
//!
//! 纯逻辑、无 I/O：时间由调用方传入（进程启动起的毫秒 `u32`，按 32 位回绕比较），
//! 输出报文收集在内部 `outbox`，调用方用 [`Kcp::take_outputs`] 取走发送。
//!
//! 保留 linker 扩展：ACK Range（cmd=85，`u16 count` + 每段 `start/end/timestamp` 各 u32 LE）、
//! FastAck 计数、窗口探测（WindowAsk/WindowSize）、死链检测。
//!
//! 线段格式（24 字节头 + 数据，全部小端）：
//! `[conv:u32][cmd:u8][frg:u8][wnd:u16][ts:u32][sn:u32][una:u32][len:u32][data:len]`
//! cmd：81=PUSH、82=ACK、83=WINDOW_ASK、84=WINDOW_SIZE、85=ACK_RANGE。

use std::collections::{BTreeMap, VecDeque};

pub const OVERHEAD: usize = 24;
pub const CMD_PUSH: u8 = 81;
pub const CMD_ACK: u8 = 82;
pub const CMD_WINDOW_ASK: u8 = 83;
pub const CMD_WINDOW_SIZE: u8 = 84;
pub const CMD_ACK_RANGE: u8 = 85;

pub const RTO_NO_DELAY: u32 = 30;
pub const RTO_MIN: u32 = 100;
pub const RTO_DEFAULT: u32 = 200;
pub const RTO_MAX: u32 = 60_000;

pub const DEFAULT_SEND_WINDOW: u32 = 32;
pub const DEFAULT_RECEIVE_WINDOW: u32 = 32;
pub const DEFAULT_MTU: u32 = 1400;
pub const FAST_ACK: i32 = 3;
pub const DEFAULT_INTERVAL: u32 = 100;
pub const DEAD_LINK: u32 = 20;
pub const INITIAL_THRESHOLD: u32 = 2;
pub const MINIMUM_THRESHOLD: u32 = 2;
pub const PROBE_INITIAL: u32 = 500;
pub const PROBE_LIMIT: u32 = 120_000;

const ASK_SEND: u32 = 1;
const ASK_TELL: u32 = 2;
const FLUSH_ACK_ONLY: u32 = 1;
const FLUSH_FULL: u32 = 2;
const FLUSH_PENDING: u32 = 3;
const ACK_RANGE_PAYLOAD_SIZE: usize = 12;

/// KCP 线段（同时用于发送队列/发送缓冲/接收缓冲）。
#[derive(Clone, Debug, Default)]
pub struct Segment {
    pub conv: u32,
    pub cmd: u8,
    pub frg: u8,
    pub wnd: u16,
    pub ts: u32,
    pub sn: u32,
    pub una: u32,
    pub rto: u32,
    pub transmit: u32,
    pub resendts: u32,
    pub fast_ack: u32,
    pub fast_resend_pending: bool,
    pub acked: bool,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
struct AckItem {
    sn: u32,
    ts: u32,
}

#[inline]
fn timediff(later: u32, earlier: u32) -> i32 {
    later.wrapping_sub(earlier) as i32
}

/// 编码 24 字节线段头（`len` 显式给出；数据区由调用方追加）。
fn encode_segment_header(seg: &Segment, data_len: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&seg.conv.to_le_bytes());
    out.push(seg.cmd);
    out.push(seg.frg);
    out.extend_from_slice(&seg.wnd.to_le_bytes());
    out.extend_from_slice(&seg.ts.to_le_bytes());
    out.extend_from_slice(&seg.sn.to_le_bytes());
    out.extend_from_slice(&seg.una.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
}

/// 向缓冲区追加一个数据线段（发送缓冲中的段）：更新状态 + 编码头与数据。
#[allow(clippy::too_many_arguments)]
fn emit_data_segment(
    seg: &mut Segment,
    rx_rto: u32,
    now: u32,
    header_wnd: u16,
    header_una: u32,
    outbox: &mut Vec<Vec<u8>>,
    buf: &mut Vec<u8>,
    offset: &mut usize,
    mtu: usize,
) {
    seg.transmit = seg.transmit.wrapping_add(1);
    seg.ts = now;
    seg.wnd = header_wnd;
    seg.una = header_una;
    if seg.transmit == 1 {
        seg.rto = rx_rto;
        seg.resendts = now.wrapping_add(seg.rto);
    }
    let need = OVERHEAD + seg.data.len();
    if *offset + need > mtu && *offset > 0 {
        outbox.push(std::mem::take(buf));
        *offset = 0;
    }
    encode_segment_header(seg, seg.data.len() as u32, buf);
    buf.extend_from_slice(&seg.data);
    *offset += need;
}

/// KCP 控制块（每对端点一个）。
pub struct Kcp {
    conv: u32,
    mtu: u32,
    mss: u32,
    state: u32,
    snd_una: u32,
    snd_next: u32,
    rcv_next: u32,
    ssthresh: u32,
    rx_rttvar: i32,
    rx_srtt: i32,
    rx_rto: u32,
    rx_min_rto: u32,
    send_window: u32,
    receive_window: u32,
    remote_window: u32,
    congestion_window: u32,
    increment: u32,
    probe: u32,
    probe_timestamp: u32,
    probe_wait: u32,
    interval: u32,
    flush_timestamp: u32,
    no_delay: u32,
    updated: u32,
    dead_link: u32,
    fast_resend: i32,
    no_congestion_window: i32,
    stream: i32,

    send_queue: VecDeque<Segment>,
    receive_queue: VecDeque<Segment>,
    send_buffer: VecDeque<Segment>,
    receive_buffer: BTreeMap<u32, Segment>,
    ack_list: Vec<AckItem>,

    outbox: Vec<Vec<u8>>,
    buffer: Vec<u8>,
}

impl Kcp {
    /// 新建控制块（默认参数：mtu 1400、窗口 32、interval 100、无 nodelay）。
    pub fn new(conv: u32) -> Self {
        Self {
            conv,
            mtu: DEFAULT_MTU,
            mss: DEFAULT_MTU - OVERHEAD as u32,
            state: 0,
            snd_una: 0,
            snd_next: 0,
            rcv_next: 0,
            ssthresh: INITIAL_THRESHOLD,
            rx_rttvar: 0,
            rx_srtt: 0,
            rx_rto: RTO_DEFAULT,
            rx_min_rto: RTO_MIN,
            send_window: DEFAULT_SEND_WINDOW,
            receive_window: DEFAULT_RECEIVE_WINDOW,
            remote_window: DEFAULT_RECEIVE_WINDOW,
            congestion_window: 0,
            increment: 0,
            probe: 0,
            probe_timestamp: 0,
            probe_wait: 0,
            interval: DEFAULT_INTERVAL,
            flush_timestamp: DEFAULT_INTERVAL,
            no_delay: 0,
            updated: 0,
            dead_link: DEAD_LINK,
            fast_resend: 0,
            no_congestion_window: 0,
            stream: 0,
            send_queue: VecDeque::new(),
            receive_queue: VecDeque::new(),
            send_buffer: VecDeque::new(),
            receive_buffer: BTreeMap::new(),
            ack_list: Vec::new(),
            outbox: Vec::new(),
            buffer: vec![0u8; (DEFAULT_MTU as usize + OVERHEAD) * 3],
        }
    }

    /// 按 linker `KcpConnection` 的用法一步配置：`set_mtu` + `window_size(w, w)` + `no_delay(...)`。
    pub fn configured(
        conv: u32,
        mtu: i32,
        window: i32,
        nodelay: i32,
        interval: i32,
        resend: i32,
        nc: i32,
    ) -> Self {
        let mut k = Self::new(conv);
        k.set_mtu(mtu);
        k.window_size(window, window);
        k.no_delay(nodelay, interval, resend, nc);
        k
    }

    pub fn conv(&self) -> u32 {
        self.conv
    }
    pub fn mtu(&self) -> u32 {
        self.mtu
    }
    pub fn mss(&self) -> u32 {
        self.mss
    }
    pub fn interval(&self) -> u32 {
        self.interval
    }
    pub fn state(&self) -> u32 {
        self.state
    }
    pub fn rto(&self) -> u32 {
        self.rx_rto
    }
    pub fn srtt(&self) -> i32 {
        self.rx_srtt
    }
    pub fn rttvar(&self) -> i32 {
        self.rx_rttvar
    }
    pub fn snd_una(&self) -> u32 {
        self.snd_una
    }
    pub fn snd_next(&self) -> u32 {
        self.snd_next
    }
    pub fn rcv_next(&self) -> u32 {
        self.rcv_next
    }
    pub fn remote_window(&self) -> u32 {
        self.remote_window
    }
    pub fn set_stream_mode(&mut self, on: bool) {
        self.stream = if on { 1 } else { 0 };
    }

    /// 待发送队列 + 已发出未确认的段数。
    pub fn wait_snd(&self) -> usize {
        self.send_buffer.len() + self.send_queue.len()
    }

    /// 取走本轮 flush 产生的待发送 UDP 报文。
    pub fn take_outputs(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.outbox)
    }

    pub fn set_mtu(&mut self, mtu: i32) -> i32 {
        if mtu <= OVERHEAD as i32 {
            return -1;
        }
        self.mtu = mtu as u32;
        self.mss = self.mtu - OVERHEAD as u32;
        self.buffer = vec![0u8; (self.mtu as usize + OVERHEAD) * 3];
        0
    }

    pub fn no_delay(&mut self, nodelay: i32, interval: i32, resend: i32, nc: i32) -> i32 {
        if nodelay >= 0 {
            self.no_delay = nodelay as u32;
            self.rx_min_rto = if nodelay != 0 { RTO_NO_DELAY } else { RTO_MIN };
        }
        if interval >= 0 {
            self.interval = interval.clamp(10, 5000) as u32;
        }
        if resend >= 0 {
            self.fast_resend = resend;
        }
        if nc >= 0 {
            self.no_congestion_window = nc;
        }
        0
    }

    pub fn window_size(&mut self, send_window: i32, receive_window: i32) -> i32 {
        if send_window > 0 {
            self.send_window = send_window as u32;
        }
        if receive_window > 0 {
            self.receive_window = receive_window as u32;
        }
        0
    }

    /// 接收队列队首消息的完整长度（分片未到齐返回 -1）。
    pub fn peek_size(&self) -> i32 {
        let Some(seg) = self.receive_queue.front() else {
            return -1;
        };
        if seg.frg == 0 {
            return seg.data.len() as i32;
        }
        if self.receive_queue.len() < seg.frg as usize + 1 {
            return -1;
        }
        let mut len = 0i32;
        for s in self.receive_queue.iter() {
            len += s.data.len() as i32;
            if s.frg == 0 {
                break;
            }
        }
        len
    }

    /// 取出一条完整消息到 `dst`；无消息返回 -1，缓冲区不足返回 -2。
    pub fn recv(&mut self, dst: &mut [u8]) -> i32 {
        let peek = self.peek_size();
        if peek < 0 {
            return -1;
        }
        if peek as usize > dst.len() {
            return -2;
        }
        let fast_recover = self.receive_queue.len() >= self.receive_window as usize;
        let mut written = 0usize;
        while let Some(seg) = self.receive_queue.pop_front() {
            let n = seg.data.len();
            dst[written..written + n].copy_from_slice(&seg.data);
            written += n;
            if seg.frg == 0 {
                break;
            }
        }
        self.move_receive_buffer_to_queue();
        if self.receive_queue.len() < self.receive_window as usize && fast_recover {
            self.probe |= ASK_TELL;
        }
        written as i32
    }

    /// 入队一条消息（按 mss 分片）。成功返回 0；空/过大返回负值。
    pub fn send(&mut self, mut data: &[u8]) -> i32 {
        if data.is_empty() {
            return -1;
        }
        if self.stream != 0 {
            if let Some(tail) = self.send_queue.back_mut() {
                if tail.data.len() < self.mss as usize {
                    let capacity = self.mss as usize - tail.data.len();
                    let extend = data.len().min(capacity);
                    tail.data.extend_from_slice(&data[..extend]);
                    data = &data[extend..];
                }
            }
            if data.is_empty() {
                return 0;
            }
        }
        let mss = self.mss as usize;
        let count = if data.len() <= mss {
            1
        } else {
            (data.len() + mss - 1) / mss
        };
        if count > u8::MAX as usize {
            return -2;
        }
        for i in 0..count {
            let size = data.len().min(mss);
            let mut seg = Segment::default();
            seg.data = data[..size].to_vec();
            seg.frg = if self.stream == 0 {
                (count - i - 1) as u8
            } else {
                0
            };
            self.send_queue.push_back(seg);
            data = &data[size..];
        }
        0
    }

    /// 输入一个来自网络的 KCP 报文。返回 0 成功，负值非法。
    pub fn input(&mut self, data: &[u8], now: u32, ack_no_delay: bool) -> i32 {
        let send_una = self.snd_una;
        if data.len() < OVERHEAD {
            return -1;
        }
        let mut payload = data;
        let mut latest: u32 = 0;
        let mut update_rtt = false;
        let mut flush_segments = 0i32;

        while payload.len() >= OVERHEAD {
            let conv = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let cmd = payload[4];
            let frag = payload[5];
            let wnd = u16::from_le_bytes([payload[6], payload[7]]);
            let ts = u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]);
            let sn = u32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]]);
            let una = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
            let len =
                u32::from_le_bytes([payload[20], payload[21], payload[22], payload[23]]) as usize;
            payload = &payload[OVERHEAD..];

            if conv != self.conv {
                return -1;
            }
            if len > payload.len() {
                return -2;
            }
            if !matches!(
                cmd,
                CMD_PUSH | CMD_ACK | CMD_WINDOW_ASK | CMD_WINDOW_SIZE | CMD_ACK_RANGE
            ) {
                return -3;
            }
            self.remote_window = wnd as u32;
            self.parse_una(una);
            self.shrink_buffer();

            match cmd {
                CMD_ACK => {
                    self.parse_ack(sn);
                    flush_segments |= self.parse_fast_ack(sn, ts);
                    update_rtt = true;
                    latest = ts;
                }
                CMD_ACK_RANGE => {
                    let (rc, range_ts) = self.parse_ack_ranges(&payload[..len]);
                    if rc < 0 {
                        return rc;
                    }
                    flush_segments |= rc;
                    if range_ts != 0 {
                        update_rtt = true;
                        latest = range_ts;
                    }
                }
                CMD_PUSH => {
                    if timediff(sn, self.rcv_next.wrapping_add(self.receive_window)) < 0 {
                        self.ack_push(sn, ts);
                        if timediff(sn, self.rcv_next) >= 0 {
                            self.parse_data(conv, cmd, frag, wnd, ts, sn, una, &payload[..len]);
                        }
                    }
                }
                CMD_WINDOW_ASK => {
                    self.probe |= ASK_TELL;
                }
                CMD_WINDOW_SIZE => {}
                _ => {}
            }

            payload = &payload[len..];
        }

        if update_rtt && timediff(now, latest) >= 0 {
            self.update_ack(timediff(now, latest));
        }

        if self.no_congestion_window == 0
            && timediff(self.snd_una, send_una) > 0
            && self.congestion_window < self.remote_window
        {
            let mss = self.mss;
            if self.congestion_window < self.ssthresh {
                self.congestion_window = self.congestion_window.wrapping_add(1);
                self.increment = self.increment.wrapping_add(mss);
            } else {
                if self.increment < mss {
                    self.increment = mss;
                }
                let inc = self.increment as u64;
                let next = inc + ((mss as u64 * mss as u64) / inc) + (mss as u64 / 16);
                self.increment = next as u32;
                let lhs = (self.congestion_window as u64 + 1) * mss as u64;
                if lhs <= self.increment as u64 {
                    self.congestion_window = ((self.increment as u64 + mss as u64 - 1) / mss as u64) as u32;
                }
            }
            if self.congestion_window > self.remote_window {
                self.congestion_window = self.remote_window;
                self.increment = self.remote_window.wrapping_mul(mss);
            }
        }

        if flush_segments != 0 {
            self.flush_core(FLUSH_FULL, now);
        } else if self.ack_list.len() >= (self.mtu as usize) / OVERHEAD {
            self.flush_core(FLUSH_ACK_ONLY, now);
        } else if ack_no_delay && !self.ack_list.is_empty() {
            self.flush_core(FLUSH_ACK_ONLY, now);
        }
        0
    }

    /// 定时驱动（每 interval 调一次）：到点执行完整 flush（含重传）。
    pub fn update(&mut self, now: u32) {
        if self.updated == 0 {
            self.updated = 1;
            self.flush_timestamp = now;
        }
        let mut slap = timediff(now, self.flush_timestamp);
        if slap >= 10_000 || slap < -10_000 {
            self.flush_timestamp = now;
            slap = 0;
        }
        if slap >= 0 {
            self.flush_timestamp = self.flush_timestamp.wrapping_add(self.interval);
            if timediff(now, self.flush_timestamp) >= 0 {
                self.flush_timestamp = now.wrapping_add(self.interval);
            }
            self.flush_core(FLUSH_FULL, now);
        }
    }

    /// 立即完整 flush，返回下次建议检查的间隔（毫秒）。
    pub fn flush(&mut self, now: u32) -> u32 {
        if self.updated == 0 {
            self.updated = 1;
            self.flush_timestamp = now.wrapping_add(self.interval);
        }
        self.flush_core(FLUSH_FULL, now)
    }

    /// 立即 flush 待发新段（不做重传扫描）。
    pub fn flush_pending(&mut self, now: u32) -> u32 {
        if self.updated == 0 {
            self.updated = 1;
            self.flush_timestamp = now.wrapping_add(self.interval);
        }
        self.flush_core(FLUSH_PENDING, now)
    }

    /// 下一次建议调用 update 的时间点。
    pub fn check(&self, now: u32) -> u32 {
        let mut flush_timestamp = self.flush_timestamp;
        let mut packet_time: i32 = i32::MAX;
        if self.updated == 0 {
            return now;
        }
        if timediff(now, flush_timestamp) >= 10_000 || timediff(now, flush_timestamp) < -10_000 {
            flush_timestamp = now;
        }
        if timediff(now, flush_timestamp) >= 0 {
            return now;
        }
        let flush_time = timediff(flush_timestamp, now);
        for seg in self.send_buffer.iter() {
            let diff = timediff(seg.resendts, now);
            if diff <= 0 {
                packet_time = 0;
                break;
            }
            if diff < packet_time {
                packet_time = diff;
            }
        }
        if packet_time == 0 {
            return now;
        }
        let mut minimal = packet_time.min(flush_time);
        if minimal >= self.interval as i32 {
            minimal = self.interval as i32;
        }
        now.wrapping_add(minimal as u32)
    }

    // ---- 内部状态机 ----

    fn window_unused(&self) -> u16 {
        let n = self.receive_queue.len();
        if n < self.receive_window as usize {
            (self.receive_window as usize - n) as u16
        } else {
            0
        }
    }

    fn update_ack(&mut self, rtt: i32) {
        if self.rx_srtt == 0 {
            self.rx_srtt = rtt;
            self.rx_rttvar = rtt >> 1;
        } else {
            let mut delta = rtt - self.rx_srtt;
            self.rx_srtt += delta >> 3;
            if delta < 0 {
                delta = -delta;
            }
            if rtt < self.rx_srtt - self.rx_rttvar {
                self.rx_rttvar += (delta - self.rx_rttvar) >> 5;
            } else {
                self.rx_rttvar += (delta - self.rx_rttvar) >> 2;
            }
        }
        let rto = (self.rx_srtt as u32)
            .wrapping_add(self.interval.max((self.rx_rttvar as u32) << 2));
        self.rx_rto = rto.min(RTO_MAX).max(self.rx_min_rto);
    }

    fn shrink_buffer(&mut self) {
        self.snd_una = self
            .send_buffer
            .front()
            .map(|s| s.sn)
            .unwrap_or(self.snd_next);
    }

    fn parse_ack(&mut self, sn: u32) {
        let Some(idx) = self.send_buffer_index(sn) else {
            return;
        };
        let seg = &mut self.send_buffer[idx];
        seg.acked = true;
        seg.fast_resend_pending = false;
        seg.data = Vec::new();
    }

    fn parse_fast_ack(&mut self, sn: u32, timestamp: u32) -> i32 {
        if self.fast_resend <= 0 {
            return 0;
        }
        let Some(ack_index) = self.send_buffer_index(sn) else {
            return 0;
        };
        let mut should = 0;
        let resent = self.fast_resend as u32;
        for i in 0..ack_index {
            let seg = &mut self.send_buffer[i];
            if seg.acked || seg.fast_ack == u32::MAX {
                continue;
            }
            if timediff(seg.ts, timestamp) <= 0 {
                seg.fast_ack = seg.fast_ack.wrapping_add(1);
                if seg.fast_ack >= resent {
                    seg.fast_ack = u32::MAX;
                    seg.fast_resend_pending = true;
                    should = 1;
                }
            }
        }
        should
    }

    fn parse_fast_ack_range(&mut self, start: u32, end: u32, timestamp: u32) -> i32 {
        if self.fast_resend <= 0 {
            return 0;
        }
        let Some(first) = self.send_buffer.front() else {
            return 0;
        };
        let first_sn = first.sn;
        let count = self.send_buffer.len();
        if timediff(start, first_sn) <= 0 {
            return 0;
        }
        let bound = start.wrapping_sub(first_sn);
        let scan_count = if bound >= count as u32 {
            count
        } else {
            bound as usize
        };
        let range_length = end.wrapping_sub(start).wrapping_add(1);
        let resent = self.fast_resend as u32;
        let increment_limit = resent.min(range_length);
        let mut should = 0;
        for i in 0..scan_count {
            let seg = &mut self.send_buffer[i];
            if seg.acked || seg.fast_ack == u32::MAX {
                continue;
            }
            if timediff(seg.ts, timestamp) <= 0 {
                let need = if resent > seg.fast_ack {
                    resent - seg.fast_ack
                } else {
                    0
                };
                let increment = need.min(increment_limit);
                if increment == 0 {
                    continue;
                }
                seg.fast_ack = seg.fast_ack.wrapping_add(increment);
                if seg.fast_ack >= resent {
                    seg.fast_ack = u32::MAX;
                    seg.fast_resend_pending = true;
                    should = 1;
                }
            }
        }
        should
    }

    fn parse_ack_ranges(&mut self, payload: &[u8]) -> (i32, u32) {
        if payload.len() < 2 {
            return (-2, 0);
        }
        let range_count = u16::from_le_bytes([payload[0], payload[1]]) as usize;
        let mut p = &payload[2..];
        if p.len() != range_count * ACK_RANGE_PAYLOAD_SIZE {
            return (-2, 0);
        }
        let mut should = 0;
        let mut latest = 0u32;
        for _ in 0..range_count {
            let start = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
            let end = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
            let ts = u32::from_le_bytes([p[8], p[9], p[10], p[11]]);
            p = &p[ACK_RANGE_PAYLOAD_SIZE..];
            if timediff(end, start) < 0 {
                return (-2, 0);
            }
            should |= self.parse_fast_ack_range(start, end, ts);
            let mut sn = start;
            loop {
                self.parse_ack(sn);
                if sn == end {
                    break;
                }
                sn = sn.wrapping_add(1);
            }
            latest = ts;
        }
        (should, latest)
    }

    fn send_buffer_index(&self, sn: u32) -> Option<usize> {
        if self.send_buffer.is_empty()
            || timediff(sn, self.snd_una) < 0
            || timediff(sn, self.snd_next) >= 0
        {
            return None;
        }
        let first = self.send_buffer.front()?.sn;
        let offset = sn.wrapping_sub(first);
        if offset >= self.send_buffer.len() as u32 {
            return None;
        }
        let idx = offset as usize;
        if self.send_buffer[idx].sn == sn {
            Some(idx)
        } else {
            None
        }
    }

    fn parse_una(&mut self, una: u32) {
        let mut count = 0usize;
        for seg in self.send_buffer.iter() {
            if timediff(una, seg.sn) <= 0 {
                break;
            }
            count += 1;
        }
        for _ in 0..count {
            self.send_buffer.pop_front();
        }
    }

    fn ack_push(&mut self, sn: u32, ts: u32) {
        self.ack_list.push(AckItem { sn, ts });
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_data(
        &mut self,
        conv: u32,
        cmd: u8,
        frag: u8,
        wnd: u16,
        ts: u32,
        sn: u32,
        una: u32,
        payload: &[u8],
    ) {
        if timediff(sn, self.rcv_next.wrapping_add(self.receive_window)) >= 0
            || timediff(sn, self.rcv_next) < 0
        {
            return;
        }
        if sn == self.rcv_next && self.receive_queue.len() < self.receive_window as usize {
            let seg = Segment {
                conv,
                cmd,
                frg: frag,
                wnd,
                ts,
                sn,
                una,
                data: payload.to_vec(),
                ..Default::default()
            };
            self.receive_queue.push_back(seg);
            self.rcv_next = self.rcv_next.wrapping_add(1);
            self.move_receive_buffer_to_queue();
        } else if !self.receive_buffer.contains_key(&sn) {
            let seg = Segment {
                conv,
                cmd,
                frg: frag,
                wnd,
                ts,
                sn,
                una,
                data: payload.to_vec(),
                ..Default::default()
            };
            self.receive_buffer.insert(sn, seg);
        }
        self.move_receive_buffer_to_queue();
    }

    fn move_receive_buffer_to_queue(&mut self) {
        while !self.receive_buffer.is_empty() {
            let next_sn = *self.receive_buffer.keys().next().unwrap();
            if next_sn != self.rcv_next || self.receive_queue.len() >= self.receive_window as usize {
                break;
            }
            if let Some(seg) = self.receive_buffer.remove(&next_sn) {
                self.receive_queue.push_back(seg);
                self.rcv_next = self.rcv_next.wrapping_add(1);
            }
        }
    }

    fn is_ack_list_sorted(&self) -> bool {
        for i in 1..self.ack_list.len() {
            if timediff(self.ack_list[i].sn, self.ack_list[i - 1].sn) < 0 {
                return false;
            }
        }
        true
    }

    /// 统计 ack 列表里有效 ack 数（wire 条数）与压缩后的区间数。
    fn count_ack_stats(&self, last_sn: u32) -> (usize, usize) {
        let mut wire = 0usize;
        let mut ranges = 0usize;
        let mut have_range = false;
        let mut end = 0u32;
        for ack in self.ack_list.iter() {
            if timediff(ack.sn, self.rcv_next) < 0 && ack.sn != last_sn {
                continue;
            }
            wire += 1;
            if !have_range {
                ranges += 1;
                end = ack.sn;
                have_range = true;
                continue;
            }
            if ack.sn == end {
                continue;
            }
            if ack.sn == end.wrapping_add(1) {
                end = ack.sn;
                continue;
            }
            ranges += 1;
            end = ack.sn;
        }
        (wire, ranges)
    }

    /// 把 ack 列表写成 ACK_RANGE 载荷（`u16 count` + 区间数组）。
    fn build_ack_ranges_payload(&self, last_sn: u32, range_count: usize) -> Vec<u8> {
        let mut payload = Vec::with_capacity(2 + range_count * ACK_RANGE_PAYLOAD_SIZE);
        payload.extend_from_slice(&(range_count as u16).to_le_bytes());
        let mut have_range = false;
        let mut start = 0u32;
        let mut end = 0u32;
        let mut end_ts = 0u32;
        let write_range = |p: &mut Vec<u8>, s: u32, e: u32, ts: u32| {
            p.extend_from_slice(&s.to_le_bytes());
            p.extend_from_slice(&e.to_le_bytes());
            p.extend_from_slice(&ts.to_le_bytes());
        };
        for ack in self.ack_list.iter() {
            if timediff(ack.sn, self.rcv_next) < 0 && ack.sn != last_sn {
                continue;
            }
            if !have_range {
                start = ack.sn;
                end = ack.sn;
                end_ts = ack.ts;
                have_range = true;
                continue;
            }
            if ack.sn == end {
                end_ts = ack.ts;
                continue;
            }
            if ack.sn == end.wrapping_add(1) {
                end = ack.sn;
                end_ts = ack.ts;
                continue;
            }
            write_range(&mut payload, start, end, end_ts);
            start = ack.sn;
            end = ack.sn;
            end_ts = ack.ts;
        }
        if have_range {
            write_range(&mut payload, start, end, end_ts);
        }
        payload
    }

    /// 尝试把 ack 列表压成一条 ACK_RANGE 段写入缓冲区；成功返回 true。
    fn try_send_ack_ranges(
        &mut self,
        buf: &mut Vec<u8>,
        offset: &mut usize,
        header: &Segment,
        mtu: usize,
        outbox: &mut Vec<Vec<u8>>,
    ) -> bool {
        if self.ack_list.len() <= 1 {
            return false;
        }
        let last_ack = *self.ack_list.last().unwrap();
        if !self.is_ack_list_sorted() {
            self.ack_list.sort_by(|a, b| timediff(a.sn, b.sn).cmp(&0));
        }
        let (wire, ranges) = self.count_ack_stats(last_ack.sn);
        if wire <= 1 || ranges == 0 {
            return false;
        }
        let payload_len = 2 + ranges * ACK_RANGE_PAYLOAD_SIZE;
        if OVERHEAD + payload_len >= wire * OVERHEAD {
            return false;
        }
        let payload = self.build_ack_ranges_payload(last_ack.sn, ranges);
        let need = OVERHEAD + payload.len();
        if *offset + need > mtu && *offset > 0 {
            outbox.push(std::mem::take(buf));
            *offset = 0;
        }
        let mut h = header.clone();
        h.cmd = CMD_ACK_RANGE;
        h.sn = last_ack.sn;
        h.ts = last_ack.ts;
        encode_segment_header(&h, payload.len() as u32, buf);
        buf.extend_from_slice(&payload);
        *offset += need;
        true
    }

    fn flush_core(&mut self, flush_type: u32, now: u32) -> u32 {
        let mtu = self.mtu as usize;
        let mut outbox = std::mem::take(&mut self.outbox);
        let mut buf = std::mem::take(&mut self.buffer);
        buf.clear();
        let mut offset: usize = 0;

        let header = Segment {
            conv: self.conv,
            cmd: CMD_ACK,
            wnd: self.window_unused(),
            una: self.rcv_next,
            ..Default::default()
        };

        // 1) ACK：优先压缩成 ACK_RANGE，否则逐条 ACK
        {
            let ack_range_sent = self.try_send_ack_ranges(
                &mut buf,
                &mut offset,
                &header,
                mtu,
                &mut outbox,
            );
            if !ack_range_sent {
                let last_ack_index = self.ack_list.len().saturating_sub(1);
                for i in 0..self.ack_list.len() {
                    let ack = self.ack_list[i];
                    if offset + OVERHEAD > mtu && offset > 0 {
                        outbox.push(std::mem::take(&mut buf));
                        offset = 0;
                    }
                    if timediff(ack.sn, self.rcv_next) >= 0 || i == last_ack_index {
                        let mut h = header.clone();
                        h.cmd = CMD_ACK;
                        h.sn = ack.sn;
                        h.ts = ack.ts;
                        encode_segment_header(&h, 0, &mut buf);
                        offset += OVERHEAD;
                    }
                }
            }
            self.ack_list.clear();
        }

        // 2) 远端窗口为 0 时做窗口探测（指数退避）
        if self.remote_window == 0 {
            if self.probe_wait == 0 {
                self.probe_wait = PROBE_INITIAL;
                self.probe_timestamp = now.wrapping_add(self.probe_wait);
            } else if timediff(now, self.probe_timestamp) >= 0 {
                self.probe_wait = self.probe_wait.max(PROBE_INITIAL);
                self.probe_wait = self.probe_wait.wrapping_add(self.probe_wait / 2);
                if self.probe_wait > PROBE_LIMIT {
                    self.probe_wait = PROBE_LIMIT;
                }
                self.probe_timestamp = now.wrapping_add(self.probe_wait);
                self.probe |= ASK_SEND;
            }
        } else {
            self.probe_timestamp = 0;
            self.probe_wait = 0;
        }

        if (self.probe & ASK_SEND) != 0 {
            let mut h = header.clone();
            h.cmd = CMD_WINDOW_ASK;
            if offset + OVERHEAD > mtu && offset > 0 {
                outbox.push(std::mem::take(&mut buf));
                offset = 0;
            }
            encode_segment_header(&h, 0, &mut buf);
            offset += OVERHEAD;
        }
        if (self.probe & ASK_TELL) != 0 {
            let mut h = header.clone();
            h.cmd = CMD_WINDOW_SIZE;
            if offset + OVERHEAD > mtu && offset > 0 {
                outbox.push(std::mem::take(&mut buf));
                offset = 0;
            }
            encode_segment_header(&h, 0, &mut buf);
            offset += OVERHEAD;
        }
        self.probe = 0;

        // 3) 从发送队列取新段进发送缓冲；Pending 模式立即发出
        let mut congestion_window = self.send_window.min(self.remote_window);
        if self.no_congestion_window == 0 {
            congestion_window = self.congestion_window.min(congestion_window);
        }
        let rx_rto = self.rx_rto;

        let mut new_segments_count = 0u32;
        while timediff(self.snd_next, self.snd_una.wrapping_add(congestion_window)) < 0 {
            let Some(mut seg) = self.send_queue.pop_front() else {
                break;
            };
            seg.conv = self.conv;
            seg.cmd = CMD_PUSH;
            seg.sn = self.snd_next;
            self.send_buffer.push_back(seg);
            self.snd_next = self.snd_next.wrapping_add(1);
            new_segments_count += 1;
            if flush_type == FLUSH_PENDING {
                let idx = self.send_buffer.len() - 1;
                emit_data_segment(
                    &mut self.send_buffer[idx],
                    rx_rto,
                    now,
                    header.wnd,
                    header.una,
                    &mut outbox,
                    &mut buf,
                    &mut offset,
                    mtu,
                );
            }
        }

        // 4) Full flush：重传扫描（初始发送 / 快速重传 / 提前重传 / RTO）
        let resent = if self.fast_resend > 0 {
            self.fast_resend as u32
        } else {
            u32::MAX
        };
        let mut next_update = self.interval;
        let mut change = 0u64;
        let mut lost_segments = 0u64;
        let fast_resend = self.fast_resend;
        let no_delay = self.no_delay;

        if flush_type == FLUSH_FULL {
            let count = self.send_buffer.len();
            for i in 0..count {
                let (need_send, is_change, is_lost) = {
                    let seg = &mut self.send_buffer[i];
                    if seg.acked {
                        (false, false, false)
                    } else {
                        let mut need = false;
                        let mut change_i = false;
                        let mut lost_i = false;
                        if seg.transmit == 0 {
                            need = true;
                            seg.rto = rx_rto;
                            seg.resendts = now.wrapping_add(seg.rto);
                        } else if seg.fast_resend_pending
                            || (seg.fast_ack >= resent && seg.fast_ack != u32::MAX)
                        {
                            need = true;
                            seg.fast_resend_pending = false;
                            seg.fast_ack = u32::MAX;
                            seg.rto = rx_rto;
                            seg.resendts = now.wrapping_add(seg.rto);
                            change_i = true;
                        } else if fast_resend > 0
                            && seg.fast_ack > 0
                            && seg.fast_ack != u32::MAX
                            && new_segments_count == 0
                        {
                            need = true;
                            seg.fast_ack = u32::MAX;
                            seg.rto = rx_rto;
                            seg.resendts = now.wrapping_add(seg.rto);
                            change_i = true;
                        } else if timediff(now, seg.resendts) >= 0 {
                            need = true;
                            seg.rto += if no_delay == 0 { rx_rto } else { rx_rto / 2 };
                            seg.fast_resend_pending = false;
                            seg.fast_ack = 0;
                            seg.resendts = now.wrapping_add(seg.rto);
                            lost_i = true;
                        }
                        (need, change_i, lost_i)
                    }
                };
                if is_change {
                    change += 1;
                }
                if is_lost {
                    lost_segments += 1;
                }
                if need_send {
                    emit_data_segment(
                        &mut self.send_buffer[i],
                        rx_rto,
                        now,
                        header.wnd,
                        header.una,
                        &mut outbox,
                        &mut buf,
                        &mut offset,
                        mtu,
                    );
                    if self.send_buffer[i].transmit >= self.dead_link {
                        self.state = u32::MAX;
                    }
                }
                let rto = timediff(self.send_buffer[i].resendts, now);
                if rto > 0 && (rto as u32) < next_update {
                    next_update = rto as u32;
                }
            }
        }

        // 5) 拥塞控制
        if self.no_congestion_window == 0 {
            if change > 0 {
                let inflight = self.snd_next.wrapping_sub(self.snd_una);
                self.ssthresh = (inflight / 2).max(MINIMUM_THRESHOLD);
                self.congestion_window = self.ssthresh.wrapping_add(resent);
                self.increment = self.congestion_window.wrapping_mul(self.mss);
            }
            if lost_segments > 0 {
                self.ssthresh = (congestion_window / 2).max(MINIMUM_THRESHOLD);
                self.congestion_window = 1;
                self.increment = self.mss;
            }
            if self.congestion_window < 1 {
                self.congestion_window = 1;
                self.increment = self.mss;
            }
        }

        if offset > 0 {
            outbox.push(std::mem::take(&mut buf));
        }
        self.outbox = outbox;
        self.buffer = buf;
        next_update
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kcp_pair() -> (Kcp, Kcp) {
        // 与 linker KcpConnection 一致的参数：conv=12138, mtu=1500, window=8192, nodelay=1, interval=10, resend=2, nc=1
        let a = Kcp::configured(12138, 1500, 8192, 1, 10, 2, 1);
        let b = Kcp::configured(12138, 1500, 8192, 1, 10, 2, 1);
        (a, b)
    }

    fn deliver(src: &mut Kcp, dst: &mut Kcp, now: u32) -> usize {
        let pkts = src.take_outputs();
        let n = pkts.len();
        for p in pkts {
            let rc = dst.input(&p, now, false);
            assert_eq!(rc, 0, "input 应成功");
        }
        n
    }

    #[test]
    fn single_message_roundtrip() {
        let (mut a, mut b) = kcp_pair();
        assert_eq!(a.send(b"hello-kcp"), 0);
        a.flush_pending(1000);
        assert!(deliver(&mut a, &mut b, 1000) >= 1);
        assert_eq!(b.peek_size(), 9);
        let mut buf = [0u8; 64];
        let n = b.recv(&mut buf);
        assert_eq!(n, 9);
        assert_eq!(&buf[..9], b"hello-kcp");
        // b 发 ACK → a 的发送缓冲清空
        b.flush(1000);
        deliver(&mut b, &mut a, 1000);
        assert_eq!(a.wait_snd(), 0);
        assert_eq!(a.snd_una(), 1);
    }

    #[test]
    fn segmented_message_reassembled() {
        let (mut a, mut b) = kcp_pair();
        let msg: Vec<u8> = (0..4000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(a.send(&msg), 0);
        a.flush_pending(1000);
        // mss = 1500 - 24 = 1476 → 3 段
        assert!(deliver(&mut a, &mut b, 1000) >= 1);
        assert_eq!(b.peek_size(), msg.len() as i32);
        let mut out = vec![0u8; msg.len()];
        let n = b.recv(&mut out);
        assert_eq!(n as usize, msg.len());
        assert_eq!(out, msg);
    }

    #[test]
    fn rto_retransmit_recovers_lost_packet() {
        let (mut a, mut b) = kcp_pair();
        assert_eq!(a.send(b"lost-first"), 0);
        a.flush_pending(1000);
        let dropped = a.take_outputs();
        assert!(!dropped.is_empty());
        // 丢弃第一批报文（模拟丢包）
        let mut delivered = false;
        for t in (1010..1500u32).step_by(10) {
            a.update(t);
            let pkts = a.take_outputs();
            if pkts.is_empty() {
                continue;
            }
            for p in pkts {
                assert_eq!(b.input(&p, t, false), 0);
            }
            delivered = true;
            break;
        }
        assert!(delivered, "应在 RTO 到期后重传");
        assert_eq!(b.peek_size(), 10);
        let mut buf = [0u8; 64];
        assert_eq!(b.recv(&mut buf), 10);
        assert_eq!(&buf[..10], b"lost-first");
    }

    #[test]
    fn ack_range_compression_works() {
        let (mut a, mut b) = kcp_pair();
        // 每条约 1400 字节 → 每段独占一个 UDP 报文，便于模拟丢包
        for i in 0..6u8 {
            assert_eq!(a.send(&vec![i; 1400]), 0);
        }
        a.flush_pending(1000);
        let pkts = a.take_outputs();
        assert_eq!(pkts.len(), 6, "6 条消息应产生 6 个报文");
        // 丢弃第 2 个报文（sn=1），其余乱序到达
        for (i, p) in pkts.iter().enumerate() {
            if i == 1 {
                continue;
            }
            assert_eq!(b.input(p, 1000, false), 0);
        }
        // b 一次 flush 应把「0 与 2..5」压成 ACK_RANGE
        b.flush(1000);
        let out = b.take_outputs();
        assert!(
            out.iter()
                .any(|p| p.len() >= OVERHEAD && p[4] == CMD_ACK_RANGE),
            "应产生 ACK_RANGE 段"
        );
        for p in &out {
            assert_eq!(a.input(p, 1000, false), 0);
        }
        // 快速重传：a 应重新发出 sn=1（ACK_RANGE 命中 fast ack）
        let resend = a.take_outputs();
        assert!(
            resend
                .iter()
                .any(|p| p.len() > OVERHEAD && p[4] == CMD_PUSH),
            "应触发快速重传 PUSH 段"
        );
        for p in &resend {
            assert_eq!(b.input(p, 1000, false), 0);
        }
        // b 收齐 6 条（含重传的 sn=1），按序取出
        assert_eq!(b.receive_queue.len(), 6);
        // b 的确认（una 前移）让 a 清空发送缓冲
        b.flush(1000);
        for p in b.take_outputs() {
            assert_eq!(a.input(&p, 1000, false), 0);
        }
        assert_eq!(a.wait_snd(), 0);
        let mut buf = vec![0u8; 1500];
        for i in 0..6u8 {
            let n = b.recv(&mut buf);
            assert_eq!(n, 1400);
            assert!(buf[..1400].iter().all(|&x| x == i), "第 {i} 条内容应一致");
        }
    }

    #[test]
    fn corrupt_packet_rejected() {
        let (mut a, _b) = kcp_pair();
        assert!(a.input(&[0u8; 10], 1000, false) < 0, "短包应被拒绍");
        let mut bad = vec![0u8; OVERHEAD];
        bad[..4].copy_from_slice(&12138u32.to_le_bytes());
        bad[4] = 99; // 未知命令
        assert_eq!(a.input(&bad, 1000, false), -3);
        let mut wrong_conv = vec![0u8; OVERHEAD];
        wrong_conv[..4].copy_from_slice(&1u32.to_le_bytes()); // conv=1 != 12138
        wrong_conv[4] = CMD_ACK;
        assert_eq!(a.input(&wrong_conv, 1000, false), -1);
    }
}
