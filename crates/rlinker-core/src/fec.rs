//! 块级 Reed-Solomon FEC（GF(256) 柯西矩阵）· 隧道 UDP 抗丢包增强。
//!
//! 设计参照 linker `linker.fec`（`LinkerFecOptions` 默认 10 源符号 + 4 修复符号、符号容量 1420、
//! 帧头 Magic `0x52` / Version 10 / flags），但其 RaptorQ 预编码实现约 4400 行，本项目改用
//! **GF(256) 柯西矩阵系统码**（任意丢失 ≤ 修复符号数都能恢复），线格式与参数在本文件与
//! `docs/协议规范.md §10.5` 定义（Rust / Zig 对齐）。
//!
//! 帧格式（全部小端，12 字节头 + payload）：
//! `[magic=0x52][ver<<4 | flags][block_id:u32][block_data_len:u16][symbol_len:u16][source_count:u8][symbol_id:u8][payload]`
//! - flags：bit0 = 末块、bit1 = 修复符号；
//! - `symbol_id`：`0..K-1` 为源符号，`K..K+R-1` 为修复符号（修复索引 `j = symbol_id - K`）；
//! - `symbol_len`（T）：块内统一符号长度（字节），每个符号的向量长度都是 T（尾部零填充）；
//! - 符号载荷内容 = `[body_len:u16][body...][零填充到 T]`；源符号帧只发 `[body_len][body]`（不补零），
//!   修复符号帧发完整 T 字节。
//!
//! 修复系数：`C[j][i] = 1 / ((K + j) ^ i)`（GF(256)，本原多项式 `0x11d`）。

use std::collections::{BTreeMap, VecDeque};

pub const FEC_HEADER_SIZE: usize = 12;
pub const FEC_MAGIC: u8 = 0x52;
pub const FEC_VERSION: u8 = 10;
pub const FEC_FLAG_FINAL: u8 = 1;
pub const FEC_FLAG_REPAIR: u8 = 2;

pub const DEFAULT_SYMBOL_SIZE: usize = 1420;
pub const DEFAULT_SOURCE_SYMBOLS: usize = 10;
pub const DEFAULT_REPAIR_SYMBOLS: usize = 4;
/// 解码端最多保留的未完成块数（超出时淘汰最早创建的块）。
pub const MAX_DECODE_BLOCKS: usize = 256;
/// 已解码块的最近历史（忽略迟到/重复符号，避免重复输出）。
const DECODED_HISTORY: usize = 1024;

/// FEC 参数（与 linker `LinkerFecOptions` 对齐的 3 项默认值：10 源 / 4 修复 / 符号 1420）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecOptions {
    pub symbol_size: usize,
    pub source_symbols: usize,
    pub repair_symbols: usize,
}

impl Default for FecOptions {
    fn default() -> Self {
        Self {
            symbol_size: DEFAULT_SYMBOL_SIZE,
            source_symbols: DEFAULT_SOURCE_SYMBOLS,
            repair_symbols: DEFAULT_REPAIR_SYMBOLS,
        }
    }
}

impl FecOptions {
    /// 解析配置串：`"10,4"`（符号容量取默认 1420）或 `"10,4,1420"`。
    pub fn parse(s: &str) -> Option<Self> {
        let mut it = s
            .split(|c: char| c == ',' || c == ';' || c == ' ')
            .map(|x| x.trim())
            .filter(|x| !x.is_empty());
        let source_symbols: usize = it.next()?.parse().ok()?;
        let repair_symbols: usize = it.next()?.parse().ok()?;
        let symbol_size: usize = match it.next() {
            Some(x) => x.parse().ok()?,
            None => DEFAULT_SYMBOL_SIZE,
        };
        let o = Self {
            symbol_size,
            source_symbols,
            repair_symbols,
        };
        if o.valid() {
            Some(o)
        } else {
            None
        }
    }

    /// 参数合法性：符号容量 [16, 65535]、源符号 [1, 255]、修复符号 ≥1，且 K+R ≤ 256（GF(256) 柯西矩阵要求）。
    pub fn valid(&self) -> bool {
        self.symbol_size >= 16
            && self.symbol_size <= 65535
            && self.source_symbols >= 1
            && self.source_symbols <= 255
            && self.repair_symbols >= 1
            && self.source_symbols + self.repair_symbols <= 256
    }

    /// 单条 body 的最大长度（符号载荷 = `[len:u16][body]`）。
    pub fn max_body_len(&self) -> usize {
        self.symbol_size.saturating_sub(2)
    }

    /// 该块（K 个源符号）实际生成的修复符号数：`min(repair_symbols, K)`（小块的冗余不过度）。
    pub fn repair_count_for(&self, k: usize) -> usize {
        self.repair_symbols.min(k.max(1))
    }

    /// 配置串（写进 `TunnelTransportInfo.configure["fec"]`）。
    pub fn to_config_string(&self) -> String {
        format!("{},{},{}", self.source_symbols, self.repair_symbols, self.symbol_size)
    }
}

// ---------------------------------------------------------------------------
// GF(256)（本原多项式 0x11d）
// ---------------------------------------------------------------------------

/// GF(256) 乘法（俄罗斯农民乘法，等价于本原多项式 0x11d 的域乘法）。
#[inline]
pub fn gf_mul(a: u8, b: u8) -> u8 {
    let mut r = 0u8;
    let mut x = a;
    let mut y = b;
    for _ in 0..8 {
        if y & 1 != 0 {
            r ^= x;
        }
        let hi = x & 0x80;
        x <<= 1;
        if hi != 0 {
            x ^= 0x1d;
        }
        y >>= 1;
    }
    r
}

fn gf_pow(mut a: u8, mut e: u32) -> u8 {
    let mut r = 1u8;
    while e > 0 {
        if e & 1 != 0 {
            r = gf_mul(r, a);
        }
        a = gf_mul(a, a);
        e >>= 1;
    }
    r
}

/// GF(256) 逆元（`a == 0` 返回 0，调用方保证不传 0）。
#[inline]
pub fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    gf_pow(a, 254)
}

/// 修复符号系数：`C[j][i] = 1 / ((K + j) ^ i)`（柯西矩阵）。
#[inline]
pub fn repair_coefficient(k: usize, j: usize, i: usize) -> u8 {
    gf_inv(((k + j) ^ i) as u8)
}

/// `dst ^= coeff * src`（GF 逐字节）。
fn gf_add_scaled(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d ^= *s;
        }
        return;
    }
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= gf_mul(*s, coeff);
    }
}

// ---------------------------------------------------------------------------
// 帧编解码
// ---------------------------------------------------------------------------

/// FEC 帧头（12 字节）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecFrameHeader {
    pub block_id: u32,
    pub block_data_len: u16,
    pub symbol_len: u16,
    pub source_count: u8,
    pub symbol_id: u8,
    pub is_final: bool,
    pub is_repair: bool,
}

/// 编码一帧（12 字节头 + payload）。
#[allow(clippy::too_many_arguments)]
pub fn encode_frame(
    block_id: u32,
    block_data_len: u16,
    symbol_len: u16,
    source_count: u8,
    symbol_id: u8,
    is_final: bool,
    is_repair: bool,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(FEC_HEADER_SIZE + payload.len());
    frame.push(FEC_MAGIC);
    let flags = (if is_final { FEC_FLAG_FINAL } else { 0 })
        | (if is_repair { FEC_FLAG_REPAIR } else { 0 });
    frame.push((FEC_VERSION << 4) | (flags & 0x0f));
    frame.extend_from_slice(&block_id.to_le_bytes());
    frame.extend_from_slice(&block_data_len.to_le_bytes());
    frame.extend_from_slice(&symbol_len.to_le_bytes());
    frame.push(source_count);
    frame.push(symbol_id);
    frame.extend_from_slice(payload);
    frame
}

/// 解析 FEC 帧头；非法（魔数/版本/过短）返回 None。
pub fn parse_frame(frame: &[u8]) -> Option<FecFrameHeader> {
    if frame.len() < FEC_HEADER_SIZE {
        return None;
    }
    if frame[0] != FEC_MAGIC {
        return None;
    }
    let ver = frame[1] >> 4;
    let flags = frame[1] & 0x0f;
    if ver != FEC_VERSION {
        return None;
    }
    let block_id = u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]);
    let block_data_len = u16::from_le_bytes([frame[6], frame[7]]);
    let symbol_len = u16::from_le_bytes([frame[8], frame[9]]);
    let source_count = frame[10];
    let symbol_id = frame[11];
    Some(FecFrameHeader {
        block_id,
        block_data_len,
        symbol_len,
        source_count,
        symbol_id,
        is_final: (flags & FEC_FLAG_FINAL) != 0,
        is_repair: (flags & FEC_FLAG_REPAIR) != 0,
    })
}

/// 把一个块（1..=source_symbols 条 body）编码成 FEC 帧列表（源符号 + 修复符号）。
pub fn encode_block(
    opts: FecOptions,
    block_id: u32,
    bodies: &[Vec<u8>],
    is_final: bool,
) -> Vec<Vec<u8>> {
    let k = bodies.len();
    if k == 0 || k > opts.source_symbols || !opts.valid() {
        return Vec::new();
    }

    // 符号向量 = [body_len:u16][body...] + 零填充到 T
    let t = bodies.iter().map(|b| 2 + b.len()).max().unwrap_or(0);
    if t > opts.symbol_size {
        return Vec::new();
    }
    let block_data_len: u16 = bodies
        .iter()
        .map(|b| b.len())
        .sum::<usize>()
        .min(u16::MAX as usize) as u16;

    let mut src_symbols: Vec<Vec<u8>> = Vec::with_capacity(k);
    for b in bodies {
        let mut v = vec![0u8; t];
        let len = b.len() as u16;
        v[..2].copy_from_slice(&len.to_le_bytes());
        v[2..2 + b.len()].copy_from_slice(b);
        src_symbols.push(v);
    }

    let repair_count = opts.repair_count_for(k);
    let mut frames = Vec::with_capacity(k + repair_count);
    // 源符号：只发真实的 [len][body]（不补零），接收端按 symbol_len 自行补零
    for (i, b) in bodies.iter().enumerate() {
        let payload = &src_symbols[i][..2 + b.len()];
        frames.push(encode_frame(
            block_id,
            block_data_len,
            t as u16,
            k as u8,
            i as u8,
            is_final,
            false,
            payload,
        ));
    }
    // 修复符号：完整 T 字节
    for j in 0..repair_count {
        let mut payload = vec![0u8; t];
        for (i, src) in src_symbols.iter().enumerate() {
            let c = repair_coefficient(k, j, i);
            gf_add_scaled(&mut payload, src, c);
        }
        frames.push(encode_frame(
            block_id,
            block_data_len,
            t as u16,
            k as u8,
            (k + j) as u8,
            is_final,
            true,
            &payload,
        ));
    }
    frames
}

// ---------------------------------------------------------------------------
// 编码器（按块聚合隧道帧 body）
// ---------------------------------------------------------------------------

pub struct FecEncoder {
    opts: FecOptions,
    next_block_id: u32,
    pending: Vec<Vec<u8>>,
    pending_since: Option<u32>,
}

impl FecEncoder {
    pub fn new(opts: FecOptions) -> Self {
        Self {
            opts,
            next_block_id: 0,
            pending: Vec::new(),
            pending_since: None,
        }
    }

    pub fn options(&self) -> FecOptions {
        self.opts
    }

    pub fn max_body_len(&self) -> usize {
        self.opts.max_body_len()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// 加入一条隧道帧 body；当累积满 `source_symbols` 条时立即编码成块并返回帧列表。
    pub fn push_body(&mut self, body: &[u8], now: u32) -> Vec<Vec<u8>> {
        if self.pending.is_empty() {
            self.pending_since = Some(now);
        }
        self.pending.push(body.to_vec());
        if self.pending.len() >= self.opts.source_symbols {
            self.encode_current(false)
        } else {
            Vec::new()
        }
    }

    /// 未满块且等待超过 `timeout_ms` 时编码成块（避免零星小流量一直等待）。
    pub fn flush_due(&mut self, now: u32, timeout_ms: u32) -> Vec<Vec<u8>> {
        let due = self
            .pending_since
            .map(|s| now.wrapping_sub(s) >= timeout_ms)
            .unwrap_or(false);
        if due && !self.pending.is_empty() {
            self.encode_current(false)
        } else {
            Vec::new()
        }
    }

    /// 立即把当前未满块编码成块（末块）。
    pub fn flush_now(&mut self) -> Vec<Vec<u8>> {
        if self.pending.is_empty() {
            Vec::new()
        } else {
            self.encode_current(true)
        }
    }

    fn encode_current(&mut self, is_final: bool) -> Vec<Vec<u8>> {
        let bodies = std::mem::take(&mut self.pending);
        self.pending_since = None;
        let block_id = self.next_block_id;
        self.next_block_id = self.next_block_id.wrapping_add(1);
        encode_block(self.opts, block_id, &bodies, is_final)
    }
}

// ---------------------------------------------------------------------------
// 解码器（按块收集符号，凑齐 K 个即解）
// ---------------------------------------------------------------------------

/// 解码产出的一条应用层 body。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FecDecoded {
    pub body: Vec<u8>,
    /// 是否来自修复符号重建（整块含缺失源符号时为 true）
    pub recovered: bool,
}

struct DecodeBlock {
    k: usize,
    t: usize,
    symbols: BTreeMap<u8, Vec<u8>>,
    created: u64,
}

pub struct FecDecoder {
    opts: FecOptions,
    blocks: BTreeMap<u32, DecodeBlock>,
    decoded_history: VecDeque<u32>,
    seq: u64,
    decoded_blocks: u64,
    recovered_blocks: u64,
    dropped_frames: u64,
}

impl FecDecoder {
    pub fn new(opts: FecOptions) -> Self {
        Self {
            opts,
            blocks: BTreeMap::new(),
            decoded_history: VecDeque::new(),
            seq: 0,
            decoded_blocks: 0,
            recovered_blocks: 0,
            dropped_frames: 0,
        }
    }

    pub fn decoded_blocks(&self) -> u64 {
        self.decoded_blocks
    }
    pub fn recovered_blocks(&self) -> u64 {
        self.recovered_blocks
    }
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }
    pub fn pending_blocks(&self) -> usize {
        self.blocks.len()
    }

    /// 输入一个 FEC 帧（12 字节头 + payload）。当某块凑齐 K 个符号时返回该块解出的全部 body（按块内顺序）。
    pub fn input(&mut self, frame: &[u8]) -> Vec<FecDecoded> {
        let Some(h) = parse_frame(frame) else {
            self.dropped_frames += 1;
            return Vec::new();
        };
        let k = h.source_count as usize;
        let t = h.symbol_len as usize;
        if k == 0
            || k > self.opts.source_symbols
            || t < 2
            || t > self.opts.symbol_size
            || h.symbol_id as usize >= k + self.opts.repair_symbols
        {
            self.dropped_frames += 1;
            return Vec::new();
        }
        let payload = &frame[FEC_HEADER_SIZE..];
        if payload.len() > t {
            self.dropped_frames += 1;
            return Vec::new();
        }
        // 修复符号必须携带完整 T 字节；源符号 ≤ T
        if h.is_repair && payload.len() != t {
            self.dropped_frames += 1;
            return Vec::new();
        }
        if (h.symbol_id as usize >= k) != h.is_repair {
            self.dropped_frames += 1;
            return Vec::new();
        }
        // 已解码过的块：迟到/重复符号直接忽略（避免重复输出）
        if self.decoded_history.contains(&h.block_id) {
            return Vec::new();
        }

        // 容量守卫：淘汰最早创建的未完成块
        if !self.blocks.contains_key(&h.block_id) && self.blocks.len() >= MAX_DECODE_BLOCKS {
            let mut oldest: Option<(u32, u64)> = None;
            for (id, b) in self.blocks.iter() {
                match oldest {
                    Some((_, c)) if c <= b.created => {}
                    _ => oldest = Some((*id, b.created)),
                }
            }
            if let Some((id, _)) = oldest {
                self.blocks.remove(&id);
            }
        }

        let seq = {
            self.seq += 1;
            self.seq
        };
        let entry = self
            .blocks
            .entry(h.block_id)
            .or_insert_with(|| DecodeBlock {
                k,
                t,
                symbols: BTreeMap::new(),
                created: seq,
            });
        if entry.k != k || entry.t != t {
            self.dropped_frames += 1;
            return Vec::new();
        }
        if entry.symbols.contains_key(&h.symbol_id) {
            return Vec::new(); // 重复符号忽略
        }
        let mut sym = vec![0u8; t];
        sym[..payload.len()].copy_from_slice(payload);
        entry.symbols.insert(h.symbol_id, sym);

        if entry.symbols.len() < k {
            return Vec::new();
        }
        // 凑齐 K 个符号：移出该块并求解
        let Some(state) = self.blocks.remove(&h.block_id) else {
            return Vec::new();
        };
        let all_sources = (0..k as u8).all(|i| state.symbols.contains_key(&i));
        let solved = if all_sources {
            Some(
                (0..k as u8)
                    .map(|i| state.symbols[&i].clone())
                    .collect::<Vec<Vec<u8>>>(),
            )
        } else {
            solve_block(k, state.t, &state.symbols)
        };
        let Some(srcs) = solved else {
            return Vec::new();
        };
        self.decoded_blocks += 1;
        if self.decoded_history.len() >= DECODED_HISTORY {
            self.decoded_history.pop_front();
        }
        self.decoded_history.push_back(h.block_id);
        if !all_sources {
            self.recovered_blocks += 1;
        }
        let recovered = !all_sources;
        let mut out = Vec::with_capacity(srcs.len());
        for s in srcs {
            if s.len() < 2 {
                continue;
            }
            let len = u16::from_le_bytes([s[0], s[1]]) as usize;
            if 2 + len > s.len() {
                continue;
            }
            out.push(FecDecoded {
                body: s[2..2 + len].to_vec(),
                recovered,
            });
        }
        out
    }
}

/// GF(256) 上解 K×K 线性方程组，恢复 K 个源符号（每个 T 字节）。
fn solve_block(k: usize, t: usize, symbols: &BTreeMap<u8, Vec<u8>>) -> Option<Vec<Vec<u8>>> {
    if symbols.len() < k {
        return None;
    }
    let mut mat: Vec<Vec<u8>> = Vec::with_capacity(k);
    let mut rhs: Vec<Vec<u8>> = Vec::with_capacity(k);
    for (&id, payload) in symbols.iter() {
        let idu = id as usize;
        let mut row = vec![0u8; k];
        if idu < k {
            row[idu] = 1;
        } else {
            let j = idu - k;
            for (i, v) in row.iter_mut().enumerate() {
                *v = repair_coefficient(k, j, i);
            }
        }
        mat.push(row);
        rhs.push(payload.clone());
        if mat.len() == k {
            break;
        }
    }
    // 高斯-约当消元
    for col in 0..k {
        let pivot = (col..k).find(|&r| mat[r][col] != 0)?;
        if pivot != col {
            mat.swap(col, pivot);
            rhs.swap(col, pivot);
        }
        let inv = gf_inv(mat[col][col]);
        if inv != 1 {
            for v in mat[col].iter_mut() {
                *v = gf_mul(*v, inv);
            }
            for v in rhs[col].iter_mut() {
                *v = gf_mul(*v, inv);
            }
        }
        for r in 0..k {
            if r == col {
                continue;
            }
            let f = mat[r][col];
            if f == 0 {
                continue;
            }
            for c in col..k {
                let pv = mat[col][c];
                mat[r][c] ^= gf_mul(pv, f);
            }
            for i in 0..t {
                let pv = rhs[col][i];
                rhs[r][i] ^= gf_mul(pv, f);
            }
        }
    }
    Some(rhs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> FecOptions {
        FecOptions::default()
    }

    fn bodies(n: usize, base: usize) -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| {
                let len = base + i * 37 % 200;
                (0..len).map(|x| ((i * 31 + x * 7) % 251) as u8).collect()
            })
            .collect()
    }

    #[test]
    fn gf_field_basics() {
        // 乘法结合/交换 & 逆元
        for a in 1u16..=60 {
            let a = a as u8;
            assert_eq!(gf_mul(a, 1), a);
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "a={a} 的逆元错误");
            for b in 1u16..=20 {
                let b = b as u8;
                assert_eq!(gf_mul(a, b), gf_mul(b, a));
            }
        }
        assert_eq!(gf_mul(0, 5), 0);
        assert_eq!(gf_inv(0), 0);
        // 柯西系数非零（k+j 与 i 不同）
        for k in 1usize..=10 {
            for j in 0..4 {
                for i in 0..k {
                    assert_ne!(repair_coefficient(k, j, i), 0);
                }
            }
        }
    }

    #[test]
    fn options_parse_and_validate() {
        assert_eq!(
            FecOptions::parse("10,4"),
            Some(FecOptions {
                symbol_size: 1420,
                source_symbols: 10,
                repair_symbols: 4
            })
        );
        assert_eq!(
            FecOptions::parse("6,2,1200"),
            Some(FecOptions {
                symbol_size: 1200,
                source_symbols: 6,
                repair_symbols: 2
            })
        );
        assert!(FecOptions::parse("0,4").is_none());
        assert!(FecOptions::parse("10").is_none());
        assert!(FecOptions::parse("200,100").is_none(), "K+R 超过 256 非法");
        let o = FecOptions::default();
        assert_eq!(o.to_config_string(), "10,4,1420");
        assert_eq!(o.max_body_len(), 1418);
        assert_eq!(o.repair_count_for(3), 3);
        assert_eq!(o.repair_count_for(10), 4);
    }

    #[test]
    fn encode_parse_frame_roundtrip() {
        let bs = bodies(3, 40);
        let frames = encode_block(opts(), 7, &bs, false);
        // K=3 → 3 源 + 3 修复
        assert_eq!(frames.len(), 6);
        let h = parse_frame(&frames[0]).unwrap();
        assert_eq!(h.block_id, 7);
        assert_eq!(h.source_count, 3);
        assert_eq!(h.symbol_id, 0);
        assert!(!h.is_repair);
        assert!(!h.is_final);
        let hr = parse_frame(&frames[3]).unwrap();
        assert_eq!(hr.symbol_id, 3);
        assert!(hr.is_repair);
        assert_eq!(hr.symbol_len, frames[3].len() as u16 - FEC_HEADER_SIZE as u16);
        // 非 FEC 帧/截断帧被拒绝
        assert!(parse_frame(&[0u8; 30]).is_none());
        assert!(parse_frame(&frames[0][..8]).is_none());
    }

    #[test]
    fn decode_without_loss() {
        let o = opts();
        let bs = bodies(4, 30);
        let frames = encode_block(o, 1, &bs, false);
        let mut dec = FecDecoder::new(o);
        let mut got: Vec<Vec<u8>> = Vec::new();
        for f in frames.iter() {
            let out = dec.input(f);
            for d in out {
                assert!(!d.recovered);
                got.push(d.body);
            }
        }
        // 源符号先到 → 直接用源解出，后续修复符号被历史记录忽略，不重复输出
        assert_eq!(got, bs);
        assert_eq!(dec.decoded_blocks(), 1);
        assert_eq!(dec.recovered_blocks(), 0);
    }

    #[test]
    fn recover_after_losing_repair_count_symbols() {
        let o = opts(); // 10 源 + 4 修复
        let bs = bodies(10, 20);
        let frames = encode_block(o, 42, &bs, false);
        assert_eq!(frames.len(), 14);
        // 丢掉 4 个源符号（symbol_id 0..3），其余 10 帧（6 源 + 4 修复）应能恢复整块
        let mut dec = FecDecoder::new(o);
        let mut got: Vec<Vec<u8>> = Vec::new();
        for f in frames.iter().skip(4) {
            for d in dec.input(f) {
                assert!(d.recovered);
                got.push(d.body);
            }
        }
        assert_eq!(got, bs, "丢失 4 个源符号应由 4 个修复符号恢复");
        assert_eq!(dec.recovered_blocks(), 1);

        // 丢掉 5 个符号（超出 4 修复能力）→ 无法解出
        let mut dec2 = FecDecoder::new(o);
        let mut got2 = Vec::new();
        for f in frames.iter().skip(5) {
            got2.extend(dec2.input(f));
        }
        assert!(got2.is_empty(), "丢失 5 个符号不应能恢复");
        assert_eq!(dec2.recovered_blocks(), 0);
    }

    #[test]
    fn repair_only_recovery_small_block() {
        let o = opts();
        let bs = bodies(2, 100);
        let frames = encode_block(o, 9, &bs, true);
        // K=2 → repair_count = 2 → 共 4 帧：[src0, src1, rep0, rep1]
        assert_eq!(frames.len(), 4);
        let mut dec = FecDecoder::new(o);
        let mut got = Vec::new();
        for f in frames.iter().skip(2) {
            got.extend(dec.input(f));
        }
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].body, bs[0]);
        assert_eq!(got[1].body, bs[1]);
        assert!(got.iter().all(|d| d.recovered));
    }

    #[test]
    fn encoder_blocks_and_flush_due() {
        let o = opts();
        let mut enc = FecEncoder::new(o);
        let mut frames = Vec::new();
        for i in 0..4 {
            frames.extend(enc.push_body(&[i as u8; 30], 1000));
        }
        assert!(frames.is_empty());
        assert_eq!(enc.pending_len(), 4);
        // 未超时：不 flush
        assert!(enc.flush_due(1010, 20).is_empty());
        // 超时：flush 成块
        let f = enc.flush_due(1020, 20);
        assert!(!f.is_empty());
        assert_eq!(enc.pending_len(), 0);
        let mut dec = FecDecoder::new(o);
        let mut got = Vec::new();
        for x in &f {
            got.extend(dec.input(x));
        }
        assert_eq!(got.len(), 4);
        // 满 10 条自动成块
        let mut frames = Vec::new();
        for i in 0..10 {
            frames.extend(enc.push_body(&[i as u8; 20], 2000));
        }
        assert_eq!(frames.len(), 14);
        // flush_now 编码末块
        enc.push_body(b"last", 3000);
        let f = enc.flush_now();
        let h = parse_frame(&f[0]).unwrap();
        assert!(h.is_final);
    }

    #[test]
    fn rejects_invalid_frames() {
        let o = opts();
        let mut dec = FecDecoder::new(o);
        // 非魔数
        let mut bad = encode_frame(1, 0, 10, 1, 0, false, false, b"xy");
        bad[0] = 0x00;
        assert!(dec.input(&bad).is_empty());
        // 版本错
        let mut bad2 = encode_frame(1, 0, 10, 1, 0, false, false, b"xy");
        bad2[1] = 11 << 4;
        assert!(dec.input(&bad2).is_empty());
        // 源符号标记为修复（symbol_id < k 但 flag 置修复位）
        let bad3 = encode_frame(1, 0, 10, 2, 0, false, true, &[0u8; 10]);
        assert!(dec.input(&bad3).is_empty());
        // 修复符号载荷长度不等于 T
        let bad4 = encode_frame(1, 0, 10, 2, 2, false, true, &[1u8; 5]);
        assert!(dec.input(&bad4).is_empty());
        // 重复符号不影响（K=2 时 1 个符号不够解出）
        let bs = vec![b"hello".to_vec(), b"world".to_vec()];
        let frames = encode_block(o, 5, &bs, false);
        assert!(dec.input(&frames[0]).is_empty());
        assert!(dec.input(&frames[0]).is_empty());
        assert_eq!(dec.pending_blocks(), 1);
    }
}
