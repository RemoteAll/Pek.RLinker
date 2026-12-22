//! `linker.fec` 的 1:1 Rust 移植（**第 1 步**：Options + EncodedSymbol 线格式）。
//!
//! 源（C#）：`G:\GitHub\linker\src\linker.fec\LinkerFecOptions.cs`、`LinkerFecEncodedSymbol.cs`、
//! `LinkerFecRepairProfilePoint.cs`、`LinkerFecDecodedPacketKind.cs`。
//! 铁律（用户 2026-12-22）：「一定要和C#版本的功能实现一模一样」。
//!
//! 帧格式（`LinkerFecEncodedSymbol`，HeaderSize = 8）：
//! `[0]=0x52` `[1]=(10<<4)|flags` `[2..6]=blockId u32 LE` `[6]=sourceSymbolCount` `[7]=symbolId`
//! 修复符号在 `[8..10]` 追加 `lengthSymbol u16 LE`（源符号无这两字节），随后 payload。
//! flags：bit0 = 末块（FinalBlockFlag），bit1 = 修复符号（RepairFlag）。
//!
//! 待移植（后续轮次）：`Internal/*`（RaptorQ 风格预编码 / 线性求解 / DecoderBlock）、`LinkerFecCodec`。
//!
//! 已移植的 `Internal/*`：`tables`（`FecTables` 机械生成）、`params`（`FecParameters`）、`galois`（`GaloisField256` +
//! `GaloisMatrix` + `SymbolOperations::AddScaled`）、`generators`（`FecGenerators`）、`matrix`（`FecMatrix`）、
//! `solver`（`LinearSystemSolver`）。

pub mod codec;
pub mod decoder_block;
pub mod fec_algorithm;
pub mod galois;
pub mod generators;
pub mod matrix;
pub mod params;
pub mod received_symbol;
pub mod solver;
pub mod symbol_ops;
pub mod tables;

pub const HEADER_SIZE: usize = 8;
pub const REPAIR_LENGTH_SYMBOL_SIZE: usize = 2;
pub const MAGIC: u8 = 0x52;
pub const VERSION: u8 = 10;
const VERSION_SHIFT: u8 = 4;
const FLAGS_MASK: u8 = 0x0F;
const FINAL_BLOCK_FLAG: u8 = 1 << 0;
const REPAIR_FLAG: u8 = 1 << 1;

pub const MIN_SYMBOL_SIZE: usize = 64;
pub const MAX_SYMBOL_SIZE: usize = MAX_FRAME_LENGTH - HEADER_SIZE - REPAIR_LENGTH_SYMBOL_SIZE; // 65525
pub const MIN_SOURCE_SYMBOLS_PER_BLOCK: usize = 1;
pub const MAX_SOURCE_SYMBOLS_PER_BLOCK: usize = u8::MAX as usize;
pub const MIN_REPAIR_SYMBOLS_PER_BLOCK: usize = 1;
pub const MAX_REPAIR_SYMBOLS_PER_BLOCK: usize = u8::MAX as usize;
pub const MAX_SYMBOLS_PER_BLOCK: usize = 256;
pub const RECORD_LENGTH_PREFIX_SIZE: usize = 2;
pub const MAX_RECORD_PAYLOAD_LENGTH: usize = u16::MAX as usize;
pub const FRAME_LENGTH_PREFIX_SIZE: usize = 2;
pub const MAX_FRAME_LENGTH: usize = u16::MAX as usize;

/// 对应 C# `LinkerFecRepairGenerationMode`（枚举顺序一致：Auto=0, SourceCoefficients=1, IntermediateSymbols=2）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkerFecRepairGenerationMode {
    Auto,
    SourceCoefficients,
    IntermediateSymbols,
}

/// 对应 C# `LinkerFecDecodedPacketKind`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkerFecDecodedPacketKind {
    Source = 0,
    Recovered = 1,
}

/// 对应 C# `LinkerFecRepairProfilePoint`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkerFecRepairProfilePoint {
    pub source_symbols: usize,
    pub repair_symbols: usize,
}

/// 对应 C# `LinkerFecOptions`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkerFecOptions {
    /// 默认 `1420 + HEADER_SIZE` = 1428。
    pub symbol_size: usize,
    pub source_symbols_per_block: usize,
    pub repair_symbols_per_block: usize,
    pub repair_profile: Option<Vec<LinkerFecRepairProfilePoint>>,
    pub max_decoder_blocks: usize,
    pub max_skip_blocks: usize,
    pub repair_generation_mode: LinkerFecRepairGenerationMode,
}

impl Default for LinkerFecOptions {
    fn default() -> Self {
        Self {
            symbol_size: 1420 + HEADER_SIZE,
            source_symbols_per_block: 10,
            repair_symbols_per_block: 2,
            repair_profile: None,
            max_decoder_blocks: 256,
            max_skip_blocks: 30,
            repair_generation_mode: LinkerFecRepairGenerationMode::Auto,
        }
    }
}

impl LinkerFecOptions {
    pub fn max_source_symbols_per_encoded_block(&self) -> usize {
        match &self.repair_profile {
            Some(p) if !p.is_empty() => p.iter().map(|c| c.source_symbols).max().unwrap_or(0),
            _ => self.source_symbols_per_block,
        }
    }

    pub fn max_repair_symbols_per_encoded_block(&self) -> usize {
        match &self.repair_profile {
            Some(p) if !p.is_empty() => p.iter().map(|c| c.repair_symbols).max().unwrap_or(0),
            _ => self.repair_symbols_per_block,
        }
    }

    /// 对应 C# `MaxEncodeBufferSize`。
    pub fn max_encode_buffer_size(&self) -> usize {
        self.source_symbols_per_block
            * (FRAME_LENGTH_PREFIX_SIZE + HEADER_SIZE + self.symbol_size)
            + self.max_repair_symbols_per_encoded_block()
                * (FRAME_LENGTH_PREFIX_SIZE + HEADER_SIZE + 2 + self.symbol_size)
    }

    /// 对应 C# `MaxDecodeBufferSize`。
    pub fn max_decode_buffer_size(&self) -> usize {
        (self.symbol_size + RECORD_LENGTH_PREFIX_SIZE) * self.source_symbols_per_block
    }

    /// 对应 C# `GetRepairSymbolsForSourceCount`（含 repair profile 的线性插值 + ceil）。
    pub fn get_repair_symbols_for_source_count(
        &self,
        source_symbol_count: usize,
    ) -> Result<usize, String> {
        if source_symbol_count < MIN_SOURCE_SYMBOLS_PER_BLOCK
            || source_symbol_count > MAX_SOURCE_SYMBOLS_PER_BLOCK
        {
            return Err(format!(
                "Source symbol count must be in [{MIN_SOURCE_SYMBOLS_PER_BLOCK}, {MAX_SOURCE_SYMBOLS_PER_BLOCK}]."
            ));
        }
        if source_symbol_count > self.source_symbols_per_block {
            return Err(
                "Source symbol count cannot exceed the configured source symbols per block."
                    .to_string(),
            );
        }
        let Some(profile) = self.repair_profile.as_ref().filter(|p| !p.is_empty()) else {
            return Ok(self.repair_symbols_per_block);
        };
        let mut previous = profile[0];
        if source_symbol_count <= previous.source_symbols {
            return Ok(previous.repair_symbols);
        }
        for &next in &profile[1..] {
            if source_symbol_count == next.source_symbols {
                return Ok(next.repair_symbols);
            }
            if source_symbol_count < next.source_symbols {
                let source_delta = next.source_symbols - previous.source_symbols;
                let repair_delta = next.repair_symbols as i64 - previous.repair_symbols as i64;
                let interpolated = previous.repair_symbols as f64
                    + (repair_delta as f64 * (source_symbol_count - previous.source_symbols) as f64
                        / source_delta as f64);
                return Ok(interpolated.ceil() as usize);
            }
            previous = next;
        }
        Ok(previous.repair_symbols)
    }

    /// 对应 C# `Validate`。
    pub fn validate(&self) -> Result<(), String> {
        if self.symbol_size < MIN_SYMBOL_SIZE || self.symbol_size > MAX_SYMBOL_SIZE {
            return Err(format!(
                "Symbol size must be in [{MIN_SYMBOL_SIZE}, {MAX_SYMBOL_SIZE}]."
            ));
        }
        if self.source_symbols_per_block < MIN_SOURCE_SYMBOLS_PER_BLOCK
            || self.source_symbols_per_block > MAX_SOURCE_SYMBOLS_PER_BLOCK
        {
            return Err(format!(
                "Source symbol count must be in [{MIN_SOURCE_SYMBOLS_PER_BLOCK}, {MAX_SOURCE_SYMBOLS_PER_BLOCK}]."
            ));
        }
        if self.repair_symbols_per_block < MIN_REPAIR_SYMBOLS_PER_BLOCK
            || self.repair_symbols_per_block > MAX_REPAIR_SYMBOLS_PER_BLOCK
        {
            return Err(format!(
                "Repair symbol count must be in [{MIN_REPAIR_SYMBOLS_PER_BLOCK}, {MAX_REPAIR_SYMBOLS_PER_BLOCK}]."
            ));
        }
        self.validate_repair_profile()?;
        if self.source_symbols_per_block + self.max_repair_symbols_per_encoded_block()
            > MAX_SYMBOLS_PER_BLOCK
        {
            return Err(
                "The compact frame format supports at most 256 total source and repair symbols per block."
                    .to_string(),
            );
        }
        if self.max_decoder_blocks < 1 {
            return Err("The decoder block limit must be positive.".to_string());
        }
        if self.max_skip_blocks < 1 {
            return Err("The decoder skip window must be positive.".to_string());
        }
        if self.max_skip_blocks > self.max_decoder_blocks {
            return Err(
                "The decoder skip window cannot exceed the decoder block limit.".to_string(),
            );
        }
        for source_count in MIN_SOURCE_SYMBOLS_PER_BLOCK..=self.source_symbols_per_block {
            let repair_count = self.get_repair_symbols_for_source_count(source_count)?;
            if repair_count < MIN_REPAIR_SYMBOLS_PER_BLOCK
                || repair_count > MAX_REPAIR_SYMBOLS_PER_BLOCK
            {
                return Err("Repair profile generated an invalid repair symbol count.".to_string());
            }
            if source_count + repair_count > MAX_SYMBOLS_PER_BLOCK {
                return Err(
                    "Repair profile generated a block that exceeds the compact 256-symbol limit."
                        .to_string(),
                );
            }
        }
        Ok(())
    }

    fn validate_repair_profile(&self) -> Result<(), String> {
        let Some(profile) = self.repair_profile.as_ref() else {
            return Ok(());
        };
        if profile.is_empty() {
            return Err("Repair profile cannot be empty.".to_string());
        }
        let mut previous_source_symbols = 0usize;
        for point in profile {
            if point.source_symbols < MIN_SOURCE_SYMBOLS_PER_BLOCK
                || point.source_symbols > MAX_SOURCE_SYMBOLS_PER_BLOCK
            {
                return Err(format!(
                    "Repair profile source count must be in [{MIN_SOURCE_SYMBOLS_PER_BLOCK}, {MAX_SOURCE_SYMBOLS_PER_BLOCK}]."
                ));
            }
            if point.source_symbols > self.source_symbols_per_block {
                return Err(
                    "Repair profile source count cannot exceed the configured source symbols per block."
                        .to_string(),
                );
            }
            if point.source_symbols <= previous_source_symbols {
                return Err(
                    "Repair profile source counts must be in strictly ascending order.".to_string(),
                );
            }
            if point.repair_symbols < MIN_REPAIR_SYMBOLS_PER_BLOCK
                || point.repair_symbols > MAX_REPAIR_SYMBOLS_PER_BLOCK
            {
                return Err(format!(
                    "Repair profile repair count must be in [{MIN_REPAIR_SYMBOLS_PER_BLOCK}, {MAX_REPAIR_SYMBOLS_PER_BLOCK}]."
                ));
            }
            previous_source_symbols = point.source_symbols;
        }
        if profile.last().unwrap().source_symbols != self.source_symbols_per_block {
            return Err("Repair profile must end at SourceSymbolsPerBlock.".to_string());
        }
        Ok(())
    }

    /// 对应 C# `LinkerFecEncodedSymbol.GetDecodedRecordCapacity`。
    pub fn decoded_record_capacity(source_symbol_count: usize, symbol_size: usize) -> usize {
        source_symbol_count * (symbol_size + RECORD_LENGTH_PREFIX_SIZE)
    }
}

/// 对应 C# `TunnelConnectionUdp.InitializeFec` 里写死的三项：`SourceSymbolsPerBlock = 10`、
/// `RepairSymbolsPerBlock = 4`、`SymbolSize = 1420 + LinkerFecEncodedSymbol.HeaderSize`（1428）。
pub const CONFIGURE_FEC_SOURCE_SYMBOLS_PER_BLOCK: usize = 10;
pub const CONFIGURE_FEC_REPAIR_SYMBOLS_PER_BLOCK: usize = 4;
pub const CONFIGURE_FEC_SYMBOL_SIZE: usize = 1420 + HEADER_SIZE;

/// 内置默认 repair profile：`[{SourceSymbols:10, RepairSymbols:4}]`（与 C# 里
/// `SourceSymbolsPerBlock=10 / RepairSymbolsPerBlock=4` 的语义一致；C# 侧由 tuntap 配置下发）。
pub fn default_repair_profile() -> Vec<LinkerFecRepairProfilePoint> {
    vec![LinkerFecRepairProfilePoint {
        source_symbols: CONFIGURE_FEC_SOURCE_SYMBOLS_PER_BLOCK,
        repair_symbols: CONFIGURE_FEC_REPAIR_SYMBOLS_PER_BLOCK,
    }]
}

/// 对应 C# `TuntapProxy.GetFecProfileInfo(...).ToJson()`：把 profile 序列化成
/// `[{"SourceSymbols":10,"RepairSymbols":4}]`（PascalCase，与 C# 属性名一致）。
pub fn profile_to_configure_value(profile: &[LinkerFecRepairProfilePoint]) -> String {
    let mut out = String::from("[");
    for (i, p) in profile.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"SourceSymbols\":{},\"RepairSymbols\":{}}}",
            p.source_symbols, p.repair_symbols
        ));
    }
    out.push(']');
    out
}

/// 对应 C# `TunnelConnectionUdp.InitializeFec()`：
/// `configure["fec"]` 是 `LinkerFecRepairProfilePoint[]` 的 JSON（`SourceSymbols` / `RepairSymbols`，
/// 多余字段如 `Disabled` 忽略）。没有「两项都非 0」的点、JSON 不合法、或 `Validate()` 失败 → 返回 `None`
/// （C# 里就是 `return` / catch 后 FEC 不启用）。
pub fn options_from_configure_value(value: &str) -> Option<LinkerFecOptions> {
    let parsed: serde_json::Value = serde_json::from_str(value).ok()?;
    let array = parsed.as_array()?;
    let mut points: Vec<LinkerFecRepairProfilePoint> = Vec::new();
    for item in array {
        let object = item.as_object()?;
        let mut source_symbols = 0usize;
        let mut repair_symbols = 0usize;
        for (key, val) in object {
            let Some(n) = val.as_u64() else { continue };
            if key.eq_ignore_ascii_case("sourcesymbols") {
                source_symbols = n as usize;
            } else if key.eq_ignore_ascii_case("repairsymbols") {
                repair_symbols = n as usize;
            }
        }
        if source_symbols == 0 || repair_symbols == 0 {
            continue;
        }
        points.push(LinkerFecRepairProfilePoint {
            source_symbols,
            repair_symbols,
        });
    }
    if points.is_empty() {
        return None;
    }
    let options = LinkerFecOptions {
        symbol_size: CONFIGURE_FEC_SYMBOL_SIZE,
        source_symbols_per_block: CONFIGURE_FEC_SOURCE_SYMBOLS_PER_BLOCK,
        repair_symbols_per_block: CONFIGURE_FEC_REPAIR_SYMBOLS_PER_BLOCK,
        repair_profile: Some(points),
        ..Default::default()
    };
    // C# 里 `new LinkerFecCodec(fecOption)` 会 `Validate()`，抛错被 catch → FEC 不启用
    options.validate().ok()?;
    Some(options)
}

/// 对应 C# `LinkerFecEncodedSymbol`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkerFecEncodedSymbol {
    pub block_id: u64,
    pub block_length: usize,
    pub symbol_size: usize,
    pub source_symbol_count: usize,
    pub repair_symbol_count: usize,
    pub symbol_id: usize,
    pub is_final_block: bool,
    pub is_repair: bool,
    pub payload: Vec<u8>,
    pub length_symbol: u16,
}

fn validate_fields(
    block_length: usize,
    symbol_size: usize,
    source_symbol_count: usize,
    repair_symbol_count: usize,
    symbol_id: usize,
    payload_length: usize,
) -> Result<(), String> {
    if symbol_size < MIN_SYMBOL_SIZE || symbol_size > MAX_SYMBOL_SIZE {
        return Err("Invalid symbol size.".to_string());
    }
    if source_symbol_count < MIN_SOURCE_SYMBOLS_PER_BLOCK
        || source_symbol_count > MAX_SOURCE_SYMBOLS_PER_BLOCK
    {
        return Err("Invalid source symbol count.".to_string());
    }
    if repair_symbol_count < MIN_REPAIR_SYMBOLS_PER_BLOCK
        || repair_symbol_count > MAX_REPAIR_SYMBOLS_PER_BLOCK
    {
        return Err("Invalid repair symbol count.".to_string());
    }
    if source_symbol_count + repair_symbol_count > MAX_SYMBOLS_PER_BLOCK {
        return Err(
            "The compact frame format supports at most 256 total source and repair symbols per block."
                .to_string(),
        );
    }
    if symbol_id >= source_symbol_count + repair_symbol_count {
        return Err("Symbol id is outside the block.".to_string());
    }
    if block_length > source_symbol_count * (symbol_size + RECORD_LENGTH_PREFIX_SIZE) {
        return Err("Decoded record list length exceeds source symbol capacity.".to_string());
    }
    if payload_length > symbol_size {
        return Err("Payload cannot exceed symbol size.".to_string());
    }
    if payload_length > u16::MAX as usize {
        return Err("Payload length exceeds the compact frame limit.".to_string());
    }
    Ok(())
}

impl LinkerFecEncodedSymbol {
    /// 对应 C# 公开构造器（`lengthSymbol = payload.len() as u16`）。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        block_id: u64,
        block_length: usize,
        symbol_size: usize,
        source_symbol_count: usize,
        repair_symbol_count: usize,
        symbol_id: usize,
        is_final_block: bool,
        payload: &[u8],
    ) -> Result<Self, String> {
        Self::new_with_length_symbol(
            block_id,
            block_length,
            symbol_size,
            source_symbol_count,
            repair_symbol_count,
            symbol_id,
            is_final_block,
            payload,
            payload.len() as u16,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_length_symbol(
        block_id: u64,
        block_length: usize,
        symbol_size: usize,
        source_symbol_count: usize,
        repair_symbol_count: usize,
        symbol_id: usize,
        is_final_block: bool,
        payload: &[u8],
        length_symbol: u16,
    ) -> Result<Self, String> {
        validate_fields(
            block_length,
            symbol_size,
            source_symbol_count,
            repair_symbol_count,
            symbol_id,
            payload.len(),
        )?;
        if symbol_id >= source_symbol_count && payload.len() > symbol_size {
            return Err("Repair payload length is invalid for the source block.".to_string());
        }
        Ok(Self {
            block_id,
            block_length,
            symbol_size,
            source_symbol_count,
            repair_symbol_count,
            symbol_id,
            is_final_block,
            is_repair: symbol_id >= source_symbol_count,
            payload: payload.to_vec(),
            length_symbol,
        })
    }

    /// 对应 C# `ToArray`：`HEADER_SIZE + (is_repair ? 2 : 0) + payload.len()`。
    pub fn to_array(&self) -> Vec<u8> {
        let repair_meta = if self.is_repair { REPAIR_LENGTH_SYMBOL_SIZE } else { 0 };
        let mut frame = vec![0u8; HEADER_SIZE + repair_meta + self.payload.len()];
        if repair_meta != 0 {
            frame[HEADER_SIZE] = (self.length_symbol & 0xff) as u8;
            frame[HEADER_SIZE + 1] = (self.length_symbol >> 8) as u8;
        }
        frame[HEADER_SIZE + repair_meta..].copy_from_slice(&self.payload);
        Self::write_header(
            &mut frame,
            self.block_id,
            self.block_length,
            self.symbol_size,
            self.source_symbol_count,
            self.repair_symbol_count,
            self.symbol_id,
            self.is_final_block,
            self.payload.len(),
        );
        frame
    }

    /// 对应 C# `WriteHeader`。
    #[allow(clippy::too_many_arguments)]
    pub fn write_header(
        frame: &mut [u8],
        block_id: u64,
        block_length: usize,
        symbol_size: usize,
        source_symbol_count: usize,
        repair_symbol_count: usize,
        symbol_id: usize,
        is_final_block: bool,
        payload_length: usize,
    ) {
        let _ = symbol_size;
        let is_repair = symbol_id >= source_symbol_count;
        let flags: u8 = (if is_final_block { FINAL_BLOCK_FLAG } else { 0 })
            | (if is_repair { REPAIR_FLAG } else { 0 });
        frame[0] = MAGIC;
        frame[1] = (VERSION << VERSION_SHIFT) | (flags & FLAGS_MASK);
        frame[2..6].copy_from_slice(&(block_id as u32).to_le_bytes());
        frame[6] = source_symbol_count as u8;
        frame[7] = symbol_id as u8;
        let _ = (block_length, repair_symbol_count, payload_length);
    }

    /// 对应 C# `WriteHeaderUnchecked`：只写 8 字节头，不做 `Validate`（调用方负责）。
    #[allow(clippy::too_many_arguments)]
    pub fn write_header_unchecked(
        frame: &mut [u8],
        block_id: u64,
        _block_length: u32,
        source_symbol_count: u32,
        _repair_symbol_count: u32,
        symbol_id: u32,
        is_final_block: bool,
        payload_length: u32,
    ) -> Result<(), String> {
        if payload_length > u16::MAX as u32 {
            return Err("Payload length exceeds the compact frame limit.".to_string());
        }
        let is_repair = symbol_id >= source_symbol_count;
        let flags: u8 = (if is_final_block { FINAL_BLOCK_FLAG } else { 0 })
            | (if is_repair { REPAIR_FLAG } else { 0 });
        frame[0] = MAGIC;
        frame[1] = (VERSION << VERSION_SHIFT) | (flags & FLAGS_MASK);
        frame[2..6].copy_from_slice(&(block_id as u32).to_le_bytes());
        frame[6] = source_symbol_count as u8;
        frame[7] = symbol_id as u8;
        Ok(())
    }

    /// 对应 C# `WriteFrame(frame, blockId, blockLength, symbolSize, sourceSymbolCount,
    /// repairSymbolCount, symbolId, isFinalBlock, payload, lengthSymbol)`。
    #[allow(clippy::too_many_arguments)]
    pub fn write_frame_with_length_symbol(
        frame: &mut [u8],
        block_id: u64,
        block_length: usize,
        symbol_size: usize,
        source_symbol_count: usize,
        repair_symbol_count: usize,
        symbol_id: usize,
        is_final_block: bool,
        payload: &[u8],
        length_symbol: u16,
    ) -> Result<(), String> {
        let repair_metadata_length = if symbol_id >= source_symbol_count {
            REPAIR_LENGTH_SYMBOL_SIZE
        } else {
            0
        };
        if frame.len() < HEADER_SIZE + repair_metadata_length + payload.len() {
            return Err("Destination frame buffer is too small.".to_string());
        }
        if repair_metadata_length != 0 {
            frame[HEADER_SIZE..HEADER_SIZE + 2].copy_from_slice(&length_symbol.to_le_bytes());
        }
        frame[HEADER_SIZE + repair_metadata_length..HEADER_SIZE + repair_metadata_length + payload.len()]
            .copy_from_slice(payload);
        validate_fields(
            block_length,
            symbol_size,
            source_symbol_count,
            repair_symbol_count,
            symbol_id,
            payload.len(),
        )?;
        Self::write_header(
            frame,
            block_id,
            block_length,
            symbol_size,
            source_symbol_count,
            repair_symbol_count,
            symbol_id,
            is_final_block,
            payload.len(),
        );
        Ok(())
    }

    /// 对应 C# `WriteFrame(..., payload)`（`lengthSymbol = payload.len() as u16`）。
    #[allow(clippy::too_many_arguments)]
    pub fn write_frame(
        frame: &mut [u8],
        block_id: u64,
        block_length: usize,
        symbol_size: usize,
        source_symbol_count: usize,
        repair_symbol_count: usize,
        symbol_id: usize,
        is_final_block: bool,
        payload: &[u8],
    ) -> Result<(), String> {
        let length_symbol = payload.len() as u16;
        Self::write_frame_with_length_symbol(
            frame,
            block_id,
            block_length,
            symbol_size,
            source_symbol_count,
            repair_symbol_count,
            symbol_id,
            is_final_block,
            payload,
            length_symbol,
        )
    }

    /// 对应 C# `ReadFlags`（`header[1] & 0x0F`）。
    pub fn read_flags(header: &[u8]) -> u8 {
        header[1] & FLAGS_MASK
    }

    /// 对应 C# `ReadBlockId`（u32 LE 零扩展到 u64）。
    pub fn read_block_id(header: &[u8]) -> u32 {
        u32::from_le_bytes([header[2], header[3], header[4], header[5]])
    }

    /// 对应 C# `ReadBlockSequence`。
    pub fn read_block_sequence(frame: &[u8]) -> u32 {
        Self::read_block_id(frame)
    }

    /// 对应 C# `ReadSymbolId`。
    pub fn read_symbol_id(header: &[u8]) -> usize {
        header[7] as usize
    }

    /// 对应 C# `ReadSourceSymbolCount`。
    pub fn read_source_symbol_count(header: &[u8]) -> usize {
        header[6] as usize
    }

    /// 对应 C# `IsRepairFrame`。
    pub fn is_repair_frame(frame: &[u8]) -> bool {
        (Self::read_flags(frame) & REPAIR_FLAG) != 0
    }

    /// 对应 C# `GetPayloadOffset`。
    pub fn get_payload_offset(frame: &[u8]) -> usize {
        HEADER_SIZE
            + if Self::is_repair_frame(frame) {
                REPAIR_LENGTH_SYMBOL_SIZE
            } else {
                0
            }
    }

    /// 对应 C# `ReadPayloadLength`。
    pub fn read_payload_length(frame: &[u8]) -> usize {
        if frame.len() < HEADER_SIZE {
            return 0;
        }
        let offset = Self::get_payload_offset(frame);
        frame.len().saturating_sub(offset)
    }

    /// 对应 C# `ReadLengthSymbol`（源符号 = payload 长度，修复符号读 `[8..10]`）。
    pub fn read_length_symbol(frame: &[u8]) -> u16 {
        if !Self::is_repair_frame(frame) {
            return Self::read_payload_length(frame) as u16;
        }
        u16::from_le_bytes([frame[HEADER_SIZE], frame[HEADER_SIZE + 1]])
    }

    /// 对应 C# `TryGetFrameLength`（返回最小帧长 = HEADER_SIZE + 修复元数据）。
    pub fn try_get_frame_length(frame: &[u8]) -> Result<usize, &'static str> {
        if frame.len() < HEADER_SIZE {
            return Err("Frame is shorter than the FEC header.");
        }
        if frame[0] != MAGIC {
            return Err("Invalid FEC frame magic.");
        }
        if (frame[1] >> VERSION_SHIFT) != VERSION {
            return Err("Unsupported FEC frame version.");
        }
        let min_len = HEADER_SIZE
            + if frame[1] & REPAIR_FLAG != 0 {
                REPAIR_LENGTH_SYMBOL_SIZE
            } else {
                0
            };
        if frame.len() < min_len {
            return Err("Incomplete FEC frame.");
        }
        Ok(frame.len())
    }

    /// 对应 C# `TryParse(frame, options, ...)`。
    pub fn parse(frame: &[u8], options: &LinkerFecOptions) -> Result<Self, String> {
        options.validate()?;
        Self::try_get_frame_length(frame).map_err(|e| e.to_string())?;
        let is_repair = frame[1] & REPAIR_FLAG != 0;
        let source_symbol_count = frame[6] as usize;
        if source_symbol_count > options.source_symbols_per_block {
            return Err(format!(
                "Source symbol count {source_symbol_count} exceeds configured limit."
            ));
        }
        let repair_symbol_count = options.get_repair_symbols_for_source_count(source_symbol_count)?;
        let symbol_id = frame[7] as usize;
        let block_id = u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]) as u64;
        let payload_len = frame.len() - (HEADER_SIZE + if is_repair { REPAIR_LENGTH_SYMBOL_SIZE } else { 0 });
        let length_symbol: u16 = if is_repair {
            u16::from_le_bytes([frame[HEADER_SIZE], frame[HEADER_SIZE + 1]])
        } else {
            payload_len as u16
        };
        let symbol = Self::new_with_length_symbol(
            block_id,
            LinkerFecOptions::decoded_record_capacity(source_symbol_count, options.symbol_size),
            options.symbol_size,
            source_symbol_count,
            repair_symbol_count,
            symbol_id,
            frame[1] & FINAL_BLOCK_FLAG != 0,
            &frame[HEADER_SIZE + if is_repair { REPAIR_LENGTH_SYMBOL_SIZE } else { 0 }..],
            length_symbol,
        )?;
        if (frame[1] & REPAIR_FLAG != 0) != symbol.is_repair {
            return Err("Repair flag does not match the symbol id.".to_string());
        }
        Ok(symbol)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_defaults_match_csharp() {
        let o = LinkerFecOptions::default();
        assert_eq!(o.symbol_size, 1428); // 1420 + HEADER_SIZE(8)
        assert_eq!(o.source_symbols_per_block, 10);
        assert_eq!(o.repair_symbols_per_block, 2);
        assert_eq!(o.max_decoder_blocks, 256);
        assert_eq!(o.max_skip_blocks, 30);
        assert_eq!(o.repair_generation_mode, LinkerFecRepairGenerationMode::Auto);
        assert_eq!(MIN_SYMBOL_SIZE, 64);
        assert_eq!(MAX_SYMBOL_SIZE, 65525);
        assert_eq!(MAX_SYMBOLS_PER_BLOCK, 256);
        assert!(o.validate().is_ok());
        assert_eq!(o.max_source_symbols_per_encoded_block(), 10);
        assert_eq!(o.max_repair_symbols_per_encoded_block(), 2);
        assert_eq!(o.max_decode_buffer_size(), (1428 + 2) * 10);
        assert_eq!(o.max_encode_buffer_size(), 10 * (2 + 8 + 1428) + 2 * (2 + 8 + 2 + 1428));
        assert_eq!(o.get_repair_symbols_for_source_count(3).unwrap(), 2);
        assert!(o.get_repair_symbols_for_source_count(11).is_err());
        assert!(o.get_repair_symbols_for_source_count(0).is_err());
    }

    #[test]
    fn repair_profile_interpolation() {
        let o = LinkerFecOptions {
            source_symbols_per_block: 10,
            repair_symbols_per_block: 2,
            repair_profile: Some(vec![
                LinkerFecRepairProfilePoint {
                    source_symbols: 2,
                    repair_symbols: 1,
                },
                LinkerFecRepairProfilePoint {
                    source_symbols: 6,
                    repair_symbols: 3,
                },
                LinkerFecRepairProfilePoint {
                    source_symbols: 10,
                    repair_symbols: 5,
                },
            ]),
            ..Default::default()
        };
        assert!(o.validate().is_ok());
        assert_eq!(o.max_source_symbols_per_encoded_block(), 10);
        assert_eq!(o.max_repair_symbols_per_encoded_block(), 5);
        assert_eq!(o.get_repair_symbols_for_source_count(1).unwrap(), 1); // <= 第一个点
        assert_eq!(o.get_repair_symbols_for_source_count(2).unwrap(), 1);
        assert_eq!(o.get_repair_symbols_for_source_count(3).unwrap(), 2); // 1 + ceil(2*1/4)=1.5→2
        assert_eq!(o.get_repair_symbols_for_source_count(4).unwrap(), 2); // 1 + ceil(1.0)=2
        assert_eq!(o.get_repair_symbols_for_source_count(5).unwrap(), 3); // 1 + ceil(1.5)=3
        assert_eq!(o.get_repair_symbols_for_source_count(6).unwrap(), 3);
        assert_eq!(o.get_repair_symbols_for_source_count(7).unwrap(), 4);
        assert_eq!(o.get_repair_symbols_for_source_count(10).unwrap(), 5);
        // 非法档案：不是严格递增 / 终点不是 SourceSymbolsPerBlock
        let bad = LinkerFecOptions {
            repair_profile: Some(vec![LinkerFecRepairProfilePoint {
                source_symbols: 5,
                repair_symbols: 1,
            }]),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn encoded_symbol_frame_roundtrip() {
        let o = LinkerFecOptions::default();
        // 源符号帧：头部 8 + payload
        let src = LinkerFecEncodedSymbol::new(
            0x01020304,
            0,
            1428,
            10,
            2,
            3,
            true,
            &[0xaa, 0xbb, 0xcc],
        )
        .unwrap();
        assert!(!src.is_repair);
        let frame = src.to_array();
        assert_eq!(frame.len(), HEADER_SIZE + 3);
        assert_eq!(frame[0], MAGIC);
        assert_eq!(frame[1], (VERSION << 4) | FINAL_BLOCK_FLAG);
        assert_eq!(&frame[2..6], &[0x04, 0x03, 0x02, 0x01]);
        assert_eq!(frame[6], 10);
        assert_eq!(frame[7], 3);
        assert_eq!(&frame[8..], &[0xaa, 0xbb, 0xcc]);
        let parsed = LinkerFecEncodedSymbol::parse(&frame, &o).unwrap();
        assert_eq!(parsed.block_id, 0x01020304);
        assert_eq!(parsed.symbol_id, 3);
        assert_eq!(parsed.source_symbol_count, 10);
        assert_eq!(parsed.repair_symbol_count, 2);
        assert_eq!(parsed.payload, vec![0xaa, 0xbb, 0xcc]);
        assert!(parsed.is_final_block);
        assert!(!parsed.is_repair);

        // 修复符号帧：头部 8 + lengthSymbol(2) + payload
        let rep = LinkerFecEncodedSymbol::new(7, 0, 1428, 10, 2, 11, false, &[1, 2, 3, 4]).unwrap();
        assert!(rep.is_repair);
        let frame = rep.to_array();
        assert_eq!(frame.len(), HEADER_SIZE + REPAIR_LENGTH_SYMBOL_SIZE + 4);
        assert_eq!(frame[1], (VERSION << 4) | REPAIR_FLAG);
        assert_eq!(frame[7], 11);
        assert_eq!(&frame[8..10], &(4u16).to_le_bytes());
        assert_eq!(&frame[10..], &[1, 2, 3, 4]);
        let parsed = LinkerFecEncodedSymbol::parse(&frame, &o).unwrap();
        assert!(parsed.is_repair);
        assert_eq!(parsed.length_symbol, 4);
        assert_eq!(parsed.payload, vec![1, 2, 3, 4]);
        // symbolId >= source+repair → 解析失败
        let mut bad = frame.clone();
        bad[7] = 12;
        assert!(LinkerFecEncodedSymbol::parse(&bad, &o).is_err());
        // 魔数错 / 版本错 / 过短
        let mut bad2 = frame.clone();
        bad2[0] = 0x53;
        assert!(LinkerFecEncodedSymbol::parse(&bad2, &o).is_err());
        let mut bad3 = frame.clone();
        bad3[1] = (9 << 4) | REPAIR_FLAG;
        assert!(LinkerFecEncodedSymbol::parse(&bad3, &o).is_err());
        assert!(LinkerFecEncodedSymbol::parse(&frame[..HEADER_SIZE], &o).is_err());
    }

    #[test]
    fn encoded_symbol_validations() {
        // symbol id 越界
        assert!(LinkerFecEncodedSymbol::new(0, 0, 1428, 10, 2, 12, false, &[0]).is_err());
        // payload 超过 symbol_size
        let big = vec![0u8; 1429];
        assert!(LinkerFecEncodedSymbol::new(0, 0, 1428, 10, 2, 0, false, &big).is_err());
        // 源数量超过 options（解析时）
        let mut frame = LinkerFecEncodedSymbol::new(0, 0, 1428, 10, 2, 0, false, &[1]).unwrap().to_array();
        frame[6] = 200; // 超过默认 source_symbols_per_block=10
        assert!(LinkerFecEncodedSymbol::parse(&frame, &LinkerFecOptions::default()).is_err());
        // repair flag 与 symbol id 不匹配
        let mut frame2 = LinkerFecEncodedSymbol::new(0, 0, 1428, 10, 2, 0, false, &[1]).unwrap().to_array();
        frame2[1] |= REPAIR_FLAG; // 标成修复但 symbol_id=0（源）
        assert!(LinkerFecEncodedSymbol::parse(&frame2, &LinkerFecOptions::default()).is_err());
    }

    #[test]
    fn configure_value_roundtrip_matches_csharp_semantics() {
        // 序列化形式（C# `TuntapProxy.GetFecProfileInfo(...).ToJson()`）
        let profile = default_repair_profile();
        let json = profile_to_configure_value(&profile);
        assert_eq!(json, "[{\"SourceSymbols\":10,\"RepairSymbols\":4}]");

        // 解析回来：source=10 / repair=4 / symbol_size=1420+8
        let o = options_from_configure_value(&json).unwrap();
        assert_eq!(o.source_symbols_per_block, 10);
        assert_eq!(o.repair_symbols_per_block, 4);
        assert_eq!(o.symbol_size, 1428);
        assert_eq!(o.repair_profile, Some(profile.clone()));
        // 多余字段（C# TuntapFecProfileInfo 的 Disabled）忽略
        let with_extra =
            "[{\"SourceSymbols\":2,\"RepairSymbols\":1,\"Disabled\":true},{\"SourceSymbols\":10,\"RepairSymbols\":4}]";
        let o2 = options_from_configure_value(with_extra).unwrap();
        assert_eq!(
            o2.repair_profile,
            Some(vec![
                LinkerFecRepairProfilePoint { source_symbols: 2, repair_symbols: 1 },
                LinkerFecRepairProfilePoint { source_symbols: 10, repair_symbols: 4 },
            ])
        );
        // 空数组 / 全 0 点 / 非法 JSON / 结尾不在 10（Validate 失败）→ 不启用
        assert!(options_from_configure_value("[]").is_none());
        assert!(options_from_configure_value("[{\"SourceSymbols\":0,\"RepairSymbols\":4}]").is_none());
        assert!(options_from_configure_value("").is_none());
        assert!(options_from_configure_value("\"10,4,1420\"").is_none());
        assert!(options_from_configure_value("[{\"SourceSymbols\":5,\"RepairSymbols\":2}]").is_none());
    }
}
