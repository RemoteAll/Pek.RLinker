//! 对应 C# `linker.fec.Internal.ReceivedSymbol`（池化/Dispose 在 Rust 里是 Vec，无意义）。

use super::{
    LinkerFecEncodedSymbol, LinkerFecOptions, HEADER_SIZE, MAX_REPAIR_SYMBOLS_PER_BLOCK,
    MAX_SOURCE_SYMBOLS_PER_BLOCK, MAX_SYMBOLS_PER_BLOCK, MAX_SYMBOL_SIZE, MIN_REPAIR_SYMBOLS_PER_BLOCK,
    MIN_SOURCE_SYMBOLS_PER_BLOCK, MIN_SYMBOL_SIZE, RECORD_LENGTH_PREFIX_SIZE, REPAIR_LENGTH_SYMBOL_SIZE,
    FINAL_BLOCK_FLAG, REPAIR_FLAG,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedSymbol {
    pub block_id: u64,
    pub block_length: usize,
    pub symbol_size: usize,
    pub source_symbol_count: usize,
    pub repair_symbol_count: usize,
    pub symbol_id: usize,
    pub is_final_block: bool,
    pub length_symbol: u16,
    pub payload: Vec<u8>,
}

impl ReceivedSymbol {
    pub fn is_repair(&self) -> bool {
        self.symbol_id >= self.source_symbol_count
    }

    /// 对应 C# `ReceivedSymbol.ParsePooled(frame, options)`。
    pub fn parse(frame: &[u8], options: &LinkerFecOptions) -> Result<Self, String> {
        options.validate()?;
        LinkerFecEncodedSymbol::try_get_frame_length(frame).map_err(|e| e.to_string())?;
        let block_id = LinkerFecEncodedSymbol::read_block_id(frame) as u64;
        Self::parse_with_block_id(frame, block_id, options)
    }

    /// 对应 C# `ReceivedSymbol.ParsePooled(frame, blockId, options)`。
    pub fn parse_with_block_id(
        frame: &[u8],
        block_id: u64,
        options: &LinkerFecOptions,
    ) -> Result<Self, String> {
        options.validate()?;
        LinkerFecEncodedSymbol::try_get_frame_length(frame).map_err(|e| e.to_string())?;
        let header = &frame[..HEADER_SIZE];
        let payload_length = LinkerFecEncodedSymbol::read_payload_length(frame);
        let payload_offset = LinkerFecEncodedSymbol::get_payload_offset(frame);
        if frame.len() < payload_offset + payload_length {
            return Err("Incomplete FEC frame.".to_string());
        }
        let payload = frame[payload_offset..payload_offset + payload_length].to_vec();
        let length_symbol = LinkerFecEncodedSymbol::read_length_symbol(frame);
        Self::create_symbol(
            block_id,
            header,
            options,
            payload,
            length_symbol,
        )
    }

    /// 对应 C# `ReceivedSymbol.CreatePooledSource`。
    #[allow(clippy::too_many_arguments)]
    pub fn create_source(
        block_id: u64,
        block_length: usize,
        symbol_size: usize,
        source_symbol_count: usize,
        repair_symbol_count: usize,
        symbol_id: usize,
        is_final_block: bool,
        payload: &[u8],
    ) -> Result<Self, String> {
        Self::validate(
            block_length,
            symbol_size,
            source_symbol_count,
            repair_symbol_count,
            symbol_id,
            payload.len(),
        )?;
        if symbol_id >= source_symbol_count && !Self::is_valid_repair_payload_length(payload.len()) {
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
            length_symbol: payload.len() as u16,
            payload: payload.to_vec(),
        })
    }

    fn create_symbol(
        block_id: u64,
        header: &[u8],
        options: &LinkerFecOptions,
        payload: Vec<u8>,
        length_symbol: u16,
    ) -> Result<Self, String> {
        let source_symbol_count = LinkerFecEncodedSymbol::read_source_symbol_count(header);
        if source_symbol_count > options.source_symbols_per_block {
            return Err(format!(
                "Source symbol count {source_symbol_count} exceeds configured limit."
            ));
        }
        let block_length = LinkerFecOptions::decoded_record_capacity(source_symbol_count, options.symbol_size);
        let symbol = Self {
            block_id,
            block_length,
            symbol_size: options.symbol_size,
            source_symbol_count,
            repair_symbol_count: options.get_repair_symbols_for_source_count(source_symbol_count)?,
            symbol_id: LinkerFecEncodedSymbol::read_symbol_id(header),
            is_final_block: (LinkerFecEncodedSymbol::read_flags(header) & FINAL_BLOCK_FLAG) != 0,
            length_symbol,
            payload,
        };
        let validate = Self::validate(
            symbol.block_length,
            symbol.symbol_size,
            symbol.source_symbol_count,
            symbol.repair_symbol_count,
            symbol.symbol_id,
            symbol.payload.len(),
        );
        validate?;
        if ((LinkerFecEncodedSymbol::read_flags(header) & REPAIR_FLAG) != 0) != symbol.is_repair() {
            return Err("Repair flag does not match the symbol id.".to_string());
        }
        Ok(symbol)
    }

    fn validate(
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
        if block_length as i64
            > (source_symbol_count as i64) * ((symbol_size + RECORD_LENGTH_PREFIX_SIZE) as i64)
        {
            return Err("Decoded record list length exceeds source symbol capacity.".to_string());
        }
        if payload_length > symbol_size {
            return Err("Payload cannot exceed symbol size.".to_string());
        }
        Ok(())
    }

    fn is_valid_repair_payload_length(payload_length: usize) -> bool {
        payload_length <= MAX_SYMBOL_SIZE
    }

    /// 修复符号元数据长度（源符号 0，修复符号 2）。
    pub fn repair_metadata_length(&self) -> usize {
        if self.is_repair() {
            REPAIR_LENGTH_SYMBOL_SIZE
        } else {
            0
        }
    }
}
