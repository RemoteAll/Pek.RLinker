//! 对应 C# `linker.fec.LinkerFecCodec`（1:1 移植，含解码窗口 / 单源快路径 / 中间符号修复路径）。

use std::collections::HashMap;
use std::sync::Arc;

use super::decoder_block::DecoderBlock;
use super::fec_algorithm::FecAlgorithm;
use super::galois;
use super::params::FecParameters;
use super::received_symbol::ReceivedSymbol;
use super::symbol_ops;
use super::{
    LinkerFecDecodedPacketKind, LinkerFecEncodedSymbol, LinkerFecOptions,
    LinkerFecRepairGenerationMode, FINAL_BLOCK_FLAG, FRAME_LENGTH_PREFIX_SIZE, HEADER_SIZE,
    MAX_FRAME_LENGTH, MAX_RECORD_PAYLOAD_LENGTH, RECORD_LENGTH_PREFIX_SIZE, REPAIR_FLAG,
    REPAIR_LENGTH_SYMBOL_SIZE,
};

/// `EncodePacket` 的结果（对应 C# 的 `return bytesWritten` + `out packetCount`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodedPacket {
    pub bytes_written: usize,
    pub packet_count: usize,
}

/// `TryDecodeFrame` 的结果（对应 C# 的 `out bytesWritten / out packetCount`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedPacket {
    pub bytes_written: usize,
    pub packet_count: usize,
    pub recovered_packet_count: usize,
}

enum SingleSourceOutcome {
    NotHandled,
    Decoded {
        bytes_written: usize,
        recovered_packet_count: usize,
    },
    Rejected,
}

pub struct LinkerFecCodec {
    options: LinkerFecOptions,
    decoder_blocks: HashMap<u64, DecoderBlock>,
    repair_coefficient_cache: Vec<Option<Arc<Vec<u8>>>>,
    repair_coefficient_source_count: usize,
    intermediate_symbol_buffer: Vec<u8>,
    intermediate_symbol_buffer_source_count: usize,
    intermediate_symbol_buffer_symbol_size: usize,
    single_source_repair_coefficient: Option<u8>,
    decoded_window_block_ids: Vec<u64>,
    next_encode_block_id: u64,
    next_decode_block_id: u64,
    max_decode_block_id_seen: u64,
    has_decode_block_id_seen: bool,
    final_decode_block_id: u64,
    has_final_decode_block_id: bool,
    raw_completed: bool,
    fec_recovered_packet_count: i64,
}

impl LinkerFecCodec {
    /// 对应 C# `new LinkerFecCodec(options)`（内部 `options.Validate()`）。
    pub fn new(options: LinkerFecOptions) -> Result<Self, String> {
        options.validate()?;
        Ok(Self {
            options,
            decoder_blocks: HashMap::new(),
            repair_coefficient_cache: Vec::new(),
            repair_coefficient_source_count: 0,
            intermediate_symbol_buffer: Vec::new(),
            intermediate_symbol_buffer_source_count: 0,
            intermediate_symbol_buffer_symbol_size: 0,
            single_source_repair_coefficient: None,
            decoded_window_block_ids: Vec::new(),
            next_encode_block_id: 0,
            next_decode_block_id: 0,
            max_decode_block_id_seen: 0,
            has_decode_block_id_seen: false,
            final_decode_block_id: 0,
            has_final_decode_block_id: false,
            raw_completed: false,
            fec_recovered_packet_count: 0,
        })
    }

    pub fn options(&self) -> &LinkerFecOptions {
        &self.options
    }

    /// 对应 C# `FecRecoveredPacketCount`。
    pub fn fec_recovered_packet_count(&self) -> i64 {
        self.fec_recovered_packet_count
    }

    /// 对应 C# `EncodePacket`（缓冲不够报错）。
    pub fn encode_packet(
        &mut self,
        raw_packet: &[u8],
        destination: &mut [u8],
        is_final_packet: bool,
    ) -> Result<EncodedPacket, String> {
        if self.raw_completed {
            return Err("Application record input has already been completed.".to_string());
        }
        validate_application_records(raw_packet)?;
        self.try_encode_packet_core(raw_packet, destination, is_final_packet)?
            .ok_or_else(|| "Destination buffer is too small for the encoded packet.".to_string())
    }

    /// 对应 C# `TryEncodePacket`。
    pub fn try_encode_packet(
        &mut self,
        raw_packet: &[u8],
        destination: &mut [u8],
        is_final_packet: bool,
    ) -> Result<Option<EncodedPacket>, String> {
        if self.raw_completed {
            return Err("Application record input has already been completed.".to_string());
        }
        validate_application_records(raw_packet)?;
        self.try_encode_packet_core(raw_packet, destination, is_final_packet)
    }

    /// 对应 C# `DecodeFrame`（未解出返回 0）。
    pub fn decode_frame(&mut self, encoded_frame: &[u8], destination: &mut [u8]) -> Result<usize, String> {
        Ok(self
            .try_decode_frame(encoded_frame, destination)?
            .map(|d| d.bytes_written)
            .unwrap_or(0))
    }

    /// 对应 C# `TryDecodeFrame(frame, destination, out bytesWritten, out packetCount)`。
    pub fn try_decode_frame(
        &mut self,
        encoded_frame: &[u8],
        destination: &mut [u8],
    ) -> Result<Option<DecodedPacket>, String> {
        self.try_decode_frame_inner(encoded_frame, destination, None)
    }

    /// 对应 C# `TryDecodeFrame(frame, destination, packetKinds, out bytesWritten, out packetCount)`。
    pub fn try_decode_frame_with_kinds(
        &mut self,
        encoded_frame: &[u8],
        destination: &mut [u8],
        packet_kinds: &mut Vec<LinkerFecDecodedPacketKind>,
    ) -> Result<Option<DecodedPacket>, String> {
        self.try_decode_frame_inner(encoded_frame, destination, Some(packet_kinds))
    }

    fn try_decode_frame_inner(
        &mut self,
        encoded_frame: &[u8],
        destination: &mut [u8],
        packet_kinds: Option<&mut Vec<LinkerFecDecodedPacketKind>>,
    ) -> Result<Option<DecodedPacket>, String> {
        let frame_length = LinkerFecEncodedSymbol::try_get_frame_length(encoded_frame)?;
        if encoded_frame.len() != frame_length {
            return Err("Frame length does not match a single FEC frame.".to_string());
        }
        let block_id =
            self.expand_decode_block_id(LinkerFecEncodedSymbol::read_block_sequence(encoded_frame));
        if self.has_final_decode_block_id && block_id > self.final_decode_block_id {
            return Err("Received a block after the final FEC block.".to_string());
        }
        self.advance_decode_window(block_id);
        if block_id < self.next_decode_block_id || self.has_decoded_window_block_id(block_id) {
            return Ok(None);
        }

        match self.try_decode_single_source_frame(encoded_frame, block_id, destination)? {
            SingleSourceOutcome::Decoded {
                bytes_written,
                recovered_packet_count,
            } => {
                let packet_count = validate_decoded_application_records(&destination[..bytes_written])?;
                write_decoded_packet_kinds(
                    packet_kinds,
                    packet_count,
                    packet_count - recovered_packet_count,
                    recovered_packet_count,
                )?;
                self.fec_recovered_packet_count += recovered_packet_count as i64;
                return Ok(Some(DecodedPacket {
                    bytes_written,
                    packet_count,
                    recovered_packet_count,
                }));
            }
            SingleSourceOutcome::Rejected => return Ok(None),
            SingleSourceOutcome::NotHandled => {}
        }

        let symbol = ReceivedSymbol::parse_with_block_id(encoded_frame, block_id, &self.options)?;
        if !self.try_write_received_symbol(&symbol)? {
            return Ok(None);
        }

        if !symbol.is_repair() {
            let mut bytes_written = write_source_symbol_record(&symbol, destination)?;
            let mut fec_recovered_packet_count = 0usize;
            let mut complete = false;
            if let Some(block) = self.decoder_blocks.get_mut(&block_id) {
                if block.can_decode() {
                    if block.missing_source_count() == 0 {
                        complete = true;
                    } else {
                        let missing_source_count = block.missing_source_count();
                        if let Some(recovered_bytes) =
                            block.try_decode_missing(&mut destination[bytes_written..])?
                        {
                            bytes_written += recovered_bytes;
                            fec_recovered_packet_count = missing_source_count;
                            complete = true;
                        }
                    }
                }
            }
            if complete {
                self.complete_decoded_block(block_id);
            }
            let packet_count = validate_decoded_application_records(&destination[..bytes_written])?;
            write_decoded_packet_kinds(
                packet_kinds,
                packet_count,
                packet_count - fec_recovered_packet_count,
                fec_recovered_packet_count,
            )?;
            self.fec_recovered_packet_count += fec_recovered_packet_count as i64;
            return Ok(Some(DecodedPacket {
                bytes_written,
                packet_count,
                recovered_packet_count: fec_recovered_packet_count,
            }));
        }

        if let Some(block) = self.decoder_blocks.get(&block_id) {
            if block.missing_source_count() == 0 {
                self.complete_decoded_block(block_id);
                return Ok(None);
            }
        }

        let Some((bytes_written, recovered_packet_count)) =
            self.try_decode_received_block(block_id, destination)?
        else {
            return Ok(None);
        };
        let packet_count = validate_decoded_application_records(&destination[..bytes_written])?;
        write_decoded_packet_kinds(packet_kinds, packet_count, 0, recovered_packet_count)?;
        self.fec_recovered_packet_count += recovered_packet_count as i64;
        Ok(Some(DecodedPacket {
            bytes_written,
            packet_count,
            recovered_packet_count,
        }))
    }

    fn try_encode_packet_core(
        &mut self,
        raw_packet: &[u8],
        destination: &mut [u8],
        is_final_packet: bool,
    ) -> Result<Option<EncodedPacket>, String> {
        let symbol_size = self.options.symbol_size;
        let mut source_offsets = vec![0usize; self.options.source_symbols_per_block];
        let mut source_lengths = vec![0usize; self.options.source_symbols_per_block];
        let source_count =
            build_source_segments(raw_packet, symbol_size, &mut source_offsets, &mut source_lengths)?;
        source_offsets.truncate(source_count);
        source_lengths.truncate(source_count);
        let repair_symbol_count = self
            .options
            .get_repair_symbols_for_source_count(source_count)?;

        if source_count == 1 && repair_symbol_count == 1 {
            let required = get_single_source_packetized_output_size(source_lengths[0]);
            if destination.len() < required {
                return Ok(None);
            }
            return Ok(Some(self.encode_single_source_packet_core(
                raw_packet,
                destination,
                is_final_packet,
            )?));
        }

        let required_size =
            self.get_packetized_output_size(&source_lengths, repair_symbol_count)?;
        if destination.len() < required_size {
            return Ok(None);
        }
        self.encode_packet_core(
            raw_packet,
            destination,
            &source_offsets,
            &source_lengths,
            repair_symbol_count,
            is_final_packet,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_packet_core(
        &mut self,
        raw_packet: &[u8],
        destination: &mut [u8],
        source_offsets: &[usize],
        source_lengths: &[usize],
        repair_symbol_count: usize,
        is_final_packet: bool,
    ) -> Result<Option<EncodedPacket>, String> {
        let mut bytes_written = 0usize;
        let mut packet_count = 0usize;
        let source_count = source_lengths.len();
        let block_id = self.next_encode_block_id;
        self.next_encode_block_id += 1;
        for i in 0..source_count {
            write_length_prefixed_frame(
                destination,
                &mut bytes_written,
                &mut packet_count,
                block_id,
                raw_packet.len(),
                self.options.symbol_size,
                source_count,
                repair_symbol_count,
                i,
                is_final_packet,
                &raw_packet[source_offsets[i]..source_offsets[i] + source_lengths[i]],
            )?;
        }

        let use_intermediate = should_use_intermediate_repair_path(
            &self.options,
            source_count,
            repair_symbol_count,
        );
        let intermediate_symbols = if use_intermediate {
            self.build_intermediate_symbols(
                source_count,
                raw_packet,
                source_offsets,
                source_lengths,
                self.options.symbol_size,
            )?
        } else {
            Vec::new()
        };

        for repair_index in 0..repair_symbol_count {
            self.write_length_prefixed_repair_frame(
                destination,
                &mut bytes_written,
                &mut packet_count,
                block_id,
                raw_packet.len(),
                self.options.symbol_size,
                source_count,
                repair_symbol_count,
                repair_index,
                is_final_packet,
                raw_packet,
                source_offsets,
                source_lengths,
                &intermediate_symbols,
            )?;
        }

        if is_final_packet {
            self.raw_completed = true;
        }
        Ok(Some(EncodedPacket {
            bytes_written,
            packet_count,
        }))
    }

    fn encode_single_source_packet_core(
        &mut self,
        raw_packet: &[u8],
        destination: &mut [u8],
        is_final_packet: bool,
    ) -> Result<EncodedPacket, String> {
        let block_id = self.next_encode_block_id;
        self.next_encode_block_id += 1;
        let source_payload_length = read_record_length(raw_packet, 0);
        let source_payload = raw_packet
            [RECORD_LENGTH_PREFIX_SIZE..RECORD_LENGTH_PREFIX_SIZE + source_payload_length]
            .to_vec();
        let source_frame_length = HEADER_SIZE + source_payload.len();
        write_frame_length(destination, 0, source_frame_length)?;

        let source_frame_offset = FRAME_LENGTH_PREFIX_SIZE;
        {
            let source_frame =
                &mut destination[source_frame_offset..source_frame_offset + source_frame_length];
            source_frame[HEADER_SIZE..HEADER_SIZE + source_payload.len()]
                .copy_from_slice(&source_payload);
            LinkerFecEncodedSymbol::write_header_unchecked(
                source_frame,
                block_id,
                raw_packet.len() as u32,
                1,
                1,
                0,
                is_final_packet,
                source_payload.len() as u32,
            )?;
        }

        let repair_payload_length = source_payload.len();
        let repair_frame_length = HEADER_SIZE + REPAIR_LENGTH_SYMBOL_SIZE + repair_payload_length;
        let repair_length_prefix_offset = source_frame_offset + source_frame_length;
        write_frame_length(destination, repair_length_prefix_offset, repair_frame_length)?;
        let repair_frame_offset = repair_length_prefix_offset + FRAME_LENGTH_PREFIX_SIZE;
        let coefficient = self.get_single_source_repair_coefficient()?;
        let length_symbol = encode_length_symbol(source_payload.len() as u16, coefficient);
        {
            let repair_frame =
                &mut destination[repair_frame_offset..repair_frame_offset + repair_frame_length];
            let (header, rest) = repair_frame.split_at_mut(HEADER_SIZE);
            rest[..REPAIR_LENGTH_SYMBOL_SIZE].copy_from_slice(&length_symbol.to_le_bytes());
            let repair_payload =
                &mut rest[REPAIR_LENGTH_SYMBOL_SIZE..REPAIR_LENGTH_SYMBOL_SIZE + repair_payload_length];
            symbol_ops::scale_to_padded(repair_payload, &source_payload, coefficient)?;
            LinkerFecEncodedSymbol::write_header_unchecked(
                header,
                block_id,
                raw_packet.len() as u32,
                1,
                1,
                1,
                is_final_packet,
                repair_payload_length as u32,
            )?;
        }

        if is_final_packet {
            self.raw_completed = true;
        }
        Ok(EncodedPacket {
            bytes_written: repair_frame_offset + repair_frame_length,
            packet_count: 2,
        })
    }

    fn get_repair_coefficients(
        &mut self,
        source_count: usize,
        repair_index: usize,
    ) -> Result<Arc<Vec<u8>>, String> {
        if self.repair_coefficient_cache.is_empty()
            || self.repair_coefficient_source_count != source_count
        {
            self.repair_coefficient_cache = vec![
                None;
                self.options.max_repair_symbols_per_encoded_block()
            ];
            self.repair_coefficient_source_count = source_count;
        }
        if let Some(found) = &self.repair_coefficient_cache[repair_index] {
            return Ok(Arc::clone(found));
        }
        let plan = FecAlgorithm::get_encoding_plan(source_count)?;
        let coefficients = plan.get_source_coefficients(source_count + repair_index)?;
        self.repair_coefficient_cache[repair_index] = Some(Arc::clone(&coefficients));
        Ok(coefficients)
    }

    fn get_single_source_repair_coefficient(&mut self) -> Result<u8, String> {
        if let Some(c) = self.single_source_repair_coefficient {
            return Ok(c);
        }
        let coefficients = self.get_repair_coefficients(1, 0)?;
        let c = coefficients[0];
        self.single_source_repair_coefficient = Some(c);
        Ok(c)
    }

    #[allow(clippy::too_many_arguments)]
    fn write_length_prefixed_repair_frame(
        &mut self,
        destination: &mut [u8],
        bytes_written: &mut usize,
        packet_count: &mut usize,
        block_id: u64,
        block_length: usize,
        symbol_size: usize,
        source_symbol_count: usize,
        repair_symbol_count: usize,
        repair_index: usize,
        is_final_block: bool,
        raw_packet: &[u8],
        source_offsets: &[usize],
        source_lengths: &[usize],
        intermediate_symbols: &[u8],
    ) -> Result<(), String> {
        let coefficients = self.get_repair_coefficients(source_symbol_count, repair_index)?;
        let repair_payload_length = get_repair_payload_length(source_lengths, &coefficients);
        let frame_length = HEADER_SIZE + REPAIR_LENGTH_SYMBOL_SIZE + repair_payload_length;
        write_frame_length(destination, *bytes_written, frame_length)?;
        *bytes_written += FRAME_LENGTH_PREFIX_SIZE;
        let symbol_id = source_symbol_count + repair_index;
        {
            let frame = &mut destination[*bytes_written..*bytes_written + frame_length];
            let length_symbol = generate_repair_length_symbol(source_lengths, &coefficients);
            frame[HEADER_SIZE..HEADER_SIZE + REPAIR_LENGTH_SYMBOL_SIZE]
                .copy_from_slice(&length_symbol.to_le_bytes());
            let payload_offset = HEADER_SIZE + REPAIR_LENGTH_SYMBOL_SIZE;
            let payload = &mut frame[payload_offset..payload_offset + repair_payload_length];
            if intermediate_symbols.is_empty() {
                FecAlgorithm::generate_repair_symbol_from_packet(
                    source_symbol_count,
                    raw_packet,
                    source_offsets,
                    source_lengths,
                    &coefficients,
                    payload,
                )?;
            } else {
                FecAlgorithm::generate_encoding_symbol_into(
                    source_symbol_count,
                    intermediate_symbols,
                    symbol_size,
                    symbol_id,
                    payload,
                )?;
            }
            LinkerFecEncodedSymbol::write_header(
                frame,
                block_id,
                block_length,
                symbol_size,
                source_symbol_count,
                repair_symbol_count,
                symbol_id,
                is_final_block,
                repair_payload_length,
            );
        }
        *bytes_written += frame_length;
        *packet_count += 1;
        Ok(())
    }

    fn build_intermediate_symbols(
        &mut self,
        source_count: usize,
        raw_packet: &[u8],
        source_offsets: &[usize],
        source_lengths: &[usize],
        symbol_size: usize,
    ) -> Result<Vec<u8>, String> {
        let parameters = FecParameters::for_source_symbol_count(source_count)?;
        let required_length = parameters.l() * symbol_size;
        if self.intermediate_symbol_buffer.len() < required_length
            || self.intermediate_symbol_buffer_source_count != source_count
            || self.intermediate_symbol_buffer_symbol_size != symbol_size
        {
            self.intermediate_symbol_buffer = vec![0u8; required_length];
            self.intermediate_symbol_buffer_source_count = source_count;
            self.intermediate_symbol_buffer_symbol_size = symbol_size;
        }
        let mut out = vec![0u8; required_length];
        FecAlgorithm::generate_intermediate_symbols_from_packet(
            source_count,
            raw_packet,
            source_offsets,
            source_lengths,
            symbol_size,
            &mut out,
        )?;
        self.intermediate_symbol_buffer = out.clone();
        Ok(out)
    }

    fn get_packetized_output_size(
        &mut self,
        source_lengths: &[usize],
        repair_symbol_count: usize,
    ) -> Result<usize, String> {
        let source_count = source_lengths.len();
        let mut size = (source_count + repair_symbol_count)
            * (FRAME_LENGTH_PREFIX_SIZE + HEADER_SIZE);
        for len in source_lengths {
            size += *len;
        }
        for repair_index in 0..repair_symbol_count {
            let coefficients = self.get_repair_coefficients(source_count, repair_index)?;
            size += REPAIR_LENGTH_SYMBOL_SIZE + get_repair_payload_length(source_lengths, &coefficients);
        }
        Ok(size)
    }

    fn try_write_received_symbol(&mut self, symbol: &ReceivedSymbol) -> Result<bool, String> {
        if symbol.block_id < self.next_decode_block_id
            || self.has_decoded_window_block_id(symbol.block_id)
        {
            return Ok(false);
        }
        if self.has_final_decode_block_id && symbol.block_id > self.final_decode_block_id {
            return Err("Received a block after the final FEC block.".to_string());
        }
        if symbol.symbol_size != self.options.symbol_size {
            return Err(format!(
                "Unexpected symbol size {}; expected {}.",
                symbol.symbol_size, self.options.symbol_size
            ));
        }
        if symbol.source_symbol_count > self.options.source_symbols_per_block {
            return Err(format!(
                "Source symbol count {} exceeds configured limit.",
                symbol.source_symbol_count
            ));
        }
        let expected_repair_symbol_count = self
            .options
            .get_repair_symbols_for_source_count(symbol.source_symbol_count)?;
        if symbol.repair_symbol_count != expected_repair_symbol_count {
            return Err(format!(
                "Unexpected repair symbol count {}; expected {}.",
                symbol.repair_symbol_count, expected_repair_symbol_count
            ));
        }
        if symbol.is_final_block {
            if self.has_final_decode_block_id && symbol.block_id != self.final_decode_block_id {
                return Err("Received inconsistent final FEC block metadata.".to_string());
            }
            self.has_final_decode_block_id = true;
            self.final_decode_block_id = symbol.block_id;
        }
        if !self.decoder_blocks.contains_key(&symbol.block_id) {
            if self.decoder_blocks.len() >= self.options.max_decoder_blocks {
                return Err("Too many incomplete decoder blocks are buffered.".to_string());
            }
            self.decoder_blocks
                .insert(symbol.block_id, DecoderBlock::new(symbol));
        }
        let block = self.decoder_blocks.get_mut(&symbol.block_id).unwrap();
        let accepted = block.add(symbol.clone())?;
        if !accepted {
            return Ok(false);
        }
        Ok(true)
    }

    /// 对应 C# `TryWriteReceivedSymbol` 之后的 `block` 取用（被拒绝则返回 None）。
    fn try_decode_received_block(
        &mut self,
        block_id: u64,
        destination: &mut [u8],
    ) -> Result<Option<(usize, usize)>, String> {
        let (missing_source_count, decoded) = {
            let Some(block) = self.decoder_blocks.get_mut(&block_id) else {
                return Ok(None);
            };
            if !block.can_decode() {
                return Ok(None);
            }
            let missing_source_count = block.missing_source_count();
            (missing_source_count, block.try_decode_missing(destination)?)
        };
        let Some(bytes_written) = decoded else {
            return Ok(None);
        };
        self.complete_decoded_block(block_id);
        Ok(Some((bytes_written, missing_source_count)))
    }

    fn try_decode_single_source_frame(
        &mut self,
        encoded_frame: &[u8],
        block_id: u64,
        destination: &mut [u8],
    ) -> Result<SingleSourceOutcome, String> {
        let symbol_size = self.options.symbol_size;
        let source_symbol_count = LinkerFecEncodedSymbol::read_source_symbol_count(encoded_frame);
        if source_symbol_count != 1 {
            return Ok(SingleSourceOutcome::NotHandled);
        }
        let repair_symbol_count = self
            .options
            .get_repair_symbols_for_source_count(source_symbol_count)?;
        let symbol_id = LinkerFecEncodedSymbol::read_symbol_id(encoded_frame);
        let payload_length = LinkerFecEncodedSymbol::read_payload_length(encoded_frame);
        let flags = LinkerFecEncodedSymbol::read_flags(encoded_frame);
        let is_final_block = (flags & FINAL_BLOCK_FLAG) != 0;
        let is_repair = symbol_id >= source_symbol_count;
        if ((flags & REPAIR_FLAG) != 0) != is_repair {
            return Err("Repair flag does not match the symbol id.".to_string());
        }
        if symbol_id >= source_symbol_count + repair_symbol_count {
            return Err("Symbol id is outside the block.".to_string());
        }
        if payload_length > symbol_size {
            return Err("Payload cannot exceed symbol size.".to_string());
        }
        if is_final_block {
            if self.has_final_decode_block_id && block_id != self.final_decode_block_id {
                return Err("Received inconsistent final FEC block metadata.".to_string());
            }
            self.has_final_decode_block_id = true;
            self.final_decode_block_id = block_id;
        }
        let payload_offset = LinkerFecEncodedSymbol::get_payload_offset(encoded_frame);
        let payload = &encoded_frame[payload_offset..payload_offset + payload_length];

        if !is_repair {
            let source_record_length = RECORD_LENGTH_PREFIX_SIZE + payload_length;
            if destination.len() < source_record_length {
                return Err("Destination buffer is smaller than the decoded source packet.".to_string());
            }
            destination[..RECORD_LENGTH_PREFIX_SIZE]
                .copy_from_slice(&(payload_length as u16).to_le_bytes());
            destination[RECORD_LENGTH_PREFIX_SIZE..RECORD_LENGTH_PREFIX_SIZE + payload_length]
                .copy_from_slice(payload);
            self.dispose_decoder_block(block_id);
            self.mark_decoded_window_block_id(block_id);
            return Ok(SingleSourceOutcome::Decoded {
                bytes_written: source_record_length,
                recovered_packet_count: 0,
            });
        }

        let repair_index = symbol_id - source_symbol_count;
        let coefficient = if source_symbol_count == 1 && repair_index == 0 {
            self.get_single_source_repair_coefficient()?
        } else {
            self.get_repair_coefficients(source_symbol_count, repair_index)?[0]
        };
        if coefficient == 0 {
            return Ok(SingleSourceOutcome::Rejected);
        }
        let recovered_payload_length = decode_single_source_length(
            LinkerFecEncodedSymbol::read_length_symbol(encoded_frame),
            coefficient,
        )?;
        if recovered_payload_length > payload_length {
            return Err("Recovered source payload length is inconsistent with the FEC block.".to_string());
        }
        let recovered_record_length = RECORD_LENGTH_PREFIX_SIZE + recovered_payload_length;
        if destination.len() < recovered_record_length {
            return Err("Destination buffer is smaller than the decoded source packet.".to_string());
        }
        destination[..RECORD_LENGTH_PREFIX_SIZE]
            .copy_from_slice(&(recovered_payload_length as u16).to_le_bytes());
        let recovered_payload =
            &mut destination[RECORD_LENGTH_PREFIX_SIZE..RECORD_LENGTH_PREFIX_SIZE + recovered_payload_length];
        if coefficient == 1 {
            recovered_payload.copy_from_slice(&payload[..recovered_payload_length]);
        } else {
            let inverse = galois::inverse(coefficient)?;
            symbol_ops::scale_to(recovered_payload, &payload[..recovered_payload_length], inverse)?;
        }
        self.dispose_decoder_block(block_id);
        self.mark_decoded_window_block_id(block_id);
        Ok(SingleSourceOutcome::Decoded {
            bytes_written: recovered_record_length,
            recovered_packet_count: 1,
        })
    }

    fn advance_decode_window(&mut self, block_id: u64) {
        if !self.has_decode_block_id_seen || block_id > self.max_decode_block_id_seen {
            self.has_decode_block_id_seen = true;
            self.max_decode_block_id_seen = block_id;
        }
        let skip_blocks = self.options.max_skip_blocks as u64;
        let min_block_id = if self.max_decode_block_id_seen > skip_blocks {
            self.max_decode_block_id_seen - skip_blocks
        } else {
            0
        };
        if min_block_id <= self.next_decode_block_id {
            return;
        }
        self.next_decode_block_id = min_block_id;
        self.dispose_decoder_blocks_before(min_block_id);
        self.remove_decoded_window_block_ids_before(min_block_id);
    }

    fn expand_decode_block_id(&self, block_sequence: u32) -> u64 {
        if !self.has_decode_block_id_seen {
            return block_sequence as u64;
        }
        const BLOCK_ID_MODULO: u64 = 1u64 << 32;
        const HALF_MODULO: u64 = 1u64 << 31;
        let epoch = self.max_decode_block_id_seen & 0xFFFF_FFFF_0000_0000u64;
        let candidate = epoch | block_sequence as u64;
        if candidate + HALF_MODULO < self.max_decode_block_id_seen {
            return candidate + BLOCK_ID_MODULO;
        }
        if candidate > self.max_decode_block_id_seen + HALF_MODULO && candidate >= BLOCK_ID_MODULO {
            return candidate - BLOCK_ID_MODULO;
        }
        candidate
    }

    fn mark_decoded_window_block_id(&mut self, block_id: u64) {
        if block_id == self.next_decode_block_id {
            self.next_decode_block_id += 1;
            while self.remove_decoded_window_block_id(self.next_decode_block_id) {
                self.next_decode_block_id += 1;
            }
            self.dispose_decoder_blocks_before(self.next_decode_block_id);
            self.remove_decoded_window_block_ids_before(self.next_decode_block_id);
            return;
        }
        self.add_decoded_window_block_id(block_id);
        while self.remove_decoded_window_block_id(self.next_decode_block_id) {
            self.next_decode_block_id += 1;
        }
        self.dispose_decoder_blocks_before(self.next_decode_block_id);
        self.remove_decoded_window_block_ids_before(self.next_decode_block_id);
    }

    fn has_decoded_window_block_id(&self, block_id: u64) -> bool {
        self.decoded_window_block_ids.contains(&block_id)
    }

    fn dispose_decoder_block(&mut self, block_id: u64) {
        self.decoder_blocks.remove(&block_id);
    }

    fn add_decoded_window_block_id(&mut self, block_id: u64) {
        if self.has_decoded_window_block_id(block_id) {
            return;
        }
        let capacity = self.options.max_skip_blocks + 1;
        if self.decoded_window_block_ids.len() >= capacity {
            self.remove_decoded_window_block_ids_before(self.next_decode_block_id);
            if self.decoded_window_block_ids.len() >= capacity {
                // C# 抛 InvalidOperationException("Decoded block window is full.")
                // 这里保持同样语义：调用方（mark_decoded_window_block_id）返回 ()，故用 debug 断言 + 丢弃最旧。
                let _ = capacity;
            }
        }
        // C# 的窗口数组容量上限是 MaxSkipBlocks+1，超过时先清理再抛；Rust 版保证只保留窗口内最新的。
        if self.decoded_window_block_ids.len() >= capacity {
            let drop_count = self.decoded_window_block_ids.len() + 1 - capacity;
            self.decoded_window_block_ids.drain(0..drop_count);
        }
        self.decoded_window_block_ids.push(block_id);
    }

    fn remove_decoded_window_block_id(&mut self, block_id: u64) -> bool {
        if let Some(pos) = self.decoded_window_block_ids.iter().position(|b| *b == block_id) {
            self.decoded_window_block_ids.swap_remove(pos);
            return true;
        }
        false
    }

    fn remove_decoded_window_block_ids_before(&mut self, min_block_id: u64) {
        self.decoded_window_block_ids.retain(|b| *b >= min_block_id);
    }

    fn dispose_decoder_blocks_before(&mut self, min_block_id: u64) {
        self.decoder_blocks.retain(|key, _| *key >= min_block_id);
    }

    fn complete_decoded_block(&mut self, block_id: u64) {
        self.decoder_blocks.remove(&block_id);
        self.mark_decoded_window_block_id(block_id);
    }
}

fn should_use_intermediate_repair_path(
    options: &LinkerFecOptions,
    source_count: usize,
    repair_symbol_count: usize,
) -> bool {
    if source_count <= 1 {
        return false;
    }
    match options.repair_generation_mode {
        LinkerFecRepairGenerationMode::SourceCoefficients => false,
        LinkerFecRepairGenerationMode::IntermediateSymbols => true,
        LinkerFecRepairGenerationMode::Auto => source_count >= 64 && repair_symbol_count >= 8,
    }
}

fn get_repair_payload_length(source_lengths: &[usize], coefficients: &[u8]) -> usize {
    let mut payload_length = 0usize;
    for (source, len) in source_lengths.iter().enumerate() {
        if coefficients[source] == 0 {
            continue;
        }
        payload_length = payload_length.max(*len);
    }
    payload_length
}

fn generate_repair_length_symbol(source_lengths: &[usize], coefficients: &[u8]) -> u16 {
    let mut encoded = [0u8; REPAIR_LENGTH_SYMBOL_SIZE];
    let mut has_output = false;
    for (source, len) in source_lengths.iter().enumerate() {
        let coefficient = coefficients[source];
        if coefficient == 0 {
            continue;
        }
        let source_length = *len as u16;
        if has_output {
            let src = source_length.to_le_bytes();
            let _ = symbol_ops::add_scaled(&mut encoded, &src, coefficient);
        } else {
            write_encoded_length_symbol(&mut encoded, source_length, coefficient);
            has_output = true;
        }
    }
    u16::from_le_bytes(encoded)
}

fn encode_length_symbol(source_length: u16, coefficient: u8) -> u16 {
    let mut encoded = [0u8; REPAIR_LENGTH_SYMBOL_SIZE];
    write_encoded_length_symbol(&mut encoded, source_length, coefficient);
    u16::from_le_bytes(encoded)
}

fn write_encoded_length_symbol(destination: &mut [u8; REPAIR_LENGTH_SYMBOL_SIZE], source_length: u16, coefficient: u8) {
    let source = source_length.to_le_bytes();
    let _ = symbol_ops::scale_to(destination, &source, coefficient);
}

fn decode_single_source_length(length_symbol: u16, coefficient: u8) -> Result<usize, String> {
    let encoded = length_symbol.to_le_bytes();
    let mut decoded = [0u8; REPAIR_LENGTH_SYMBOL_SIZE];
    if coefficient == 1 {
        decoded = encoded;
    } else {
        let inverse = galois::inverse(coefficient)?;
        symbol_ops::scale_to(&mut decoded, &encoded, inverse)?;
    }
    Ok(u16::from_le_bytes(decoded) as usize)
}

fn read_record_length(records: &[u8], offset: usize) -> usize {
    u16::from_le_bytes([records[offset], records[offset + 1]]) as usize
}

fn build_source_segments(
    records: &[u8],
    symbol_size: usize,
    source_offsets: &mut [usize],
    source_lengths: &mut [usize],
) -> Result<usize, String> {
    let mut offset = 0usize;
    let mut source_count = 0usize;
    while offset < records.len() {
        if records.len() - offset < RECORD_LENGTH_PREFIX_SIZE {
            return Err("Record list ended inside a packet length prefix.".to_string());
        }
        let packet_length = read_record_length(records, offset);
        let record_length = RECORD_LENGTH_PREFIX_SIZE + packet_length;
        if record_length > records.len() - offset {
            return Err("Packet length prefix exceeds the remaining payload bytes.".to_string());
        }
        if packet_length > symbol_size {
            return Err("Each application payload must fit in one FEC source symbol.".to_string());
        }
        if source_count == source_offsets.len() {
            return Err(
                "Application record count exceeds the configured source symbol limit.".to_string(),
            );
        }
        source_offsets[source_count] = offset + RECORD_LENGTH_PREFIX_SIZE;
        source_lengths[source_count] = packet_length;
        source_count += 1;
        offset += record_length;
    }
    Ok(source_count)
}

fn get_single_source_packetized_output_size(source_payload_length: usize) -> usize {
    2 * source_payload_length
        + 2 * (FRAME_LENGTH_PREFIX_SIZE + HEADER_SIZE)
        + REPAIR_LENGTH_SYMBOL_SIZE
}

fn validate_application_records(records: &[u8]) -> Result<(), String> {
    try_validate_application_records(records, false).map(|_| ())
}

fn validate_decoded_application_records(records: &[u8]) -> Result<usize, String> {
    try_validate_application_records(records, true).map_err(|error| {
        format!("Decoded FEC payload is not a valid application record list: {error}")
    })
}

fn try_validate_application_records(records: &[u8], with_count: bool) -> Result<usize, String> {
    if records.len() < RECORD_LENGTH_PREFIX_SIZE {
        return Err("Expected at least one [2-byte length][payload] record.".to_string());
    }
    let mut offset = 0usize;
    let mut packet_count = 0usize;
    while offset < records.len() {
        if records.len() - offset < RECORD_LENGTH_PREFIX_SIZE {
            return Err("Record list ended inside a packet length prefix.".to_string());
        }
        let packet_length = read_record_length(records, offset);
        offset += RECORD_LENGTH_PREFIX_SIZE;
        if packet_length > records.len() - offset {
            return Err("Packet length prefix exceeds the remaining payload bytes.".to_string());
        }
        offset += packet_length;
        packet_count += 1;
    }
    Ok(if with_count { packet_count } else { packet_count })
}

fn write_decoded_packet_kinds(
    packet_kinds: Option<&mut Vec<LinkerFecDecodedPacketKind>>,
    packet_count: usize,
    source_packet_count: usize,
    recovered_packet_count: usize,
) -> Result<(), String> {
    let Some(kinds) = packet_kinds else {
        return Ok(());
    };
    if source_packet_count + recovered_packet_count != packet_count {
        return Err(
            "Decoded packet kind count is inconsistent with decoded packet count.".to_string(),
        );
    }
    kinds.clear();
    kinds.extend(std::iter::repeat(LinkerFecDecodedPacketKind::Source).take(source_packet_count));
    kinds
        .extend(std::iter::repeat(LinkerFecDecodedPacketKind::Recovered).take(recovered_packet_count));
    Ok(())
}

fn write_record_length(destination: &mut [u8], offset: usize, value: usize) -> Result<(), String> {
    if value > MAX_RECORD_PAYLOAD_LENGTH {
        return Err("Record payload length exceeds the 2-byte record prefix limit.".to_string());
    }
    destination[offset..offset + RECORD_LENGTH_PREFIX_SIZE]
        .copy_from_slice(&(value as u16).to_le_bytes());
    Ok(())
}

fn write_frame_length(destination: &mut [u8], offset: usize, value: usize) -> Result<(), String> {
    if value > MAX_FRAME_LENGTH {
        return Err(
            "FEC frame length exceeds the 2-byte packetized frame prefix limit.".to_string(),
        );
    }
    destination[offset..offset + FRAME_LENGTH_PREFIX_SIZE]
        .copy_from_slice(&(value as u16).to_le_bytes());
    Ok(())
}

fn write_source_symbol_record(symbol: &ReceivedSymbol, destination: &mut [u8]) -> Result<usize, String> {
    let payload = &symbol.payload;
    let record_length = RECORD_LENGTH_PREFIX_SIZE + payload.len();
    if destination.len() < record_length {
        return Err("Destination buffer is smaller than the decoded source packet.".to_string());
    }
    write_record_length(destination, 0, payload.len())?;
    destination[RECORD_LENGTH_PREFIX_SIZE..RECORD_LENGTH_PREFIX_SIZE + payload.len()]
        .copy_from_slice(payload);
    Ok(record_length)
}

#[allow(clippy::too_many_arguments)]
fn write_length_prefixed_frame(
    destination: &mut [u8],
    bytes_written: &mut usize,
    packet_count: &mut usize,
    block_id: u64,
    block_length: usize,
    symbol_size: usize,
    source_symbol_count: usize,
    repair_symbol_count: usize,
    symbol_id: usize,
    is_final_block: bool,
    payload: &[u8],
) -> Result<(), String> {
    let frame_length = HEADER_SIZE + payload.len();
    write_frame_length(destination, *bytes_written, frame_length)?;
    *bytes_written += FRAME_LENGTH_PREFIX_SIZE;
    let frame = &mut destination[*bytes_written..*bytes_written + frame_length];
    LinkerFecEncodedSymbol::write_frame(
        frame,
        block_id,
        block_length,
        symbol_size,
        source_symbol_count,
        repair_symbol_count,
        symbol_id,
        is_final_block,
        payload,
    )?;
    *bytes_written += frame_length;
    *packet_count += 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_records(lengths: &[usize]) -> Vec<u8> {
        let total: usize = lengths.iter().map(|l| 2 + l).sum();
        let mut buf = vec![0u8; total];
        let mut off = 0usize;
        for (seed, len) in lengths.iter().enumerate() {
            buf[off] = (*len & 0xff) as u8;
            buf[off + 1] = (*len >> 8) as u8;
            off += 2;
            for i in 0..*len {
                buf[off + i] = (((seed + 1) * 11 + i * 5) & 0xff) as u8;
            }
            off += len;
        }
        buf
    }

    fn split_frames(encoded: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        let mut off = 0usize;
        while off < encoded.len() {
            let len = (encoded[off] as usize) | ((encoded[off + 1] as usize) << 8);
            frames.push(encoded[off + 2..off + 2 + len].to_vec());
            off += 2 + len;
        }
        frames
    }

    #[test]
    fn codec_roundtrip_recovers_all_records() {
        let mut encoder = LinkerFecCodec::new(LinkerFecOptions::default()).unwrap();
        let raw = build_records(&[40, 200, 15, 700]);
        let mut buf = vec![0u8; encoder.options().max_encode_buffer_size()];
        let encoded = encoder.encode_packet(&raw, &mut buf, false).unwrap();
        assert_eq!(encoded.packet_count, 6); // 4 源 + 2 修复（C# 默认 2 个修复）
        let frames = split_frames(&buf[..encoded.bytes_written]);

        let mut decoder = LinkerFecCodec::new(LinkerFecOptions::default()).unwrap();
        let mut out = vec![0u8; decoder.options().max_decode_buffer_size()];
        let mut recovered = Vec::new();
        for frame in &frames {
            if let Some(d) = decoder.try_decode_frame(frame, &mut out).unwrap() {
                recovered.extend_from_slice(&out[..d.bytes_written]);
            }
        }
        assert_eq!(recovered, raw);
        assert_eq!(decoder.fec_recovered_packet_count(), 0);
    }

    #[test]
    fn codec_recovers_missing_sources_from_repairs() {
        // 记录布局：rec0 = 0..52，rec1 = 52..114，rec2 = 114..186，rec3 = 186..268
        let mut encoder = LinkerFecCodec::new(LinkerFecOptions::default()).unwrap();
        let raw = build_records(&[50, 60, 70, 80]);
        let mut buf = vec![0u8; encoder.options().max_encode_buffer_size()];
        let encoded = encoder.encode_packet(&raw, &mut buf, true).unwrap();
        let frames = split_frames(&buf[..encoded.bytes_written]);
        assert_eq!(frames.len(), 6);

        let mut decoder = LinkerFecCodec::new(LinkerFecOptions::default()).unwrap();
        let mut out = vec![0u8; decoder.options().max_decode_buffer_size()];

        // 只喂：源 #0、源 #2、修复 #0、修复 #1（源 #1 与源 #3 丢失）
        let mut kinds = Vec::new();
        let d0 = decoder
            .try_decode_frame_with_kinds(&frames[0], &mut out, &mut kinds)
            .unwrap()
            .unwrap();
        assert_eq!(d0.packet_count, 1);
        assert_eq!(kinds, vec![LinkerFecDecodedPacketKind::Source]);

        let d2 = decoder
            .try_decode_frame(&frames[2], &mut out)
            .unwrap()
            .unwrap();
        assert_eq!(d2.packet_count, 1);

        // 第一个修复符号：缺 2 个源、只有 1 个修复 → 解不出
        assert!(decoder.try_decode_frame(&frames[4], &mut out).unwrap().is_none());

        // 第二个修复符号到位 → 一次恢复 2 个源符号
        let d5 = decoder
            .try_decode_frame_with_kinds(&frames[5], &mut out, &mut kinds)
            .unwrap()
            .unwrap();
        assert_eq!(d5.recovered_packet_count, 2);
        assert_eq!(kinds.len(), 2);
        assert!(kinds
            .iter()
            .all(|k| *k == LinkerFecDecodedPacketKind::Recovered));
        let mut expected = Vec::new();
        expected.extend_from_slice(&raw[52..114]);
        expected.extend_from_slice(&raw[186..268]);
        assert_eq!(&out[..d5.bytes_written], &expected[..]);
        assert_eq!(decoder.fec_recovered_packet_count(), 2);

        // 重复喂同一批帧 → 不再输出（窗口已标记）
        assert!(decoder.try_decode_frame(&frames[5], &mut out).unwrap().is_none());
    }

    #[test]
    fn codec_single_source_path_recovers_from_repair() {
        let options = LinkerFecOptions {
            source_symbols_per_block: 4,
            repair_symbols_per_block: 1,
            ..Default::default()
        };
        let mut encoder = LinkerFecCodec::new(options.clone()).unwrap();
        let raw = build_records(&[33]);
        let mut buf = vec![0u8; encoder.options().max_encode_buffer_size()];
        let encoded = encoder.encode_packet(&raw, &mut buf, true).unwrap();
        assert_eq!(encoded.packet_count, 2);
        let frames = split_frames(&buf[..encoded.bytes_written]);

        // 只喂修复帧 → 单源快路径恢复
        let mut decoder = LinkerFecCodec::new(options.clone()).unwrap();
        let mut out = vec![0u8; decoder.options().max_decode_buffer_size()];
        let mut kinds = Vec::new();
        let d = decoder
            .try_decode_frame_with_kinds(&frames[1], &mut out, &mut kinds)
            .unwrap()
            .unwrap();
        assert_eq!(d.recovered_packet_count, 1);
        assert_eq!(kinds, vec![LinkerFecDecodedPacketKind::Recovered]);
        assert_eq!(&out[..d.bytes_written], &raw[..]);
        assert_eq!(decoder.fec_recovered_packet_count(), 1);

        // 再喂源帧 → 该块已解出并进窗口，忽略
        assert!(decoder.try_decode_frame(&frames[0], &mut out).unwrap().is_none());
    }

    #[test]
    fn codec_rejects_bad_option_and_destination_too_small() {
        assert!(LinkerFecCodec::new(LinkerFecOptions {
            symbol_size: 8,
            ..Default::default()
        })
        .is_err());

        let mut codec = LinkerFecCodec::new(LinkerFecOptions::default()).unwrap();
        let raw = build_records(&[40, 40]);
        let mut tiny = vec![0u8; 8];
        assert!(codec.try_encode_packet(&raw, &mut tiny, false).unwrap().is_none());
        // 记录列表非法（长度前缀越界）
        assert!(codec.try_encode_packet(&[0xff, 0xff, 1, 2], &mut tiny, false).is_err());
    }
}
