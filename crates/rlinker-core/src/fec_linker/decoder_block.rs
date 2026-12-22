//! 对应 C# `linker.fec.Internal.DecoderBlock`（池化/Dispose 在 Rust 里是 Vec）。

use super::fec_algorithm::FecAlgorithm;
use super::galois;
use super::received_symbol::ReceivedSymbol;
use super::symbol_ops;
use super::solver;
use super::{REPAIR_LENGTH_SYMBOL_SIZE, RECORD_LENGTH_PREFIX_SIZE};

pub struct DecoderBlock {
    pub block_id: u64,
    pub block_length: usize,
    pub symbol_size: usize,
    pub source_symbol_count: usize,
    pub repair_symbol_count: usize,
    pub is_final_block: bool,
    source_symbols: Vec<Option<ReceivedSymbol>>,
    repair_symbols: Vec<Option<ReceivedSymbol>>,
    source_received_count: usize,
    repair_received_count: usize,
}

impl DecoderBlock {
    /// 对应 C# `new DecoderBlock(firstSymbol)`。
    pub fn new(first: &ReceivedSymbol) -> Self {
        Self {
            block_id: first.block_id,
            block_length: first.block_length,
            symbol_size: first.symbol_size,
            source_symbol_count: first.source_symbol_count,
            repair_symbol_count: first.repair_symbol_count,
            is_final_block: first.is_final_block,
            source_symbols: vec![None; first.source_symbol_count],
            repair_symbols: vec![None; first.repair_symbol_count],
            source_received_count: 0,
            repair_received_count: 0,
        }
    }

    /// 对应 C# `CanDecode`。
    pub fn can_decode(&self) -> bool {
        let missing = self.missing_source_count();
        missing == 0 || self.repair_received_count >= missing
    }

    /// 对应 C# `MissingSourceCount`。
    pub fn missing_source_count(&self) -> usize {
        self.source_symbol_count - self.source_received_count
    }

    /// 对应 C# `Add`：元数据不一致报错；重复符号返回 false。
    pub fn add(&mut self, symbol: ReceivedSymbol) -> Result<bool, String> {
        if symbol.block_id != self.block_id
            || symbol.block_length != self.block_length
            || symbol.symbol_size != self.symbol_size
            || symbol.source_symbol_count != self.source_symbol_count
            || symbol.repair_symbol_count != self.repair_symbol_count
            || symbol.is_final_block != self.is_final_block
        {
            return Err("FEC symbol metadata is inconsistent within a block.".to_string());
        }
        if symbol.is_repair() {
            let repair_index = symbol.symbol_id - self.source_symbol_count;
            if self.repair_symbols[repair_index].is_some() {
                return Ok(false);
            }
            self.repair_symbols[repair_index] = Some(symbol);
            self.repair_received_count += 1;
            return Ok(true);
        }
        let symbol_id = symbol.symbol_id;
        if self.source_symbols[symbol_id].is_some() {
            return Ok(false);
        }
        self.source_symbols[symbol_id] = Some(symbol);
        self.source_received_count += 1;
        Ok(true)
    }

    /// 对应 C# `TryDecode`（返回 `Some(bytesWritten)` 或 `None`）。
    pub fn try_decode(&mut self, destination: &mut [u8]) -> Result<Option<usize>, String> {
        if destination.len() < self.block_length {
            return Err("Destination buffer is smaller than the decoded block.".to_string());
        }
        if let Some(written) = self.try_decode_systematic(destination)? {
            return Ok(Some(written));
        }
        let missing = self.missing_source_count();
        if self.repair_received_count < missing {
            return Ok(None);
        }
        self.try_decode_source_system(destination, missing, true)
    }

    /// 对应 C# `TryDecodeMissing`。
    pub fn try_decode_missing(&mut self, destination: &mut [u8]) -> Result<Option<usize>, String> {
        let missing = self.missing_source_count();
        if missing == 0 || self.repair_received_count < missing {
            return Ok(None);
        }
        self.try_decode_source_system(destination, missing, false)
    }

    fn try_decode_source_system(
        &mut self,
        destination: &mut [u8],
        missing_count: usize,
        include_known_sources: bool,
    ) -> Result<Option<usize>, String> {
        if missing_count == 0 {
            return Ok(Some(self.copy_systematic_to(destination)?));
        }
        let missing_ids = self.fill_missing_ids();
        if missing_ids.len() != missing_count {
            return Err("Missing source count changed during decode.".to_string());
        }
        if missing_ids.len() == 1 {
            return self.try_recover_single_source(destination, missing_ids[0], include_known_sources);
        }
        self.try_recover_multiple_sources(destination, &missing_ids, include_known_sources)
    }

    fn try_decode_systematic(&self, destination: &mut [u8]) -> Result<Option<usize>, String> {
        if self.source_received_count != self.source_symbol_count {
            return Ok(None);
        }
        Ok(Some(self.copy_systematic_to(destination)?))
    }

    fn copy_systematic_to(&self, destination: &mut [u8]) -> Result<usize, String> {
        let mut write_offset = 0usize;
        for i in 0..self.source_symbol_count {
            let symbol = self.source_symbols[i]
                .as_ref()
                .ok_or_else(|| "A source symbol is missing from the decoded block.".to_string())?;
            self.copy_source_payload_to(&symbol.payload, destination, &mut write_offset)?;
        }
        Ok(write_offset)
    }

    fn fill_missing_ids(&self) -> Vec<usize> {
        let mut missing = Vec::new();
        for source_id in 0..self.source_symbol_count {
            if self.source_symbols[source_id].is_none() {
                missing.push(source_id);
            }
        }
        missing
    }

    fn try_recover_single_source(
        &self,
        destination: &mut [u8],
        missing_source_id: usize,
        include_known_sources: bool,
    ) -> Result<Option<usize>, String> {
        for repair_index in 0..self.repair_symbol_count {
            let Some(repair) = self.repair_symbols[repair_index].as_ref() else {
                continue;
            };
            let coefficients = FecAlgorithm::get_source_coefficients_for_encoding_symbol(
                self.source_symbol_count,
                repair.symbol_id,
            )?;
            let missing_coefficient = coefficients[missing_source_id];
            if missing_coefficient == 0 {
                continue;
            }
            let mut recovered = vec![0u8; self.symbol_size];
            recovered[..repair.payload.len()].copy_from_slice(&repair.payload);
            let mut recovered_length = repair.length_symbol.to_le_bytes();
            for source_id in 0..self.source_symbol_count {
                if let Some(known) = self.source_symbols[source_id].as_ref() {
                    symbol_ops::add_scaled_padded(
                        &mut recovered,
                        &known.payload,
                        coefficients[source_id],
                    )?;
                    add_scaled_length_symbol(
                        &mut recovered_length,
                        known.payload.len(),
                        coefficients[source_id],
                    );
                }
            }
            if missing_coefficient != 1 {
                let inverse = galois::inverse(missing_coefficient)?;
                symbol_ops::multiply_in_place(&mut recovered, inverse);
                symbol_ops::multiply_in_place(&mut recovered_length, inverse);
            }
            let recovered_payload_length = u16::from_le_bytes(recovered_length) as usize;
            let written = if include_known_sources {
                self.copy_known_and_recovered_to(
                    destination,
                    missing_source_id,
                    &recovered,
                    recovered_payload_length,
                )?
            } else {
                let mut write_offset = 0usize;
                self.copy_recovered_source_payload_to(
                    &recovered,
                    recovered_payload_length,
                    destination,
                    &mut write_offset,
                )?;
                write_offset
            };
            return Ok(Some(written));
        }
        Ok(None)
    }

    fn try_recover_multiple_sources(
        &self,
        destination: &mut [u8],
        missing_ids: &[usize],
        include_known_sources: bool,
    ) -> Result<Option<usize>, String> {
        let repair_count = self.repair_received_count;
        let value_symbol_size = REPAIR_LENGTH_SYMBOL_SIZE + self.symbol_size;
        let mut matrix = vec![0u8; repair_count * missing_ids.len()];
        let mut values = vec![0u8; repair_count * value_symbol_size];
        let mut row = 0usize;
        for repair_index in 0..self.repair_symbol_count {
            let Some(repair) = self.repair_symbols[repair_index].as_ref() else {
                continue;
            };
            let coefficients = FecAlgorithm::get_source_coefficients_for_encoding_symbol(
                self.source_symbol_count,
                repair.symbol_id,
            )?;
            let value = &mut values[row * value_symbol_size..(row + 1) * value_symbol_size];
            value[..REPAIR_LENGTH_SYMBOL_SIZE].copy_from_slice(&repair.length_symbol.to_le_bytes());
            value[REPAIR_LENGTH_SYMBOL_SIZE..REPAIR_LENGTH_SYMBOL_SIZE + repair.payload.len()]
                .copy_from_slice(&repair.payload);
            for source_id in 0..self.source_symbol_count {
                if let Some(known) = self.source_symbols[source_id].as_ref() {
                    let coeff = coefficients[source_id];
                    add_scaled_length_symbol(
                        &mut value[..REPAIR_LENGTH_SYMBOL_SIZE],
                        known.payload.len(),
                        coeff,
                    );
                    symbol_ops::add_scaled_padded(
                        &mut value[REPAIR_LENGTH_SYMBOL_SIZE..],
                        &known.payload,
                        coeff,
                    )?;
                }
            }
            for (i, missing_id) in missing_ids.iter().enumerate() {
                matrix[row * missing_ids.len() + i] = coefficients[*missing_id];
            }
            row += 1;
        }
        if row != repair_count {
            return Err("Repair symbol count changed during decode.".to_string());
        }
        let mut pivot_columns = vec![0usize; missing_ids.len()];
        if !solver::try_solve_in_place(
            &mut matrix,
            repair_count,
            missing_ids.len(),
            &mut values,
            value_symbol_size,
            &mut pivot_columns,
        )? {
            return Ok(None);
        }
        let mut solution_rows = vec![-1isize; missing_ids.len()];
        for row_index in 0..missing_ids.len() {
            solution_rows[pivot_columns[row_index]] = row_index as isize;
        }
        let written = if include_known_sources {
            self.copy_known_and_recovered_to_solved(
                destination,
                missing_ids,
                &values,
                value_symbol_size,
                &solution_rows,
            )?
        } else {
            self.copy_recovered_only_to(
                destination,
                missing_ids,
                &values,
                value_symbol_size,
                &solution_rows,
            )?
        };
        Ok(Some(written))
    }

    fn copy_known_and_recovered_to(
        &self,
        destination: &mut [u8],
        missing_source_id: usize,
        recovered: &[u8],
        recovered_payload_length: usize,
    ) -> Result<usize, String> {
        let mut write_offset = 0usize;
        for source_id in 0..self.source_symbol_count {
            if source_id == missing_source_id {
                self.copy_recovered_source_payload_to(
                    recovered,
                    recovered_payload_length,
                    destination,
                    &mut write_offset,
                )?;
            } else if let Some(known) = self.source_symbols[source_id].as_ref() {
                self.copy_source_payload_to(&known.payload, destination, &mut write_offset)?;
            } else {
                return Err("A source symbol is missing from the recovered output.".to_string());
            }
        }
        Ok(write_offset)
    }

    fn copy_known_and_recovered_to_solved(
        &self,
        destination: &mut [u8],
        missing_ids: &[usize],
        values: &[u8],
        value_symbol_size: usize,
        solution_rows: &[isize],
    ) -> Result<usize, String> {
        let mut missing_index = 0usize;
        let mut write_offset = 0usize;
        for source_id in 0..self.source_symbol_count {
            if let Some(known) = self.source_symbols[source_id].as_ref() {
                self.copy_source_payload_to(&known.payload, destination, &mut write_offset)?;
                continue;
            }
            if missing_index >= missing_ids.len() || missing_ids[missing_index] != source_id {
                return Err("Recovered source symbol ordering is inconsistent.".to_string());
            }
            let solution_row = solution_rows[missing_index];
            if solution_row < 0 {
                return Err("Recovered source symbol is missing from the solved matrix.".to_string());
            }
            let value =
                &values[solution_row as usize * value_symbol_size..(solution_row as usize + 1) * value_symbol_size];
            let recovered_payload_length =
                u16::from_le_bytes([value[0], value[1]]) as usize;
            self.copy_recovered_source_payload_to(
                &value[REPAIR_LENGTH_SYMBOL_SIZE..],
                recovered_payload_length,
                destination,
                &mut write_offset,
            )?;
            missing_index += 1;
        }
        Ok(write_offset)
    }

    fn copy_recovered_only_to(
        &self,
        destination: &mut [u8],
        missing_ids: &[usize],
        values: &[u8],
        value_symbol_size: usize,
        solution_rows: &[isize],
    ) -> Result<usize, String> {
        let mut write_offset = 0usize;
        for missing_index in 0..missing_ids.len() {
            let solution_row = solution_rows[missing_index];
            if solution_row < 0 {
                return Err("Recovered source symbol is missing from the solved matrix.".to_string());
            }
            let value =
                &values[solution_row as usize * value_symbol_size..(solution_row as usize + 1) * value_symbol_size];
            let recovered_payload_length = u16::from_le_bytes([value[0], value[1]]) as usize;
            self.copy_recovered_source_payload_to(
                &value[REPAIR_LENGTH_SYMBOL_SIZE..],
                recovered_payload_length,
                destination,
                &mut write_offset,
            )?;
        }
        Ok(write_offset)
    }

    fn copy_source_payload_to(
        &self,
        payload: &[u8],
        destination: &mut [u8],
        write_offset: &mut usize,
    ) -> Result<(), String> {
        if payload.len() > self.symbol_size {
            return Err("Source payload exceeds the configured symbol size.".to_string());
        }
        self.write_record_to(payload, destination, write_offset)
    }

    fn copy_recovered_source_payload_to(
        &self,
        recovered: &[u8],
        payload_length: usize,
        destination: &mut [u8],
        write_offset: &mut usize,
    ) -> Result<(), String> {
        if payload_length > self.symbol_size || payload_length > recovered.len() {
            return Err("Recovered source payload length exceeds the source symbol payload.".to_string());
        }
        self.write_record_to(&recovered[..payload_length], destination, write_offset)
    }

    fn write_record_to(
        &self,
        payload: &[u8],
        destination: &mut [u8],
        write_offset: &mut usize,
    ) -> Result<(), String> {
        let record_length = RECORD_LENGTH_PREFIX_SIZE + payload.len();
        if record_length > self.block_length.saturating_sub(*write_offset) {
            return Err("Decoded source payloads exceed the block length.".to_string());
        }
        if *write_offset + record_length > destination.len() {
            return Err("Destination buffer is smaller than the decoded source packet.".to_string());
        }
        destination[*write_offset..*write_offset + RECORD_LENGTH_PREFIX_SIZE]
            .copy_from_slice(&(payload.len() as u16).to_le_bytes());
        *write_offset += RECORD_LENGTH_PREFIX_SIZE;
        destination[*write_offset..*write_offset + payload.len()].copy_from_slice(payload);
        *write_offset += payload.len();
        Ok(())
    }
}

pub(crate) fn add_scaled_length_symbol(destination: &mut [u8], source_length: usize, coefficient: u8) {
    let source = (source_length as u16).to_le_bytes();
    let _ = symbol_ops::add_scaled(destination, &source, coefficient);
}
