//! 对应 C# `linker.fec.Internal.FecAlgorithm`（含内部 `EncodingPlan` 缓存）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use super::galois;
use super::generators;
use super::matrix;
use super::params::FecParameters;
use super::solver;
use super::symbol_ops;
use super::LinkerFecEncodedSymbol;

/// 对应 C# `FecAlgorithm.EncodingPlan`：某 sourceCount 的 L×L 预编码矩阵之逆 + 源系数缓存。
pub struct EncodingPlan {
    pub source_count: usize,
    pub parameters: FecParameters,
    pub inverse: Vec<u8>,
    coefficients: Mutex<HashMap<usize, Arc<Vec<u8>>>>,
}

impl EncodingPlan {
    /// 对应 C# `EncodingPlan.GetSourceCoefficients`。
    pub fn get_source_coefficients(&self, encoding_symbol_id: usize) -> Result<Arc<Vec<u8>>, String> {
        {
            let guard = self.coefficients.lock().unwrap();
            if let Some(found) = guard.get(&encoding_symbol_id) {
                return Ok(Arc::clone(found));
            }
        }
        let built = Arc::new(self.build_source_coefficients(encoding_symbol_id)?);
        let mut guard = self.coefficients.lock().unwrap();
        Ok(Arc::clone(
            guard.entry(encoding_symbol_id).or_insert(built),
        ))
    }

    fn build_source_coefficients(&self, encoding_symbol_id: usize) -> Result<Vec<u8>, String> {
        let l = self.parameters.l();
        let mut row = vec![0u8; l];
        let internal_symbol_id = FecAlgorithm::encoding_symbol_id_to_internal_symbol_id(
            self.source_count,
            self.parameters.k_prime,
            encoding_symbol_id,
        )?;
        matrix::build_encoding_row(&self.parameters, internal_symbol_id, &mut row)?;
        let mut coefficients = vec![0u8; self.source_count];
        let first_source_row = self.parameters.s + self.parameters.h;
        for intermediate in 0..l {
            let factor = row[intermediate];
            if factor == 0 {
                continue;
            }
            let inverse_row =
                &self.inverse[intermediate * l..(intermediate + 1) * l];
            for source in 0..coefficients.len() {
                let v = inverse_row[first_source_row + source];
                coefficients[source] ^= if factor == 1 {
                    v
                } else {
                    galois::multiply(v, factor)
                };
            }
        }
        Ok(coefficients)
    }
}

fn plan_cache() -> &'static Mutex<HashMap<usize, Arc<EncodingPlan>>> {
    static CACHE: OnceLock<Mutex<HashMap<usize, Arc<EncodingPlan>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 对应 C# `FecAlgorithm`（全是静态方法）。
pub struct FecAlgorithm;

impl FecAlgorithm {
    /// 对应 C# `GetEncodingPlan`（按 sourceCount 缓存）。
    pub fn get_encoding_plan(source_count: usize) -> Result<Arc<EncodingPlan>, String> {
        {
            let guard = plan_cache().lock().unwrap();
            if let Some(found) = guard.get(&source_count) {
                return Ok(Arc::clone(found));
            }
        }
        let parameters = FecParameters::for_source_symbol_count(source_count)?;
        let l = parameters.l();
        let mut m = vec![0u8; l * l];
        matrix::build_precode_rows(&parameters, &mut m, l, l)?;
        let mut row = parameters.s + parameters.h;
        for x in 0..parameters.k_prime {
            matrix::build_encoding_row(&parameters, x as u32, &mut m[row * l..(row + 1) * l])?;
            row += 1;
        }
        let inverse = galois::invert(&m, l)?;
        let plan = Arc::new(EncodingPlan {
            source_count,
            parameters,
            inverse,
            coefficients: Mutex::new(HashMap::new()),
        });
        let mut guard = plan_cache().lock().unwrap();
        Ok(Arc::clone(guard.entry(source_count).or_insert(plan)))
    }

    /// 对应 C# `GenerateIntermediateSymbols(byte[][] sourceSymbols, int symbolSize)`。
    pub fn generate_intermediate_symbols(
        source_symbols: &[Vec<u8>],
        symbol_size: usize,
    ) -> Result<Vec<Vec<u8>>, String> {
        if source_symbols.is_empty() {
            return Err("At least one source symbol is required.".to_string());
        }
        for s in source_symbols {
            if s.len() != symbol_size {
                return Err("All symbols must have exactly T octets.".to_string());
            }
        }
        let plan = Self::get_encoding_plan(source_symbols.len())?;
        let parameters = plan.parameters;
        let mut intermediate = vec![vec![0u8; symbol_size]; parameters.l()];
        galois::multiply_by_source_rows(
            &plan.inverse,
            parameters.l(),
            parameters.s + parameters.h,
            source_symbols,
            &mut intermediate,
        )?;
        Ok(intermediate)
    }

    /// 对应 C# `GenerateIntermediateSymbols(int sourceCount, rawPacket, sourceOffsets,
    /// sourceLengths, symbolSize, destination)`（`destination` 长度 = L * symbolSize）。
    pub fn generate_intermediate_symbols_from_packet(
        source_count: usize,
        raw_packet: &[u8],
        source_offsets: &[usize],
        source_lengths: &[usize],
        symbol_size: usize,
        destination: &mut [u8],
    ) -> Result<(), String> {
        if source_offsets.len() < source_count || source_lengths.len() < source_count {
            return Err("Source segment metadata does not match the source count.".to_string());
        }
        let plan = Self::get_encoding_plan(source_count)?;
        let parameters = plan.parameters;
        let l = parameters.l();
        if destination.len() < l * symbol_size {
            return Err("Destination buffer is too small for the intermediate symbols.".to_string());
        }
        let first_source_row = parameters.s + parameters.h;
        for output in 0..l {
            let output_symbol = &mut destination[output * symbol_size..(output + 1) * symbol_size];
            let inverse_row = &plan.inverse[output * l..(output + 1) * l];
            let mut has_output = false;
            for source in 0..source_count {
                let coefficient = inverse_row[first_source_row + source];
                if coefficient == 0 {
                    continue;
                }
                let payload_length = source_lengths[source];
                if payload_length == 0 {
                    continue;
                }
                let source_offset = source_offsets[source];
                let source_symbol = &raw_packet[source_offset..source_offset + payload_length];
                if has_output {
                    symbol_ops::add_scaled_padded(output_symbol, source_symbol, coefficient)?;
                } else {
                    symbol_ops::scale_to_padded(output_symbol, source_symbol, coefficient)?;
                    has_output = true;
                }
            }
            if !has_output {
                output_symbol.fill(0);
            }
        }
        Ok(())
    }

    /// 对应 C# `GenerateEncodingSymbol(int sourceCount, byte[][] intermediateSymbols,
    /// int encodingSymbolId, Span<byte> destination)`。
    pub fn generate_encoding_symbol(
        source_count: usize,
        intermediate_symbols: &[Vec<u8>],
        encoding_symbol_id: usize,
    ) -> Result<Vec<u8>, String> {
        let parameters = FecParameters::for_source_symbol_count(source_count)?;
        if intermediate_symbols.len() != parameters.l() {
            return Err("Intermediate symbol count does not match FEC parameters.".to_string());
        }
        let symbol_size = intermediate_symbols.first().map(|s| s.len()).unwrap_or(0);
        let internal_symbol_id = Self::encoding_symbol_id_to_internal_symbol_id(
            source_count,
            parameters.k_prime,
            encoding_symbol_id,
        )?;
        let t = generators::tuple(&parameters, internal_symbol_id)?;
        Ok(Self::encode_symbols(&parameters, intermediate_symbols, symbol_size, &t))
    }

    /// 对应 C# `GenerateEncodingSymbol(int sourceCount, ReadOnlySpan<byte> intermediateSymbols,
    /// int symbolSize, int encodingSymbolId, Span<byte> destination)`。
    pub fn generate_encoding_symbol_into(
        source_count: usize,
        intermediate_symbols: &[u8],
        symbol_size: usize,
        encoding_symbol_id: usize,
        destination: &mut [u8],
    ) -> Result<(), String> {
        let parameters = FecParameters::for_source_symbol_count(source_count)?;
        if intermediate_symbols.len() < parameters.l() * symbol_size {
            return Err("Intermediate symbol buffer is too small.".to_string());
        }
        if destination.len() > symbol_size {
            return Err("Destination cannot be larger than T octets.".to_string());
        }
        let internal_symbol_id = Self::encoding_symbol_id_to_internal_symbol_id(
            source_count,
            parameters.k_prime,
            encoding_symbol_id,
        )?;
        let t = generators::tuple(&parameters, internal_symbol_id)?;
        Self::encode_flat(&parameters, intermediate_symbols, symbol_size, &t, destination);
        Ok(())
    }

    /// 对应 C# `GenerateRepairSymbol(int sourceCount, byte[][] sourceSymbols,
    /// int encodingSymbolId, Span<byte> destination)`。
    pub fn generate_repair_symbol(
        source_count: usize,
        source_symbols: &[Vec<u8>],
        encoding_symbol_id: usize,
        destination: &mut [u8],
    ) -> Result<(), String> {
        if encoding_symbol_id < source_count {
            return Err("Repair symbols must have ESI >= K.".to_string());
        }
        let plan = Self::get_encoding_plan(source_count)?;
        let coefficients = plan.get_source_coefficients(encoding_symbol_id)?;
        let mut has_output = false;
        for (source, source_symbol) in source_symbols.iter().enumerate() {
            if source_symbol.len() != destination.len() {
                return Err("All symbols must have exactly T octets.".to_string());
            }
            let coefficient = coefficients[source];
            if coefficient == 0 {
                continue;
            }
            if has_output {
                symbol_ops::add_scaled(destination, source_symbol, coefficient)?;
            } else {
                symbol_ops::scale_to(destination, source_symbol, coefficient)?;
                has_output = true;
            }
        }
        if !has_output {
            destination.fill(0);
        }
        Ok(())
    }

    /// 对应 C# `GenerateRepairSymbol(int sourceCount, ReadOnlySpan<byte> sourceSymbols,
    /// int symbolSize, int encodingSymbolId, Span<byte> destination)`。
    pub fn generate_repair_symbol_flat(
        source_count: usize,
        source_symbols: &[u8],
        symbol_size: usize,
        encoding_symbol_id: usize,
        destination: &mut [u8],
    ) -> Result<(), String> {
        if encoding_symbol_id < source_count {
            return Err("Repair symbols must have ESI >= K.".to_string());
        }
        if symbol_size == 0 {
            return Err("Symbol size must be positive.".to_string());
        }
        if destination.len() != symbol_size {
            return Err("Destination must have exactly T octets.".to_string());
        }
        if source_symbols.len() != source_count * symbol_size {
            return Err("Source symbol buffer length does not match K * T.".to_string());
        }
        let plan = Self::get_encoding_plan(source_count)?;
        let coefficients = plan.get_source_coefficients(encoding_symbol_id)?;
        let mut has_output = false;
        for source in 0..source_count {
            let coefficient = coefficients[source];
            if coefficient == 0 {
                continue;
            }
            let source_symbol =
                &source_symbols[source * symbol_size..(source + 1) * symbol_size];
            if has_output {
                symbol_ops::add_scaled(destination, source_symbol, coefficient)?;
            } else {
                symbol_ops::scale_to(destination, source_symbol, coefficient)?;
                has_output = true;
            }
        }
        if !has_output {
            destination.fill(0);
        }
        Ok(())
    }

    /// 对应 C# 编解码器内部用（`GenerateRepairSymbol` with rawPacket + offsets + coefficients）。
    pub fn generate_repair_symbol_from_packet(
        source_count: usize,
        raw_packet: &[u8],
        source_offsets: &[usize],
        source_lengths: &[usize],
        coefficients: &[u8],
        destination: &mut [u8],
    ) -> Result<(), String> {
        let mut has_output = false;
        for source in 0..source_count {
            let coefficient = coefficients[source];
            if coefficient == 0 {
                continue;
            }
            let payload_length = source_lengths[source];
            if payload_length == 0 {
                continue;
            }
            let source_offset = source_offsets[source];
            let source_symbol = &raw_packet[source_offset..source_offset + payload_length];
            if has_output {
                symbol_ops::add_scaled_padded(destination, source_symbol, coefficient)?;
            } else {
                symbol_ops::scale_to_padded(destination, source_symbol, coefficient)?;
                has_output = true;
            }
        }
        if !has_output {
            destination.fill(0);
        }
        Ok(())
    }

    /// 对应 C# `GetSourceCoefficientsForEncodingSymbol`。
    pub fn get_source_coefficients_for_encoding_symbol(
        source_count: usize,
        encoding_symbol_id: usize,
    ) -> Result<Vec<u8>, String> {
        let plan = Self::get_encoding_plan(source_count)?;
        Ok((*plan.get_source_coefficients(encoding_symbol_id)?).clone())
    }

    /// 对应 C# `TryDecode`。
    pub fn try_decode(
        source_count: usize,
        symbol_size: usize,
        received_symbols: &[LinkerFecEncodedSymbol],
    ) -> Result<Option<Vec<Vec<u8>>>, String> {
        let parameters = FecParameters::for_source_symbol_count(source_count)?;
        let padding_symbol_count = parameters.k_prime - source_count;
        let row_count = parameters.s + parameters.h + padding_symbol_count + received_symbols.len();
        if row_count < parameters.l() {
            return Ok(None);
        }
        let l = parameters.l();
        let mut m = vec![0u8; row_count * l];
        let mut values = vec![0u8; row_count * symbol_size];
        matrix::build_precode_rows(&parameters, &mut m, row_count, l)?;
        let mut row = parameters.s + parameters.h;
        for x in source_count..parameters.k_prime {
            matrix::build_encoding_row(&parameters, x as u32, &mut m[row * l..(row + 1) * l])?;
            row += 1;
        }
        for symbol in received_symbols {
            let internal_symbol_id = Self::encoding_symbol_id_to_internal_symbol_id(
                source_count,
                parameters.k_prime,
                symbol.symbol_id,
            )?;
            matrix::build_encoding_row(
                &parameters,
                internal_symbol_id,
                &mut m[row * l..(row + 1) * l],
            )?;
            let payload = &symbol.payload;
            values[row * symbol_size..row * symbol_size + payload.len()].copy_from_slice(payload);
            row += 1;
        }
        let Some(intermediate) =
            solver::try_solve(&mut m, row_count, l, &mut values, symbol_size)?
        else {
            return Ok(None);
        };
        let mut source_symbols = vec![Vec::new(); source_count];
        for (x, slot) in source_symbols.iter_mut().enumerate() {
            let t = generators::tuple(&parameters, x as u32)?;
            let mut out = vec![0u8; symbol_size];
            Self::encode_symbols_into(&parameters, &intermediate, &mut out, &t);
            *slot = out;
        }
        Ok(Some(source_symbols))
    }

    /// 对应 C# `EncodingSymbolIdToInternalSymbolId`。
    pub fn encoding_symbol_id_to_internal_symbol_id(
        source_count: usize,
        k_prime: usize,
        encoding_symbol_id: usize,
    ) -> Result<u32, String> {
        if encoding_symbol_id < source_count {
            return Ok(encoding_symbol_id as u32);
        }
        (encoding_symbol_id + k_prime - source_count)
            .try_into()
            .map_err(|_| "Encoding symbol id is too large.".to_string())
    }

    fn encode_symbols(
        parameters: &FecParameters,
        intermediate_symbols: &[Vec<u8>],
        symbol_size: usize,
        tuple: &generators::FecTuple,
    ) -> Vec<u8> {
        let mut out = vec![0u8; symbol_size];
        Self::encode_symbols_into(parameters, intermediate_symbols, &mut out, tuple);
        out
    }

    fn encode_symbols_into(
        parameters: &FecParameters,
        intermediate_symbols: &[Vec<u8>],
        destination: &mut [u8],
        tuple: &generators::FecTuple,
    ) {
        destination.fill(0);
        let mut b = tuple.b as usize;
        let _ = symbol_ops::xor(destination, &intermediate_symbols[b]);
        for _ in 1..tuple.d {
            b = (b + tuple.a as usize) % parameters.w;
            let _ = symbol_ops::xor(destination, &intermediate_symbols[b]);
        }
        let mut b1 = tuple.b1 as usize;
        while b1 >= parameters.p() {
            b1 = (b1 + tuple.a1 as usize) % parameters.p1();
        }
        let _ = symbol_ops::xor(destination, &intermediate_symbols[parameters.w + b1]);
        for _ in 1..tuple.d1 {
            b1 = (b1 + tuple.a1 as usize) % parameters.p1();
            while b1 >= parameters.p() {
                b1 = (b1 + tuple.a1 as usize) % parameters.p1();
            }
            let _ = symbol_ops::xor(destination, &intermediate_symbols[parameters.w + b1]);
        }
    }

    fn encode_flat(
        parameters: &FecParameters,
        intermediate_symbols: &[u8],
        symbol_size: usize,
        tuple: &generators::FecTuple,
        destination: &mut [u8],
    ) {
        if destination.is_empty() {
            return;
        }
        let output_length = destination.len();
        let mut b = tuple.b as usize;
        destination
            .copy_from_slice(&intermediate_symbols[b * symbol_size..b * symbol_size + output_length]);
        for _ in 1..tuple.d {
            b = (b + tuple.a as usize) % parameters.w;
            let src = &intermediate_symbols[b * symbol_size..b * symbol_size + output_length];
            let _ = symbol_ops::xor(destination, src);
        }
        let mut b1 = tuple.b1 as usize;
        while b1 >= parameters.p() {
            b1 = (b1 + tuple.a1 as usize) % parameters.p1();
        }
        let base = (parameters.w + b1) * symbol_size;
        let _ = symbol_ops::xor(destination, &intermediate_symbols[base..base + output_length]);
        for _ in 1..tuple.d1 {
            b1 = (b1 + tuple.a1 as usize) % parameters.p1();
            while b1 >= parameters.p() {
                b1 = (b1 + tuple.a1 as usize) % parameters.p1();
            }
            let base = (parameters.w + b1) * symbol_size;
            let _ = symbol_ops::xor(destination, &intermediate_symbols[base..base + output_length]);
        }
    }
}
