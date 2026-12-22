//! 对应 C# `linker.fec.Internal.FecMatrix`（RFC 6330 预编码矩阵 + 编码行）。

use super::galois;
use super::generators::{self, FecTuple};
use super::params::FecParameters;

/// 对应 C# `FecMatrix.BuildPrecodeRows`：先 LDPC 行再 HDPC 行。
pub fn build_precode_rows(
    parameters: &FecParameters,
    matrix: &mut [u8],
    row_count: usize,
    column_count: usize,
) -> Result<(), String> {
    if column_count != parameters.l() || row_count < parameters.s + parameters.h {
        return Err("Invalid FEC precode matrix dimensions.".to_string());
    }
    if matrix.len() < row_count * column_count {
        return Err("Invalid FEC precode matrix dimensions.".to_string());
    }
    add_ldpc_rows(parameters, matrix, column_count)?;
    add_hdpc_rows(parameters, matrix, column_count)?;
    Ok(())
}

/// 对应 C# `FecMatrix.BuildEncodingRow`。
pub fn build_encoding_row(
    parameters: &FecParameters,
    internal_symbol_id: u32,
    row: &mut [u8],
) -> Result<(), String> {
    if row.len() != parameters.l() {
        return Err("Encoding row length must equal L.".to_string());
    }
    row.fill(0);
    let t = generators::tuple(parameters, internal_symbol_id)?;
    add_encoding_coefficients(parameters, &t, row);
    Ok(())
}

/// 对应 C# `FecMatrix.AddEncodingCoefficients`。
pub fn add_encoding_coefficients(parameters: &FecParameters, tuple: &FecTuple, row: &mut [u8]) {
    let mut b = tuple.b;
    row[b] ^= 1;
    for _ in 1..tuple.d {
        b = (b + tuple.a) % parameters.w;
        row[b] ^= 1;
    }

    let mut b1 = tuple.b1;
    while b1 >= parameters.p() {
        b1 = (b1 + tuple.a1) % parameters.p1();
    }
    row[parameters.w + b1] ^= 1;
    for _ in 1..tuple.d1 {
        b1 = (b1 + tuple.a1) % parameters.p1();
        while b1 >= parameters.p() {
            b1 = (b1 + tuple.a1) % parameters.p1();
        }
        row[parameters.w + b1] ^= 1;
    }
}

fn add_ldpc_rows(p: &FecParameters, matrix: &mut [u8], stride: usize) -> Result<(), String> {
    for i in 0..p.s {
        matrix[i * stride + p.b() + i] ^= 1;
    }
    for i in 0..p.b() {
        let a = 1 + (i / p.s);
        let mut b = i % p.s;
        matrix[b * stride + i] ^= 1;
        b = (b + a) % p.s;
        matrix[b * stride + i] ^= 1;
        b = (b + a) % p.s;
        matrix[b * stride + i] ^= 1;
    }
    for i in 0..p.s {
        let a = i % p.p();
        let b = (i + 1) % p.p();
        matrix[i * stride + p.w + a] ^= 1;
        matrix[i * stride + p.w + b] ^= 1;
    }
    Ok(())
}

fn add_hdpc_rows(p: &FecParameters, matrix: &mut [u8], stride: usize) -> Result<(), String> {
    let kps = p.k_prime + p.s;

    let mut j = 0usize;
    while j + 1 < kps {
        let first = generators::rand((j + 1) as u32, 6, p.h as u32)? as usize;
        let second = (first
            + generators::rand((j + 1) as u32, 7, (p.h - 1) as u32)? as usize
            + 1)
            % p.h;
        add_gamma_column_contribution(matrix, stride, p.s + first, j, 1);
        add_gamma_column_contribution(matrix, stride, p.s + second, j, 1);
        j += 1;
    }

    let last_column = kps - 1;
    for i in 0..p.h {
        add_gamma_column_contribution(matrix, stride, p.s + i, last_column, galois::alpha_power(i));
        matrix[(p.s + i) * stride + kps + i] ^= 1;
    }
    Ok(())
}

fn add_gamma_column_contribution(
    matrix: &mut [u8],
    stride: usize,
    row: usize,
    gamma_row: usize,
    mt_value: u8,
) {
    let row_offset = row * stride;
    if mt_value == 1 {
        for column in 0..=gamma_row {
            matrix[row_offset + column] ^= galois::alpha_power(gamma_row - column);
        }
        return;
    }
    for column in 0..=gamma_row {
        matrix[row_offset + column] ^=
            galois::multiply(galois::alpha_power(gamma_row - column), mt_value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precode_and_encoding_rows() {
        let p = FecParameters::for_source_symbol_count(10).unwrap();
        let rows = p.s + p.h;
        let cols = p.l();
        let mut m = vec![0u8; rows * cols];
        build_precode_rows(&p, &mut m, rows, cols).unwrap();
        // 维度不对报错
        assert!(build_precode_rows(&p, &mut vec![0u8; 10], 2, cols).is_err());

        let mut row = vec![0u8; cols];
        build_encoding_row(&p, 0, &mut row).unwrap();
        // 编码行长度 = L，权重应该 > 0
        assert!(row.iter().any(|&x| x != 0));
        assert!(build_encoding_row(&p, 0, &mut vec![0u8; cols + 1]).is_err());
    }
}
