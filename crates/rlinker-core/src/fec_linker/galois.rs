//! 对应 C# `linker.fec.Internal.GaloisField256` + `GaloisMatrix`（+ `SymbolOperations.AddScaled` 的数学含义）。
//!
//! GF(256)，本原多项式 0x11D（与 C# `PrimitivePolynomial` 一致）。

/// GF(256) 乘法结果（与 C# `MultiplyTable[(left<<8)|right]` 相同）。
pub fn multiply(left: u8, right: u8) -> u8 {
    if left == 0 || right == 0 {
        return 0;
    }
    EXP[(LOG[left as usize] as usize) + (LOG[right as usize] as usize)]
}

/// `α^exponent`（`exponent % 255`）。
pub fn alpha_power(exponent: usize) -> u8 {
    EXP[exponent % 255]
}

/// 除法（`right == 0` 报错，同 C# `DivideByZeroException`）。
pub fn divide(left: u8, right: u8) -> Result<u8, String> {
    if right == 0 {
        return Err("Cannot divide by zero in GF(256).".to_string());
    }
    if left == 0 {
        return Ok(0);
    }
    Ok(EXP[(LOG[left as usize] as usize) + 255 - (LOG[right as usize] as usize)])
}

/// 逆元（`value == 0` 报错，同 C# `DivideByZeroException`）。
pub fn inverse(value: u8) -> Result<u8, String> {
    if value == 0 {
        return Err("Zero has no inverse in GF(256).".to_string());
    }
    Ok(EXP[255 - (LOG[value as usize] as usize)])
}

/// `dst[i] ^= src[i] * factor`（= C# `SymbolOperations.AddScaled`）。
pub fn add_scaled(destination: &mut [u8], source: &[u8], factor: u8) {
    debug_assert_eq!(destination.len(), source.len());
    if factor == 1 {
        for (d, s) in destination.iter_mut().zip(source.iter()) {
            *d ^= *s;
        }
        return;
    }
    for (d, s) in destination.iter_mut().zip(source.iter()) {
        *d ^= multiply(*s, factor);
    }
}

/// 对应 C# `GaloisMatrix.Invert`：GF(256) 上对 `size x size` 方阵求逆（失败：奇异矩阵）。
pub fn invert(matrix: &[u8], size: usize) -> Result<Vec<u8>, String> {
    if matrix.len() != size * size {
        return Err("Matrix must be square.".to_string());
    }
    let mut working = matrix.to_vec();
    let mut inv = vec![0u8; size * size];
    for i in 0..size {
        inv[i * size + i] = 1;
    }
    for column in 0..size {
        let mut pivot = -1isize;
        for row in column..size {
            if working[row * size + column] != 0 {
                pivot = row as isize;
                break;
            }
        }
        if pivot < 0 {
            return Err("Matrix is singular.".to_string());
        }
        let pivot = pivot as usize;
        if pivot != column {
            swap_rows(&mut working, size, pivot, column);
            swap_rows(&mut inv, size, pivot, column);
        }
        // NormalizeRows
        let pv = working[column * size + column];
        if pv != 1 {
            let scale = inverse(pv)?;
            for i in column..size {
                working[column * size + i] = multiply(working[column * size + i], scale);
            }
            for i in 0..size {
                inv[column * size + i] = multiply(inv[column * size + i], scale);
            }
        }
        // EliminateColumn
        let pivot_row_working = working[column * size..column * size + size].to_vec();
        let pivot_row_inv = inv[column * size..column * size + size].to_vec();
        for row in 0..size {
            if row == column {
                continue;
            }
            let factor = working[row * size + column];
            if factor == 0 {
                continue;
            }
            for i in column..size {
                working[row * size + i] ^= multiply(pivot_row_working[i], factor);
            }
            for i in 0..size {
                inv[row * size + i] ^= multiply(pivot_row_inv[i], factor);
            }
        }
    }
    Ok(inv)
}

fn swap_rows(matrix: &mut [u8], size: usize, left: usize, right: usize) {
    for i in 0..size {
        matrix.swap(left * size + i, right * size + i);
    }
}

/// 对应 C# `GaloisMatrix.MultiplyBySourceRows`。
pub fn multiply_by_source_rows(
    inverse: &[u8],
    size: usize,
    first_source_row: usize,
    source_symbols: &[Vec<u8>],
    destination: &mut [Vec<u8>],
) -> Result<(), String> {
    if destination.len() != size || inverse.len() != size * size {
        return Err("Invalid inverse matrix dimensions.".to_string());
    }
    for output in 0..size {
        for source in 0..source_symbols.len() {
            let factor = inverse[output * size + first_source_row + source];
            add_scaled(&mut destination[output], &source_symbols[source], factor);
        }
    }
    Ok(())
}

const PRIMITIVE_POLYNOMIAL: u16 = 0x11D;

const fn build_exp() -> [u8; 512] {
    let mut exp = [0u8; 512];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= PRIMITIVE_POLYNOMIAL;
        }
        i += 1;
    }
    let mut j = 255usize;
    while j < 512 {
        exp[j] = exp[j - 255];
        j += 1;
    }
    exp
}

const EXP: [u8; 512] = build_exp();

const fn build_log() -> [u8; 256] {
    let exp = build_exp();
    let mut log = [0u8; 256];
    let mut i = 0usize;
    while i < 255 {
        log[exp[i] as usize] = i as u8;
        i += 1;
    }
    log
}

const LOG: [u8; 256] = build_log();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_basics() {
        // C# `GaloisField256.Multiply(0x57, 0x83)` = 49 (0x31)；多项式 0x11D（不是 AES 的 0x11B）
        assert_eq!(multiply(0x57, 0x83), 49);
        assert_eq!(multiply(0x57, 0), 0);
        assert_eq!(multiply(0, 0x57), 0);
        assert_eq!(multiply(0x57, 1), 0x57);
        assert_eq!(alpha_power(0), 1);
        assert_eq!(alpha_power(1), 2);
        assert_eq!(alpha_power(8), 0x1d); // 0x100 ^ 0x11d
        assert_eq!(alpha_power(100), 17); // C# AlphaPower(100)
        assert_eq!(alpha_power(255), alpha_power(0));
        assert_eq!(inverse(0x57).unwrap(), 97); // C# Inverse(0x57)
        assert_eq!(divide(0x57, 0x83).unwrap(), 141); // C# Divide(0x57, 0x83)
        for a in [1u8, 2, 7, 0x57, 0x83, 0xff] {
            assert_eq!(multiply(a, inverse(a).unwrap()), 1);
        }
        assert!(inverse(0).is_err());
        assert!(divide(1, 0).is_err());
    }

    #[test]
    fn galois_matrix_invert_and_multiply() {
        // 4x4 可逆矩阵（C# `GaloisMatrix.Invert` 黄金向量）
        let m = vec![2u8, 1, 0, 0, 0, 3, 1, 0, 0, 0, 4, 1, 1, 0, 0, 5];
        let inv = invert(&m, 4).unwrap();
        // C# 输出：3be2b67777d971ee9977932f5ec177bc
        assert_eq!(
            inv,
            vec![
                0x3b, 0xe2, 0xb6, 0x77, 0x77, 0xd9, 0x71, 0xee, 0x99, 0x77, 0x93, 0x2f, 0x5e, 0xc1,
                0x77, 0xbc
            ]
        );
        // M * inv == I
        let mut prod = vec![0u8; 16];
        for r in 0..4 {
            for c in 0..4 {
                let mut sum = 0u8;
                for k in 0..4 {
                    sum ^= multiply(m[r * 4 + k], inv[k * 4 + c]);
                }
                prod[r * 4 + c] = sum;
            }
        }
        for r in 0..4 {
            for c in 0..4 {
                assert_eq!(prod[r * 4 + c], if r == c { 1 } else { 0 });
            }
        }
        // 奇异矩阵报错
        assert!(invert(&[0u8; 4], 2).is_err());
        // multiply_by_source_rows：单位逆矩阵 → 原样拷贝
        let identity = vec![1u8, 0, 0, 1];
        let srcs = vec![vec![1u8, 2], vec![3u8, 4]];
        let mut dest = vec![vec![0u8; 2], vec![0u8; 2]];
        multiply_by_source_rows(&identity, 2, 0, &srcs, &mut dest).unwrap();
        assert_eq!(dest[0], vec![1, 2]);
        assert_eq!(dest[1], vec![3, 4]);
    }
}
