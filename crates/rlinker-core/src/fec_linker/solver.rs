//! 对应 C# `linker.fec.Internal.LinearSystemSolver`。

use super::galois;

/// 对应 C# `LinearSystemSolver.TrySolve`：求解 `rowCount x unknownCount` 线性方程组（GF(256)）。
/// 成功返回按未知量下标排好的 `unknown_count` 个符号。
pub fn try_solve(
    matrix: &mut [u8],
    row_count: usize,
    unknown_count: usize,
    values: &mut [u8],
    symbol_size: usize,
) -> Result<Option<Vec<Vec<u8>>>, String> {
    if row_count < unknown_count {
        return Ok(None);
    }
    if matrix.len() != row_count * unknown_count {
        return Err("Invalid matrix dimensions.".to_string());
    }
    if values.len() != row_count * symbol_size {
        return Err("Invalid value dimensions.".to_string());
    }
    let mut pivot_columns = vec![0usize; unknown_count];
    if !try_solve_in_place(
        matrix,
        row_count,
        unknown_count,
        values,
        symbol_size,
        &mut pivot_columns,
    )? {
        return Ok(None);
    }
    let mut symbols: Vec<Vec<u8>> = vec![Vec::new(); unknown_count];
    for row in 0..unknown_count {
        symbols[pivot_columns[row]] = values[row * symbol_size..(row + 1) * symbol_size].to_vec();
    }
    Ok(Some(symbols))
}

/// 对应 C# `LinearSystemSolver.TrySolveInPlace`（高斯消元，原地修改 matrix / values）。
pub fn try_solve_in_place(
    matrix: &mut [u8],
    row_count: usize,
    unknown_count: usize,
    values: &mut [u8],
    symbol_size: usize,
    pivot_columns: &mut [usize],
) -> Result<bool, String> {
    if row_count < unknown_count {
        return Ok(false);
    }
    if matrix.len() != row_count * unknown_count {
        return Err("Invalid matrix dimensions.".to_string());
    }
    if values.len() != row_count * symbol_size {
        return Err("Invalid value dimensions.".to_string());
    }
    if pivot_columns.len() < unknown_count {
        return Err("Pivot column buffer is too small.".to_string());
    }

    let mut rank = 0usize;
    for column in 0..unknown_count {
        if rank >= row_count {
            break;
        }
        // FindPivot
        let mut pivot = -1isize;
        for row in rank..row_count {
            if matrix[row * unknown_count + column] != 0 {
                pivot = row as isize;
                break;
            }
        }
        if pivot < 0 {
            continue;
        }
        let pivot = pivot as usize;
        if pivot != rank {
            swap_rows(matrix, values, unknown_count, symbol_size, pivot, rank);
        }
        // NormalizeRow
        let row_start = rank * unknown_count;
        let pv = matrix[row_start + column];
        if pv != 1 {
            let inv = galois::inverse(pv)?;
            for c in column..unknown_count {
                matrix[row_start + c] = galois::multiply(matrix[row_start + c], inv);
            }
            for i in 0..symbol_size {
                values[rank * symbol_size + i] = galois::multiply(values[rank * symbol_size + i], inv);
            }
        }
        // EliminateColumn
        let pivot_matrix = matrix[row_start..row_start + unknown_count].to_vec();
        let pivot_value = values[rank * symbol_size..(rank + 1) * symbol_size].to_vec();
        for row in 0..row_count {
            if row == rank {
                continue;
            }
            let factor = matrix[row * unknown_count + column];
            if factor == 0 {
                continue;
            }
            for c in column..unknown_count {
                matrix[row * unknown_count + c] ^=
                    galois::multiply(pivot_matrix[c], factor);
            }
            for i in 0..symbol_size {
                values[row * symbol_size + i] ^=
                    galois::multiply(pivot_value[i], factor);
            }
        }
        pivot_columns[rank] = column;
        rank += 1;
    }
    Ok(rank >= unknown_count)
}

fn swap_rows(
    matrix: &mut [u8],
    values: &mut [u8],
    column_count: usize,
    symbol_size: usize,
    left: usize,
    right: usize,
) {
    for i in 0..column_count {
        matrix.swap(left * column_count + i, right * column_count + i);
    }
    for i in 0..symbol_size {
        values.swap(left * symbol_size + i, right * symbol_size + i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solve_small_system() {
        // 3x3 单位阵 → 解 = 原值
        let mut m = vec![1u8, 0, 0, 0, 1, 0, 0, 0, 1];
        let mut v = vec![10u8, 20, 30];
        let out = try_solve(&mut m, 3, 3, &mut v, 1).unwrap().unwrap();
        assert_eq!(out, vec![vec![10u8], vec![20u8], vec![30u8]]);

        // 2x2：[[1,1],[1,2]] * [x0,x1] = [3, 5]（GF(0x11D)）→ C# 黄金值 (1, 2)
        let mut m2 = vec![1u8, 1, 1, 2];
        let mut v2 = vec![3u8, 5];
        let out2 = try_solve(&mut m2, 2, 2, &mut v2, 1).unwrap().unwrap();
        assert_eq!(out2[0][0], 1);
        assert_eq!(out2[1][0], 2);

        // 行数不足 → None（C# 先判 rowCount<unknownCount）
        let mut m3 = vec![1u8, 0];
        let mut v3 = vec![1u8];
        assert!(try_solve(&mut m3, 1, 2, &mut v3, 1).unwrap().is_none());
        // 维度错 → Err
        assert!(try_solve(&mut [0u8; 3], 2, 2, &mut [0u8; 2], 1).is_err());
    }
}
