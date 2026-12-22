//! 对应 C# `linker.fec.Internal.SymbolOperations`（C# 里大量 SIMD 分支只是提速，语义如下）。
//!
//! 语义与 C# 标量分支（`*Scalar`）逐字节相同：
//! `Xor`、`AddScaled`、`ScaleTo`、`ScaleToPadded`、`AddScaledPadded`、`MultiplyInPlace`。

use super::galois;

/// 对应 C# `SymbolOperations.Xor`：长度不等报错，`destination ^= source`。
pub fn xor(destination: &mut [u8], source: &[u8]) -> Result<(), String> {
    if destination.len() != source.len() {
        return Err("Source and destination lengths must match.".to_string());
    }
    for (d, s) in destination.iter_mut().zip(source.iter()) {
        *d ^= *s;
    }
    Ok(())
}

/// 对应 C# `SymbolOperations.AddScaled`：长度不等报错，`destination[i] ^= source[i] * coefficient`。
pub fn add_scaled(
    destination: &mut [u8],
    source: &[u8],
    coefficient: u8,
) -> Result<(), String> {
    if destination.len() != source.len() {
        return Err("Source and destination lengths must match.".to_string());
    }
    if coefficient == 0 {
        return Ok(());
    }
    if coefficient == 1 {
        return xor(destination, source);
    }
    for (d, s) in destination.iter_mut().zip(source.iter()) {
        *d ^= galois::multiply(*s, coefficient);
    }
    Ok(())
}

/// 对应 C# `SymbolOperations.ScaleTo`：长度不等报错，`destination = source * coefficient`。
pub fn scale_to(destination: &mut [u8], source: &[u8], coefficient: u8) -> Result<(), String> {
    if destination.len() != source.len() {
        return Err("Source and destination lengths must match.".to_string());
    }
    if destination.is_empty() {
        return Ok(());
    }
    if coefficient == 0 {
        destination.fill(0);
        return Ok(());
    }
    if coefficient == 1 {
        destination.copy_from_slice(source);
        return Ok(());
    }
    for (d, s) in destination.iter_mut().zip(source.iter()) {
        *d = galois::multiply(*s, coefficient);
    }
    Ok(())
}

/// 对应 C# `SymbolOperations.ScaleToPadded`：`source` 不能比 `destination` 长；尾部清零。
pub fn scale_to_padded(
    destination: &mut [u8],
    source: &[u8],
    coefficient: u8,
) -> Result<(), String> {
    if source.len() > destination.len() {
        return Err("Source cannot be longer than destination.".to_string());
    }
    if source.is_empty() {
        destination.fill(0);
        return Ok(());
    }
    let len = source.len();
    let (head, tail) = destination.split_at_mut(len);
    scale_to(head, source, coefficient)?;
    tail.fill(0);
    Ok(())
}

/// 对应 C# `SymbolOperations.AddScaledPadded`：`source` 不能比 `destination` 长；只处理前缀。
pub fn add_scaled_padded(
    destination: &mut [u8],
    source: &[u8],
    coefficient: u8,
) -> Result<(), String> {
    if source.len() > destination.len() {
        return Err("Source cannot be longer than destination.".to_string());
    }
    if source.is_empty() {
        return Ok(());
    }
    add_scaled(&mut destination[..source.len()], source, coefficient)
}

/// 对应 C# `SymbolOperations.MultiplyInPlace`：原地乘以 `coefficient`。
pub fn multiply_in_place(value: &mut [u8], coefficient: u8) {
    if coefficient == 0 {
        value.fill(0);
        return;
    }
    if coefficient == 1 {
        return;
    }
    for b in value.iter_mut() {
        *b = galois::multiply(*b, coefficient);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_and_scale_match_csharp_semantics() {
        let mut d = vec![1u8, 2, 3];
        xor(&mut d, &[0x10, 0x20, 0x30]).unwrap();
        assert_eq!(d, vec![0x11, 0x22, 0x33]);
        assert!(xor(&mut d, &[0]).is_err());

        let mut out = vec![0u8; 3];
        scale_to(&mut out, &[1, 2, 3], 0).unwrap();
        assert_eq!(out, vec![0, 0, 0]);
        scale_to(&mut out, &[1, 2, 3], 1).unwrap();
        assert_eq!(out, vec![1, 2, 3]);
        // 系数 2（多项式 0x11D）：2*0x80 = 0x1d? 校验与 multiply 一致
        scale_to(&mut out, &[1, 2, 3], 2).unwrap();
        assert_eq!(out, vec![2, 4, 6]);

        let mut padded = vec![0xffu8; 4];
        scale_to_padded(&mut padded, &[1, 2], 1).unwrap();
        assert_eq!(padded, vec![1, 2, 0, 0]);

        let mut padded2 = vec![0xffu8; 4];
        add_scaled_padded(&mut padded2, &[1, 2], 1).unwrap();
        assert_eq!(padded2, vec![0xfe, 0xfd, 0xff, 0xff]);
        assert!(add_scaled_padded(&mut padded2, &[1, 2, 3, 4, 5], 1).is_err());

        let mut v = vec![1u8, 2];
        multiply_in_place(&mut v, 0);
        assert_eq!(v, vec![0, 0]);
        let mut v2 = vec![1u8, 2];
        multiply_in_place(&mut v2, 1);
        assert_eq!(v2, vec![1, 2]);
    }
}
