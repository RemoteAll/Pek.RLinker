//! 对应 C# `linker.fec.Internal.FecGenerators`（RFC 6330 的 Rand / Deg / Tuple）。

use super::params::FecParameters;
use super::tables;

/// 度分布累计表（C# `DegreeDistribution`）。
const DEGREE_DISTRIBUTION: [u32; 31] = [
    0, 5243, 529531, 704294, 791675, 844104, 879057, 904023, 922747, 937311, 948962, 958494, 966438,
    973160, 978921, 983914, 988283, 992138, 995565, 998631, 1001391, 1003887, 1006157, 1008229,
    1010129, 1011876, 1013490, 1014983, 1016370, 1017662, 1048576,
];

/// 对应 C# `FecTuple(D, A, B, D1, A1, B1)`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecTuple {
    pub d: usize,
    pub a: usize,
    pub b: usize,
    pub d1: usize,
    pub a1: usize,
    pub b1: usize,
}

/// 对应 C# `FecGenerators.Rand`。
pub fn rand(y: u32, i: usize, m: u32) -> Result<u32, String> {
    if i >= 256 {
        return Err("The FEC Rand index must be in [0, 255].".to_string());
    }
    if m == 0 {
        return Err("The modulo value must be positive.".to_string());
    }
    let ii = i as u32;
    let x0 = (y.wrapping_add(ii) & 0xff) as usize;
    let x1 = ((y >> 8).wrapping_add(ii) & 0xff) as usize;
    let x2 = ((y >> 16).wrapping_add(ii) & 0xff) as usize;
    let x3 = ((y >> 24).wrapping_add(ii) & 0xff) as usize;
    Ok((tables::V0[x0] ^ tables::V1[x1] ^ tables::V2[x2] ^ tables::V3[x3]) % m)
}

/// 对应 C# `FecGenerators.Deg`。
pub fn deg(v: u32, w: usize) -> Result<usize, String> {
    if v >= 1_048_576 {
        return Err("The degree input must be less than 2^20.".to_string());
    }
    for d in 1..DEGREE_DISTRIBUTION.len() {
        if v < DEGREE_DISTRIBUTION[d] {
            return Ok(d.min(w.saturating_sub(2)));
        }
    }
    Err("Invalid FEC degree distribution.".to_string())
}

/// 对应 C# `FecGenerators.Tuple`。
pub fn tuple(parameters: &FecParameters, internal_symbol_id: u32) -> Result<FecTuple, String> {
    let j = parameters.j as u32;
    let mut a = 53_591u32.wrapping_add(j.wrapping_mul(997));
    if a & 1 == 0 {
        a = a.wrapping_add(1);
    }
    let b = 10_267u32.wrapping_mul(j.wrapping_add(1));
    let y = b.wrapping_add(internal_symbol_id.wrapping_mul(a));
    let v = rand(y, 0, 1 << 20)?;
    let d = deg(v, parameters.w)?;
    let lt_a = 1 + rand(y, 1, (parameters.w - 1) as u32)? as usize;
    let lt_b = rand(y, 2, parameters.w as u32)? as usize;
    let d1 = if d < 4 {
        2 + rand(internal_symbol_id, 3, 2)? as usize
    } else {
        2
    };
    let pi_a = 1 + rand(internal_symbol_id, 4, (parameters.p1() - 1) as u32)? as usize;
    let pi_b = rand(internal_symbol_id, 5, parameters.p1() as u32)? as usize;
    Ok(FecTuple {
        d,
        a: lt_a,
        b: lt_b,
        d1,
        a1: pi_a,
        b1: pi_b,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rand_deg_tuple_basics() {
        // Rand 与 C# 同源：V0..V3 查表
        let r = rand(12345, 0, 1000).unwrap();
        assert!(r < 1000);
        assert!(rand(1, 256, 10).is_err());
        assert!(rand(1, 0, 0).is_err());
        // Deg 边界
        assert_eq!(deg(0, 17).unwrap(), 1.min(15));
        assert!(deg(1_048_576, 17).is_err());

        // K=10 → K'=10, J=254, S=7, H=10, W=17
        let p = FecParameters::for_source_symbol_count(10).unwrap();
        let t = tuple(&p, 0).unwrap();
        assert!(t.d >= 1 && t.d <= 15);
        assert!(t.a >= 1 && t.b < p.w);
        assert!(t.d1 == 2 || (t.d1 >= 2 && t.d1 <= 3));
        assert!(t.a1 >= 1 && t.a1 < p.p1());
        assert!(t.b1 < p.p1());
    }
}
