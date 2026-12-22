//! 对应 C# `linker.fec.Internal.FecParameters`（RFC 6330 参数）。

use super::tables;

/// `K' / J / S / H / W`（C# `FecParameters` record struct 的字段顺序）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecParameters {
    pub k_prime: usize,
    pub j: usize,
    pub s: usize,
    pub h: usize,
    pub w: usize,
}

impl FecParameters {
    /// `L = K' + S + H`
    pub fn l(&self) -> usize {
        self.k_prime + self.s + self.h
    }
    /// `P = L - W`
    pub fn p(&self) -> usize {
        self.l() - self.w
    }
    /// `P1 = PrimeAtLeast(P)`
    pub fn p1(&self) -> usize {
        prime_at_least(self.p())
    }
    /// `U = P - H`
    pub fn u(&self) -> usize {
        self.p() - self.h
    }
    /// `B = W - S`
    pub fn b(&self) -> usize {
        self.w - self.s
    }

    /// 对应 C# `FecParameters.ForSourceSymbolCount`。
    pub fn for_source_symbol_count(source_symbol_count: usize) -> Result<Self, String> {
        if source_symbol_count < 1 {
            return Err("Source symbol count must be positive.".to_string());
        }
        for &(kp, j, s, h, w) in tables::PARAMETERS.iter() {
            if kp as usize >= source_symbol_count {
                return Ok(Self {
                    k_prime: kp as usize,
                    j: j as usize,
                    s: s as usize,
                    h: h as usize,
                    w: w as usize,
                });
            }
        }
        Err(format!(
            "This compact frame format supports at most {} source symbols per block.",
            super::MAX_SOURCE_SYMBOLS_PER_BLOCK
        ))
    }
}

fn prime_at_least(value: usize) -> usize {
    let mut candidate = value.max(2);
    while !is_prime(candidate) {
        candidate += 1;
    }
    candidate
}

fn is_prime(value: usize) -> bool {
    if value < 2 {
        return false;
    }
    if value == 2 {
        return true;
    }
    if value & 1 == 0 {
        return false;
    }
    let mut divisor = 3usize;
    while divisor * divisor <= value {
        if value % divisor == 0 {
            return false;
        }
        divisor += 2;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_lookup() {
        let p = FecParameters::for_source_symbol_count(1).unwrap();
        // ParameterTable[0] = (10, 254, 7, 10, 17)
        assert_eq!(p.k_prime, 10);
        assert_eq!(p.j, 254);
        assert_eq!(p.s, 7);
        assert_eq!(p.h, 10);
        assert_eq!(p.w, 17);
        assert_eq!(p.l(), 27);
        assert_eq!(p.p(), 10);
        assert_eq!(p.p1(), 11);
        assert_eq!(p.u(), 0);
        assert_eq!(p.b(), 10);
        // K=10 → K'=10（第一个 K' >= 10 的表项）
        assert_eq!(FecParameters::for_source_symbol_count(10).unwrap().k_prime, 10);
        // K=11 → 下一个表项 K'=12
        assert_eq!(FecParameters::for_source_symbol_count(11).unwrap().k_prime, 12);
        assert!(FecParameters::for_source_symbol_count(0).is_err());
    }
}
