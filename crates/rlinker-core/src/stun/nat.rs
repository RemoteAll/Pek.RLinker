//! NAT 行为分类与 P2P 成功概率估算（对齐 linker `StunNat*` / `StunP2PSuccessEstimator`）。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingBehavior {
    Unknown,
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
    NotNated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilteringBehavior {
    Unknown,
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pEstimate {
    /// 成功概率（0-100）
    pub score: u8,
    pub reason: &'static str,
}

/// 依据映射/过滤行为估算 UDP 打洞成功概率。
///
/// `is_ipv6`：反射公网端点为 IPv6 时直接 100（无 NAT）。
pub fn estimate_p2p(
    is_ipv6: bool,
    mapping: MappingBehavior,
    filtering: FilteringBehavior,
) -> Option<P2pEstimate> {
    if is_ipv6 {
        return Some(P2pEstimate {
            score: 100,
            reason: "IPv6 public endpoint; direct P2P expected if host firewall allows it.",
        });
    }
    if mapping == MappingBehavior::NotNated {
        return Some(P2pEstimate {
            score: 100,
            reason: "No NAT detected; direct P2P expected if host firewall allows it.",
        });
    }
    if mapping == MappingBehavior::Unknown || filtering == FilteringBehavior::Unknown {
        return None;
    }
    use FilteringBehavior as F;
    use MappingBehavior as M;
    let (score, reason) = match (mapping, filtering) {
        (M::EndpointIndependent, F::EndpointIndependent) => (
            95,
            "Endpoint-independent mapping and filtering are highly favorable for UDP hole punching.",
        ),
        (M::EndpointIndependent, F::AddressDependent) => (
            85,
            "Endpoint-independent mapping is favorable; address-dependent filtering usually works with coordinated simultaneous sends.",
        ),
        (M::EndpointIndependent, F::AddressAndPortDependent) => (
            70,
            "Endpoint-independent mapping preserves the public endpoint, but address-and-port filtering requires accurate simultaneous punching.",
        ),
        (M::AddressDependent, F::EndpointIndependent) => (
            75,
            "Filtering is permissive, but address-dependent mapping may change the public endpoint for different peer addresses.",
        ),
        (M::AddressDependent, F::AddressDependent) => (
            60,
            "Both mapping and filtering depend on peer address; punching can work with coordination but is less reliable.",
        ),
        (M::AddressDependent, F::AddressAndPortDependent) => (
            45,
            "Address-dependent mapping plus strict filtering makes direct punching fragile.",
        ),
        (M::AddressAndPortDependent, F::EndpointIndependent) => (
            35,
            "Address-and-port-dependent mapping is symmetric-NAT-like; direct P2P often needs relay fallback.",
        ),
        (M::AddressAndPortDependent, F::AddressDependent) => (
            20,
            "Symmetric-NAT-like mapping with address-dependent filtering has a low direct punching success chance.",
        ),
        (M::AddressAndPortDependent, F::AddressAndPortDependent) => (
            10,
            "Symmetric-NAT-like mapping and strict filtering usually require a relay.",
        ),
        _ => return None,
    };
    Some(P2pEstimate { score, reason })
}

/// C# `StunNatMappingBehavior` 的枚举名（`P2PSummary` 里 `ToString()` 出来的就是它）。
pub fn mapping_name(m: MappingBehavior) -> &'static str {
    match m {
        MappingBehavior::Unknown => "Unknown",
        MappingBehavior::NotNated => "NotNated",
        MappingBehavior::EndpointIndependent => "EndpointIndependent",
        MappingBehavior::AddressDependent => "AddressDependent",
        MappingBehavior::AddressAndPortDependent => "AddressAndPortDependent",
    }
}

/// C# `StunNatFilteringBehavior` 的枚举名。
pub fn filtering_name(f: FilteringBehavior) -> &'static str {
    match f {
        FilteringBehavior::Unknown => "Unknown",
        FilteringBehavior::EndpointIndependent => "EndpointIndependent",
        FilteringBehavior::AddressDependent => "AddressDependent",
        FilteringBehavior::AddressAndPortDependent => "AddressAndPortDependent",
    }
}

/// C# `StunNatBehaviorResult.P2PSummary`：
/// `{MappingBehavior}/{FilteringBehavior}/{IPV4|IPV6|UNKNOWN}-{EstimatedP2PSuccessRate ?? 0}%`。
///
/// `reflexive_is_ipv6` = `Binding.ReflexiveEndPoint?.Address.AddressFamily`（`None` → `UNKNOWN`）；
/// `success_rate` = `StunP2PSuccessEstimator.Estimate(...)` 的 `SuccessRate`（`None` → 0）。
pub fn p2p_summary(
    mapping: MappingBehavior,
    filtering: FilteringBehavior,
    reflexive_is_ipv6: Option<bool>,
    success_rate: Option<u8>,
) -> String {
    let family = match reflexive_is_ipv6 {
        Some(true) => "IPV6",
        Some(false) => "IPV4",
        None => "UNKNOWN",
    };
    format!(
        "{}/{}/{}-{}%",
        mapping_name(mapping),
        filtering_name(filtering),
        family,
        success_rate.unwrap_or(0)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_and_not_nated_are_100() {
        assert_eq!(
            estimate_p2p(true, MappingBehavior::Unknown, FilteringBehavior::Unknown)
                .unwrap()
                .score,
            100
        );
        assert_eq!(
            estimate_p2p(false, MappingBehavior::NotNated, FilteringBehavior::EndpointIndependent)
                .unwrap()
                .score,
            100
        );
    }

    #[test]
    fn symmetric_is_low() {
        let e = estimate_p2p(
            false,
            MappingBehavior::AddressAndPortDependent,
            FilteringBehavior::AddressAndPortDependent,
        )
        .unwrap();
        assert_eq!(e.score, 10);
    }

    #[test]
    fn unknown_returns_none() {
        assert!(estimate_p2p(
            false,
            MappingBehavior::Unknown,
            FilteringBehavior::EndpointIndependent
        )
        .is_none());
    }

    #[test]
    fn p2p_summary_matches_csharp_shape() {
        assert_eq!(
            p2p_summary(
                MappingBehavior::EndpointIndependent,
                FilteringBehavior::EndpointIndependent,
                Some(false),
                Some(95)
            ),
            "EndpointIndependent/EndpointIndependent/IPV4-95%"
        );
        // 概率为 None → 0；地址族 None → UNKNOWN（C# `?? 0` / `_ => "UNKNOWN"`）
        assert_eq!(
            p2p_summary(MappingBehavior::Unknown, FilteringBehavior::Unknown, None, None),
            "Unknown/Unknown/UNKNOWN-0%"
        );
        assert_eq!(
            p2p_summary(MappingBehavior::NotNated, FilteringBehavior::Unknown, Some(true), Some(100)),
            "NotNated/Unknown/IPV6-100%"
        );
        // ★ P2PSummary 恒带 `%`（`$"...-{rate ?? 0}%"`），与 C# `TunnelNetInfo.Nat` 的默认值
        // `"Unknown/Unknown/IPV4-0"`（无 `%`）**只差最后那个百分号** —— 别当成同一个串
        assert_eq!(
            p2p_summary(MappingBehavior::Unknown, FilteringBehavior::Unknown, Some(false), None),
            "Unknown/Unknown/IPV4-0%"
        );
        assert_eq!(crate::net_info::NAT_UNKNOWN, "Unknown/Unknown/IPV4-0");
    }}
