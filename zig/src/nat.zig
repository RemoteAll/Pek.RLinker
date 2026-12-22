//! NAT 行为分类与 P2P 成功概率估算（对齐 Rust `rlinker-core::stun::nat` / linker `StunP2PSuccessEstimator`）。

pub const MappingBehavior = enum {
    unknown,
    endpoint_independent,
    address_dependent,
    address_and_port_dependent,
    not_nated,
};

pub const FilteringBehavior = enum {
    unknown,
    endpoint_independent,
    address_dependent,
    address_and_port_dependent,
};

pub const P2pEstimate = struct {
    /// 成功概率（0-100）
    score: u8,
    reason: []const u8,
};

/// 依据映射/过滤行为估算 UDP 打洞成功概率。
/// `is_ipv6`：反射公网端点为 IPv6 时直接 100（无 NAT）。
pub fn estimateP2p(
    is_ipv6: bool,
    mapping: MappingBehavior,
    filtering: FilteringBehavior,
) ?P2pEstimate {
    if (is_ipv6) {
        return .{
            .score = 100,
            .reason = "IPv6 public endpoint; direct P2P expected if host firewall allows it.",
        };
    }
    if (mapping == .not_nated) {
        return .{
            .score = 100,
            .reason = "No NAT detected; direct P2P expected if host firewall allows it.",
        };
    }
    if (mapping == .unknown or filtering == .unknown) return null;
    const M = MappingBehavior;
    const F = FilteringBehavior;
    const r = struct {
        fn of(s: u8, why: []const u8) P2pEstimate {
            return .{ .score = s, .reason = why };
        }
    };
    return switch (mapping) {
        M.endpoint_independent => switch (filtering) {
            F.endpoint_independent => r.of(95, "Endpoint-independent mapping and filtering are highly favorable for UDP hole punching."),
            F.address_dependent => r.of(85, "Endpoint-independent mapping is favorable; address-dependent filtering usually works with coordinated simultaneous sends."),
            F.address_and_port_dependent => r.of(70, "Endpoint-independent mapping preserves the public endpoint, but address-and-port filtering requires accurate simultaneous punching."),
            F.unknown => null,
        },
        M.address_dependent => switch (filtering) {
            F.endpoint_independent => r.of(75, "Filtering is permissive, but address-dependent mapping may change the public endpoint for different peer addresses."),
            F.address_dependent => r.of(60, "Both mapping and filtering depend on peer address; punching can work with coordination but is less reliable."),
            F.address_and_port_dependent => r.of(45, "Address-dependent mapping plus strict filtering makes direct punching fragile."),
            F.unknown => null,
        },
        M.address_and_port_dependent => switch (filtering) {
            F.endpoint_independent => r.of(35, "Address-and-port-dependent mapping is symmetric-NAT-like; direct P2P often needs relay fallback."),
            F.address_dependent => r.of(20, "Symmetric-NAT-like mapping with address-dependent filtering has a low direct punching success chance."),
            F.address_and_port_dependent => r.of(10, "Symmetric-NAT-like mapping and strict filtering usually require a relay."),
            F.unknown => null,
        },
        M.unknown, M.not_nated => null,
    };
}

const testing = @import("std").testing;

test "nat: ipv6 / not_nated = 100" {
    try testing.expectEqual(@as(u8, 100), estimateP2p(true, .unknown, .unknown).?.score);
    try testing.expectEqual(@as(u8, 100), estimateP2p(false, .not_nated, .endpoint_independent).?.score);
}

test "nat: table scores" {
    try testing.expectEqual(@as(u8, 95), estimateP2p(false, .endpoint_independent, .endpoint_independent).?.score);
    try testing.expectEqual(@as(u8, 85), estimateP2p(false, .endpoint_independent, .address_dependent).?.score);
    try testing.expectEqual(@as(u8, 70), estimateP2p(false, .endpoint_independent, .address_and_port_dependent).?.score);
    try testing.expectEqual(@as(u8, 75), estimateP2p(false, .address_dependent, .endpoint_independent).?.score);
    try testing.expectEqual(@as(u8, 60), estimateP2p(false, .address_dependent, .address_dependent).?.score);
    try testing.expectEqual(@as(u8, 45), estimateP2p(false, .address_dependent, .address_and_port_dependent).?.score);
    try testing.expectEqual(@as(u8, 35), estimateP2p(false, .address_and_port_dependent, .endpoint_independent).?.score);
    try testing.expectEqual(@as(u8, 20), estimateP2p(false, .address_and_port_dependent, .address_dependent).?.score);
    try testing.expectEqual(@as(u8, 10), estimateP2p(false, .address_and_port_dependent, .address_and_port_dependent).?.score);
    try testing.expect(estimateP2p(false, .unknown, .endpoint_independent) == null);
    try testing.expect(estimateP2p(false, .endpoint_independent, .unknown) == null);
}
