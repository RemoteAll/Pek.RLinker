//! 对应 C# `linker.messenger.access`（`AccessMessengerIds` 3003~3010）与 `linker.messenger.api` 的 4 个 DTO。
//!
//! | id | 名字 | 载荷 |
//! |---|---|---|
//! | 3003 / 3004 | `Access` / `AccessForward` | `AccessUpdateInfo`(3：FromMachineId/ToMachineId/Access u64) |
//! | 3005 / 3006 | `AccessUpdate` / `AccessUpdateForward` | `AccessUpdateInfo`(3) |
//! | 3007 / 3008 | `SetApiPassword` / `SetApiPasswordForward` | 3007 收 `string(password)`；3008 收 `ApiPasswordUpdateInfo`(2) |
//! | 3009 / 3010 | `AccessStrUpdate` / `AccessStrUpdateForward` | `AccessBitsUpdateInfo`(4：…/Access `BitArray`/FullAccess) |
//!
//! ★ `BitArray` 的 MemoryPack 布局（实测 MemoryPack 1.21.3，见 `artifacts/bitscheck`）：
//! `object_header(2)` + `i32 Length` + `i32 字数(= 4 × ceil(Length/32))` + 该数量的 `i32`（小端，位序按 .NET `BitArray`）。
//! **C# 写出的后面 3/4 的 word 是未初始化内存**（实测 `len64` 那组里出现 `082304cef77f0000` 这种指针值），
//! 所以：写侧我们一律补 0；读侧照 `count` 读完但只认前 `ceil(Length/32)` 个 word。

use crate::memorypack::{MpReader, MpWriter};

/// C# `AccessMessengerIds`。
pub const ACCESS_MIN: u16 = 3000;
pub const ACCESS: u16 = 3003;
pub const ACCESS_FORWARD: u16 = 3004;
pub const ACCESS_UPDATE: u16 = 3005;
pub const ACCESS_UPDATE_FORWARD: u16 = 3006;
pub const SET_API_PASSWORD: u16 = 3007;
pub const SET_API_PASSWORD_FORWARD: u16 = 3008;
pub const ACCESS_STR_UPDATE: u16 = 3009;
pub const ACCESS_STR_UPDATE_FORWARD: u16 = 3010;
pub const ACCESS_MAX: u16 = 3099;

/// C# `AccessValue` 枚举项数（`NetManager=0` … `UpgradeReverseNode=65`）：
/// `AccessStore.AccessBits` 默认长度 = `Accesss.Count`。
pub const ACCESS_VALUE_COUNT: usize = 66;

/// C# `linker.messenger.api.AccessValue`（`Config.cs`）：值是 **BitArray 位下标**。
///
/// 照抄枚举名与顺序（0..=65），别处只用下标做 `has_access`。
pub mod access_value {
    pub const NET_MANAGER: i32 = 0;
    pub const FULL_MANAGER: i32 = 1;
    pub const CONFIG: i32 = 2;
    pub const LOGGER_SHOW: i32 = 3;
    pub const LOGGER_LEVEL: i32 = 4;
    pub const RENAME_SELF: i32 = 5;
    pub const RENAME_OTHER: i32 = 6;
    pub const EXTERNAL_SHOW: i32 = 7;
    pub const UPDATE_SELF: i32 = 8;
    pub const UPDATE_OTHER: i32 = 9;
    pub const UPDATE_SERVER: i32 = 10;
    pub const TUNTAP_STATUS_SELF: i32 = 11;
    pub const TUNTAP_STATUS_OTHER: i32 = 12;
    pub const TUNTAP_CHANGE_SELF: i32 = 13;
    pub const TUNTAP_CHANGE_OTHER: i32 = 14;
    pub const FORWARD_SHOW_SELF: i32 = 15;
    pub const FORWARD_SHOW_OTHER: i32 = 16;
    pub const FORWARD_SELF: i32 = 17;
    pub const FORWARD_OTHER: i32 = 18;
    pub const REBOOT: i32 = 19;
    pub const REMOVE: i32 = 20;
    pub const TUNNEL_CHANGE_SELF: i32 = 21;
    pub const TUNNEL_CHANGE_OTHER: i32 = 22;
    pub const TUNNEL_REMOVE: i32 = 23;
    pub const API: i32 = 24;
    pub const WEB: i32 = 25;
    pub const EXPORT: i32 = 26;
    pub const ACCESS: i32 = 27;
    pub const TRANSPORT: i32 = 28;
    pub const ACTION: i32 = 29;
    pub const REVERSE_FLOW: i32 = 30;
    pub const RELAY_FLOW: i32 = 31;
    pub const SIGNIN_FLOW: i32 = 32;
    pub const FLOW: i32 = 33;
    pub const SYNC: i32 = 34;
    pub const LEASE: i32 = 35;
    pub const SOCKS5_STATUS_SELF: i32 = 36;
    pub const SOCKS5_STATUS_OTHER: i32 = 37;
    pub const SOCKS5_CHANGE_SELF: i32 = 38;
    pub const SOCKS5_CHANGE_OTHER: i32 = 39;
    pub const GROUP: i32 = 40;
    pub const SET_API_PASSWORD: i32 = 41;
    pub const SET_API_PASSWORD_OTHER: i32 = 42;
    pub const CDKEY: i32 = 43;
    pub const FIREWALL_SELF: i32 = 44;
    pub const FIREWALL_OTHER: i32 = 45;
    pub const WAKEUP_SELF: i32 = 46;
    pub const WAKEUP_OTHER: i32 = 47;
    pub const ACTION_OTHER: i32 = 48;
    pub const WHITE_LIST: i32 = 49;
    pub const FORWARD_FLOW: i32 = 50;
    pub const SOCKS5_FLOW: i32 = 51;
    pub const TUNNEL_FLOW: i32 = 52;
    pub const IMPORT_RELAY_NODE: i32 = 53;
    pub const REMOVE_RELAY_NODE: i32 = 54;
    pub const UPDATE_RELAY_NODE: i32 = 55;
    pub const SHARE_RELAY_NODE: i32 = 56;
    pub const REBOOT_RELAY_NODE: i32 = 57;
    pub const UPGRADE_RELAY_NODE: i32 = 58;
    pub const FULL_LIST: i32 = 59;
    pub const IMPORT_REVERSE_NODE: i32 = 60;
    pub const REMOVE_REVERSE_NODE: i32 = 61;
    pub const UPDATE_REVERSE_NODE: i32 = 62;
    pub const SHARE_REVERSE_NODE: i32 = 63;
    pub const REBOOT_REVERSE_NODE: i32 = 64;
    pub const UPGRADE_REVERSE_NODE: i32 = 65;
}

/// C# `[AccessDisplay("…")]` 的显示文本（`(下标, 枚举名, 中文名)`，`/api/access/getaccesss` 用得上）。
pub const ACCESS_TEXTS: [(i32, &str, &str); ACCESS_VALUE_COUNT] = [
    (0, "NetManager", "简单管理"),
    (1, "FullManager", "专业管理"),
    (2, "Config", "服务器配置"),
    (3, "LoggerShow", "日志列表"),
    (4, "LoggerLevel", "日志配置"),
    (5, "RenameSelf", "修改本机设备名"),
    (6, "RenameOther", "修改所有设备名"),
    (7, "ExternalShow", "显示公网信息"),
    (8, "UpdateSelf", "升级本机"),
    (9, "UpdateOther", "升级所有设备"),
    (10, "UpdateServer", "升级服务器"),
    (11, "TuntapStatusSelf", "开关本机网卡"),
    (12, "TuntapStatusOther", "开关所有网卡"),
    (13, "TuntapChangeSelf", "修改本机网卡"),
    (14, "TuntapChangeOther", "修改所有网卡"),
    (15, "ForwardShowSelf", "显示本机端口转发"),
    (16, "ForwardShowOther", "显示所有设备端口转发"),
    (17, "ForwardSelf", "配置本机端口转发"),
    (18, "ForwardOther", "配置所有设备端口转发"),
    (19, "Reboot", "重启其它设备"),
    (20, "Remove", "删除其它设备"),
    (21, "TunnelChangeSelf", "修改本机网关"),
    (22, "TunnelChangeOther", "修改所有设备网关"),
    (23, "TunnelRemove", "删除隧道连接"),
    (24, "Api", "开启管理API"),
    (25, "Web", "开启管理网页"),
    (26, "Export", "导出配置"),
    (27, "Access", "修改权限"),
    (28, "Transport", "修改打洞协议"),
    (29, "Action", "修改本机验证参数"),
    (30, "ReverseFlow", "查看内网穿透流量"),
    (31, "RelayFlow", "查看中继流量"),
    (32, "SigninFlow", "查看信标流量"),
    (33, "Flow", "查看流量"),
    (34, "Sync", "同步配置"),
    (35, "Lease", "配置组网网络"),
    (36, "Socks5StatusSelf", "开关本机socks5"),
    (37, "Socks5StatusOther", "开关所有socks5"),
    (38, "Socks5ChangeSelf", "修改本机socks5"),
    (39, "Socks5ChangeOther", "修改所有socks5"),
    (40, "Group", "修改分组"),
    (41, "SetApiPassword", "修改本机接口密码"),
    (42, "SetApiPasswordOther", "修改所有接口密码"),
    (43, "Cdkey", "管理CDKEY"),
    (44, "FirewallSelf", "修改本机防火墙"),
    (45, "FirewallOther", "修改所有设备防火墙"),
    (46, "WakeupSelf", "唤醒本机"),
    (47, "WakeupOther", "唤醒所有设备"),
    (48, "ActionOther", "修改所有验证参数"),
    (49, "WhiteList", "白名单"),
    (50, "ForwardFlow", "查看端口转发流量"),
    (51, "Socks5Flow", "查看Socks5流量"),
    (52, "TunnelFlow", "查看隧道流量"),
    (53, "ImportRelayNode", "导入中继节点"),
    (54, "RemoveRelayNode", "删除中继节点"),
    (55, "UpdateRelayNode", "修改中继节点"),
    (56, "ShareRelayNode", "分享中继节点"),
    (57, "RebootRelayNode", "重启中继节点"),
    (58, "UpgradeRelayNode", "更新中继节点"),
    (59, "FullList", "查看其它客户端"),
    (60, "ImportReverseNode", "导入穿透节点"),
    (61, "RemoveReverseNode", "删除穿透节点"),
    (62, "UpdateReverseNode", "修改穿透节点"),
    (63, "ShareReverseNode", "分享穿透节点"),
    (64, "RebootReverseNode", "重启穿透节点"),
    (65, "UpgradeReverseNode", "更新穿透节点"),
];

/// C# `AccessStore.HasAccess(AccessValue)`（`linker.messenger.store.file\api\AccessStore.cs:55`）：
/// `FullAccess || (AccessBits.Count > index && AccessBits.Get(index))`。
///
/// `bits = None` 等价于 C# 的 `AccessBits` 尚未下发（长度 0 → 只有 `FullAccess` 能过）。
pub fn has_access(full_access: bool, bits: Option<&BitArrayWire>, value: i32) -> bool {
    if full_access {
        return true;
    }
    let Some(bits) = bits else {
        return false;
    };
    if value < 0 {
        return false;
    }
    bits.len > value && bits.get(value as usize)
}

/// .NET `BitArray` 的线格式对应物（`len` + 有效 word；写时按 C# 的 4 倍字数补 0）。
/// 第 156 步：加 `serde` 派生（C# `ConfigClientInfo.AccessBits` 落盘 → 这里存成 `{len, words}`）。
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BitArrayWire {
    pub len: i32,
    /// 有效 word（`ceil(len/32)` 个）
    pub words: Vec<u32>,
}

impl BitArrayWire {
    /// 从「位下标列表」造一个 `BitArrayWire`（测试/构造用）。
    pub fn from_bits(len: i32, on: &[usize]) -> Self {
        let n = if len <= 0 { 0 } else { ((len + 31) / 32) as usize };
        let mut words = vec![0u32; n];
        for b in on {
            if *b < len as usize {
                words[b / 32] |= 1u32 << (b % 32);
            }
        }
        Self { len, words }
    }

    /// .NET `BitArray.Get(index)`：越界按 false（调用方先判 `len`，见 [`has_access`]）。
    pub fn get(&self, index: usize) -> bool {
        if index as i32 >= self.len {
            return false;
        }
        self.words
            .get(index / 32)
            .map(|w| (w >> (index % 32)) & 1 == 1)
            .unwrap_or(false)
    }

    pub fn write_into(&self, w: &mut MpWriter) {
        let valid = if self.len <= 0 {
            0
        } else {
            ((self.len + 31) / 32) as usize
        };
        // C# 写 4 × 有效字数 个 word（后面 3 倍是未初始化内存；这里补 0）
        let total = valid * 4;
        w.object_header(Some(2));
        w.i32(self.len);
        w.collection_header(Some(total));
        for i in 0..total {
            w.u32(*self.words.get(i).unwrap_or(&0));
        }
    }

    pub fn read_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let len = r.i32()?;
        let valid = if len <= 0 { 0 } else { ((len + 31) / 32) as usize };
        let mut words = vec![0u32; valid];
        if let Some(n) = r.collection_header()? {
            for i in 0..n {
                let v = r.u32()?;
                if i < valid {
                    words[i] = v;
                }
            }
        }
        Ok(Some(Self { len, words }))
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.write_into(&mut w);
        w.into_vec()
    }

    pub fn parse(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::read_from(&mut r)
    }
}

/// 对应 C# `linker.messenger.api.AccessUpdateInfo`（`AccessUpdateInfoFormatter`，3 成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessUpdateInfo {
    pub from_machine_id: String,
    pub to_machine_id: String,
    pub access: u64,
}

impl AccessUpdateInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(3));
        w.string(Some(&self.from_machine_id));
        w.string(Some(&self.to_machine_id));
        w.u64(self.access);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            from_machine_id: r.string()?.unwrap_or_default(),
            to_machine_id: r.string()?.unwrap_or_default(),
            access: r.u64()?,
        }))
    }
}

/// 对应 C# `linker.messenger.api.AccessBitsUpdateInfo`（`AccessBitsUpdateInfoFormatter`，4 成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessBitsUpdateInfo {
    pub from_machine_id: String,
    pub to_machine_id: String,
    pub access: Option<BitArrayWire>,
    pub full_access: bool,
}

impl AccessBitsUpdateInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(4));
        w.string(Some(&self.from_machine_id));
        w.string(Some(&self.to_machine_id));
        match &self.access {
            Some(b) => b.write_into(&mut w),
            None => w.object_header(None),
        }
        w.boolean(self.full_access);
        w.into_vec()
    }

    /// 对应 `AccessBitsUpdateInfoFormatter.Deserialize`（`count > 3` 才读 `FullAccess`）。
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(count) = r.object_header()? else {
            return Ok(None);
        };
        let from_machine_id = r.string()?.unwrap_or_default();
        let to_machine_id = r.string()?.unwrap_or_default();
        let access = BitArrayWire::read_from(&mut r)?;
        let mut full_access = false;
        if count > 3 {
            full_access = r.boolean()?;
        }
        Ok(Some(Self {
            from_machine_id,
            to_machine_id,
            access,
            full_access,
        }))
    }
}

/// 对应 C# `linker.messenger.api.AccessBitsInfo`（`AccessBitsInfoFormatter`，2 成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessBitsInfo {
    pub machine_id: String,
    pub access: Option<BitArrayWire>,
}

impl AccessBitsInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        match &self.access {
            Some(b) => b.write_into(&mut w),
            None => w.object_header(None),
        }
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            machine_id: r.string()?.unwrap_or_default(),
            access: BitArrayWire::read_from(&mut r)?,
        }))
    }
}

/// 对应 C# `linker.messenger.api.ApiPasswordUpdateInfo`（2 成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApiPasswordUpdateInfo {
    pub machine_id: String,
    pub password: String,
}

impl ApiPasswordUpdateInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.password));
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            machine_id: r.string()?.unwrap_or_default(),
            password: r.string()?.unwrap_or_default(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// 实测基准：`artifacts/bitscheck` 用真 C# MemoryPack 1.21.3 跑的 `BitArray` 字节。
    #[test]
    fn bitarray_wire_matches_csharp_measured() {
        // len 9、位 0/2/8 → C#: 02 09000000 04000000 05010000 (后 12 字节 C# 是未初始化内存，这里补 0)
        let b = BitArrayWire::from_bits(9, &[0, 2, 8]);
        let h = hex(&b.write());
        assert_eq!(
            h,
            "02090000000400000005010000000000000000000000000000",
            "len9 的 BitArray 头/首 word 必须与 C# 实测一致"
        );
        // len 1（true）
        assert_eq!(
            hex(&BitArrayWire::from_bits(1, &[0]).write()),
            "02010000000400000001000000000000000000000000000000"
        );
        // len 8（位 0/2/7）→ 0x85
        assert_eq!(
            hex(&BitArrayWire::from_bits(8, &[0, 2, 7]).write()),
            "02080000000400000085000000000000000000000000000000"
        );
        // len 33 → 8 个 word 的总数，位 0/2/31/32
        let mut exp = String::from("0221000000080000000500008001000000");
        exp.push_str(&"00".repeat(24));
        assert_eq!(hex(&BitArrayWire::from_bits(33, &[0, 2, 31, 32]).write()), exp);
        // 往返：读侧只认有效 word（尾部 3 倍垃圾被丢）
        let mut raw = b.write();
        raw[13] = 0xff; // 模拟 C# 尾部未初始化内存（第 1 个有效 word 之后）
        let back = BitArrayWire::parse(&raw).unwrap().unwrap();
        assert_eq!(back, b);
        // null
        assert!(BitArrayWire::parse(&[0xff]).unwrap().is_none());
    }

    #[test]
    fn access_dtos_roundtrip() {
        let a = AccessUpdateInfo {
            from_machine_id: "A".to_string(),
            to_machine_id: "B".to_string(),
            access: 0x0102_0304_0506_0708,
        };
        let b = a.serialize();
        assert!(hex(&b).starts_with("03feffffff0100000041"), "{:?}", hex(&b));
        assert!(hex(&b).ends_with("0807060504030201"), "Access 是 u64 小端");
        assert_eq!(AccessUpdateInfo::deserialize(&b).unwrap().unwrap(), a);

        let bits = AccessBitsUpdateInfo {
            from_machine_id: "A".to_string(),
            to_machine_id: "B".to_string(),
            access: Some(BitArrayWire::from_bits(9, &[0, 2, 8])),
            full_access: true,
        };
        let b = bits.serialize();
        assert!(hex(&b).starts_with("04"), "对象头 4");
        assert!(hex(&b).ends_with("01"), "FullAccess 为最后 1 字节");
        assert_eq!(AccessBitsUpdateInfo::deserialize(&b).unwrap().unwrap(), bits);
        // count = 3（老版本没有 FullAccess）
        let mut w = MpWriter::new();
        w.object_header(Some(3));
        w.string(Some("A"));
        w.string(Some("B"));
        w.object_header(None);
        let old = AccessBitsUpdateInfo::deserialize(&w.into_vec()).unwrap().unwrap();
        assert!(!old.full_access);
        assert!(old.access.is_none());

        let bi = AccessBitsInfo {
            machine_id: "A".to_string(),
            access: Some(BitArrayWire::from_bits(16, &[0])),
        };
        let b = bi.serialize();
        assert!(hex(&b).starts_with("02feffffff010000004102"));
        assert_eq!(AccessBitsInfo::deserialize(&b).unwrap().unwrap(), bi);

        let p = ApiPasswordUpdateInfo {
            machine_id: "A".to_string(),
            password: "pw".to_string(),
        };
        let b = p.serialize();
        assert!(hex(&b).starts_with("02feffffff0100000041fdffffff020000007077"));
        assert_eq!(ApiPasswordUpdateInfo::deserialize(&b).unwrap().unwrap(), p);
    }

    /// `AccessValue` 66 项：下标连续 0..=65、显示文案非空、`LoggerShow=3` / `LoggerLevel=4`（C# 原文）。
    #[test]
    fn access_value_table_matches_csharp_enum() {
        assert_eq!(ACCESS_TEXTS.len(), ACCESS_VALUE_COUNT);
        assert_eq!(ACCESS_VALUE_COUNT, 66);
        for (i, (v, name, text)) in ACCESS_TEXTS.iter().enumerate() {
            assert_eq!(*v, i as i32, "下标必须连续：{name}");
            assert!(!name.is_empty() && !text.is_empty(), "第 {i} 项缺名字/文案");
        }
        assert_eq!(access_value::LOGGER_SHOW, 3);
        assert_eq!(access_value::LOGGER_LEVEL, 4);
        assert_eq!(ACCESS_TEXTS[3].1, "LoggerShow");
        assert_eq!(ACCESS_TEXTS[4].1, "LoggerLevel");
        assert_eq!(access_value::NET_MANAGER, 0);
        assert_eq!(access_value::UPGRADE_REVERSE_NODE, 65);
        assert_eq!(ACCESS_TEXTS[65].1, "UpgradeReverseNode");
    }

    /// `has_access` = `AccessStore.HasAccess`：`FullAccess` 恒通；否则看位（`Count > index` 才算）。
    #[test]
    fn has_access_follows_csharp_access_store() {
        let bits = BitArrayWire::from_bits(9, &[0, 2, 3]);
        // FullAccess 恒通（哪怕 bits 为空）
        assert!(has_access(true, None, access_value::LOGGER_LEVEL));
        assert!(has_access(true, Some(&bits), 65));
        // 未下发 bits（None）→ 只有 FullAccess 能过
        assert!(!has_access(false, None, access_value::LOGGER_SHOW));
        // 位 3 开、位 4 关
        assert!(has_access(false, Some(&bits), access_value::LOGGER_SHOW));
        assert!(!has_access(false, Some(&bits), access_value::LOGGER_LEVEL));
        // 下标 >= len（9）→ false（C# 的 `AccessBits.Count > index` 不成立）
        assert!(!has_access(false, Some(&bits), 9));
        assert!(!has_access(false, Some(&bits), 65));
        // 负数下标 → false（C# 会越界抛，这里按拒绝处理）
        assert!(!has_access(false, Some(&bits), -1));
        // `BitArrayWire::get` 越界 false
        assert!(!bits.get(9));
        assert!(bits.get(3));
    }
}
