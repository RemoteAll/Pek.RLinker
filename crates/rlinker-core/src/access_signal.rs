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

/// .NET `BitArray` 的线格式对应物（`len` + 有效 word；写时按 C# 的 4 倍字数补 0）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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
}
