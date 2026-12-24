//! MemoryPack 线格式的**最小子集**（只覆盖 C# `linker.messenger.serializer.memorypack` 里用到的类型）。
//!
//! 格式以 C# MemoryPack 1.21.3 的**实测输出**为准（`tools/align-cs-payload.ps1` 黄金向量逐行对比）：
//! - 整数/布尔：定长小端（`u8`=1、`u16`=2、`u32`/`i32`=4、`bool`=1 字节 0/1）
//! - 字符串：`i32 header` + （非空时）`i32 utf16 长度` + `utf8 字节`；
//!   `header == -1` 为 null，`header == 0` 为空串，否则 `header == -(utf8 字节数 + 1)`；
//!   「utf16 长度」是 .NET `string.Length`（UTF-16 code unit 数：`中`=1、`😀`=2）
//! - 对象头：1 字节成员数；null 对象头 = `0xFF`
//! - 数组/集合：`i32 元素数`（null = `-1`），随后逐个元素
//! - `WriteSpan` = `i32 字节数` + 字节

/// MemoryPack 写出器（最小子集）。
#[derive(Default)]
pub struct MpWriter {
    buf: Vec<u8>,
}

impl MpWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn f64(&mut self, v: f64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn boolean(&mut self, v: bool) {
        self.buf.push(if v { 1 } else { 0 });
    }
    /// 对象头（1 字节成员数；`None` → null 对象头 `0xFF`）。
    pub fn object_header(&mut self, members: Option<u8>) {
        self.buf.push(members.unwrap_or(0xFF));
    }
    /// 集合头（`i32` 元素数；`None` → `-1`）。
    pub fn collection_header(&mut self, len: Option<usize>) {
        match len {
            Some(n) => self.i32(n as i32),
            None => self.i32(-1),
        }
    }
    /// 字符串（见模块文档的编码规则）。
    pub fn string(&mut self, v: Option<&str>) {
        match v {
            None => self.i32(-1),
            Some(s) if s.is_empty() => self.i32(0),
            Some(s) => {
                let utf8_len = s.len();
                let utf16_len = s.encode_utf16().count();
                self.i32(-((utf8_len as i32) + 1));
                self.i32(utf16_len as i32);
                self.buf.extend_from_slice(s.as_bytes());
            }
        }
    }
    /// 对应 C# `WriteSpan`：`i32 字节数` + 字节。
    pub fn span(&mut self, bytes: &[u8]) {
        self.i32(bytes.len() as i32);
        self.buf.extend_from_slice(bytes);
    }
    pub fn bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }
    /// C# `Guid`（.NET 字节序 16 字节，无长度头）。
    pub fn guid(&mut self, bytes: &[u8; 16]) {
        self.buf.extend_from_slice(bytes);
    }
    /// C# `Dictionary<string, string>` = `i32 数量` + 每项（key 字符串 + value 字符串）。
    pub fn string_map(&mut self, items: &[(String, String)]) {
        self.collection_header(Some(items.len()));
        for (k, v) in items {
            self.string(Some(k));
            self.string(Some(v));
        }
    }
    /// C# `List<string>` / `string[]` = `i32 数量` + 逐个字符串（同 `signin.list.hex` / `signin.arr.hex`）。
    pub fn strings(&mut self, items: &[String]) {
        self.collection_header(Some(items.len()));
        for s in items {
            self.string(Some(s));
        }
    }

    /// MemoryPack `DateTime`：.NET `DateTime.ToBinary()` 的 i64（LE，8 字节）。
    pub fn datetime(&mut self, binary: i64) {
        self.i64(binary);
    }
}

/// MemoryPack 读出器（最小子集）。
pub struct MpReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> MpReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.pos + n > self.buf.len() {
            return Err(format!(
                "MemoryPack 数据不足：需要 {n} 字节，剩余 {} 字节（偏移 {}）",
                self.buf.len().saturating_sub(self.pos),
                self.pos
            ));
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
    pub fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    pub fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn u64(&mut self) -> Result<u64, String> {
        if self.pos + 8 > self.buf.len() {
            return Err(format!("MemoryPack 读 u64 越界（pos={}, len={}）", self.pos, self.buf.len()));
        }
        let v = u64::from_le_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }
    pub fn i64(&mut self) -> Result<i64, String> {
        if self.pos + 8 > self.buf.len() {
            return Err(format!("MemoryPack 读 i64 越界（pos={}, len={}）", self.pos, self.buf.len()));
        }
        let v = i64::from_le_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }
    pub fn f64(&mut self) -> Result<f64, String> {
        if self.pos + 8 > self.buf.len() {
            return Err(format!("MemoryPack 读 f64 越界（pos={}, len={}）", self.pos, self.buf.len()));
        }
        let v = f64::from_le_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }
    pub fn i32(&mut self) -> Result<i32, String> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn boolean(&mut self) -> Result<bool, String> {
        Ok(self.u8()? != 0)
    }
    /// 对象头：`None` 表示 null 对象（`0xFF`）。
    pub fn object_header(&mut self) -> Result<Option<u8>, String> {
        let b = self.u8()?;
        if b == 0xFF {
            Ok(None)
        } else {
            Ok(Some(b))
        }
    }
    /// 集合头：`None` 表示 null 集合（`-1`）。
    pub fn collection_header(&mut self) -> Result<Option<usize>, String> {
        let n = self.i32()?;
        if n < 0 {
            Ok(None)
        } else {
            Ok(Some(n as usize))
        }
    }
    /// 字符串。
    pub fn string(&mut self) -> Result<Option<String>, String> {
        let header = self.i32()?;
        if header == -1 {
            return Ok(None);
        }
        if header == 0 {
            return Ok(Some(String::new()));
        }
        if header > 0 {
            return Err(format!("MemoryPack 字符串头非法（{header}）"));
        }
        let utf8_len = (-header - 1) as usize;
        let _utf16_len = self.i32()?;
        let bytes = self.take(utf8_len)?;
        let s = std::str::from_utf8(bytes)
            .map_err(|e| format!("MemoryPack 字符串不是合法 UTF-8：{e}"))?;
        Ok(Some(s.to_string()))
    }
    /// 对应 C# `ReadSpan`：`i32 字节数` + 字节。
    pub fn span(&mut self) -> Result<&'a [u8], String> {
        let len = self.i32()?;
        if len < 0 {
            return Err(format!("MemoryPack span 长度非法（{len}）"));
        }
        self.take(len as usize)
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    /// 尚未读的剩余字节（内嵌子对象用，如 `UpdaterClientInfo.Info`）。
    pub fn remaining_bytes(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }
    /// C# `Guid`（16 字节，.NET 字节序）。
    pub fn guid(&mut self) -> Result<[u8; 16], String> {
        let b = self.take(16)?;
        let mut out = [0u8; 16];
        out.copy_from_slice(b);
        Ok(out)
    }
    /// C# `Dictionary<string, string>`（`None` = null 集合`-1`）。
    pub fn string_map(&mut self) -> Result<Option<Vec<(String, String)>>, String> {
        let n = match self.collection_header()? {
            Some(n) => n,
            None => return Ok(None),
        };
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let k = self.string()?.unwrap_or_default();
            let v = self.string()?.unwrap_or_default();
            out.push((k, v));
        }
        Ok(Some(out))
    }
    /// C# `List<string>` / `string[]`（`None` = null 集合`-1`）。
    pub fn strings(&mut self) -> Result<Option<Vec<String>>, String> {
        let n = match self.collection_header()? {
            Some(n) => n,
            None => return Ok(None),
        };
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.string()?.unwrap_or_default());
        }
        Ok(Some(out))
    }

    /// MemoryPack `DateTime`：读回 .NET `DateTime.ToBinary()` 的 i64。
    pub fn datetime(&mut self) -> Result<i64, String> {
        self.i64()
    }

    /// 跳过 `n` 字节（列表项没有长度前缀时用：解完一项后按已消耗字节前进）。
    pub fn skip(&mut self, n: usize) -> Result<(), String> {
        self.take(n)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_and_primitive_encoding_matches_csharp() {
        // 权威值来自 C# MemoryPack 1.21.3 实测（tools/align-cs-payload.ps1）
        let mut w = MpWriter::new();
        w.string(Some("B"));
        assert_eq!(w.into_vec(), vec![0xfe, 0xff, 0xff, 0xff, 1, 0, 0, 0, b'B']);

        let mut w = MpWriter::new();
        w.string(Some("中"));
        assert_eq!(
            w.into_vec(),
            vec![0xfc, 0xff, 0xff, 0xff, 1, 0, 0, 0, 0xe4, 0xb8, 0xad]
        );

        let mut w = MpWriter::new();
        w.string(Some("😀"));
        // 😀 = 4 字节 utf8，utf16 长度 2
        assert_eq!(
            w.into_vec(),
            vec![0xfb, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0xf0, 0x9f, 0x98, 0x80]
        );

        let mut w = MpWriter::new();
        w.string(Some(""));
        assert_eq!(w.into_vec(), vec![0, 0, 0, 0]);

        let mut w = MpWriter::new();
        w.string(None);
        assert_eq!(w.into_vec(), vec![0xff, 0xff, 0xff, 0xff]);

        let mut r = MpReader::new(&[0xfb, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0xf0, 0x9f, 0x98, 0x80]);
        assert_eq!(r.string().unwrap().as_deref(), Some("😀"));
        assert_eq!(r.remaining(), 0);

        let mut r = MpReader::new(&[0xff, 0xff, 0xff, 0xff]);
        assert_eq!(r.string().unwrap(), None);
        // 数据不足 / 非法头要报错
        assert!(MpReader::new(&[0xfe, 0xff, 0xff, 0xff, 1, 0, 0, 0]).string().is_err());
        assert!(MpReader::new(&[5, 0, 0, 0, 0, 0, 0, 0]).string().is_err());
    }
}
