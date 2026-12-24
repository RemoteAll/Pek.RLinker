//! 对应 C# `linker.messenger.socks5` 的**信令**部分（`Socks5MessengerIds` 2900~2905 + `Socks5Info`）。
//! （SOCKS5 协议本体已在 `crate::socks5`，这里是「让同组某端开/停/改 SOCKS5 监听」的控制消息。）
//!
//! | id | 名字 | 载荷 |
//! |---|---|---|
//! | 2900 / 2901 | `Run` / `RunForward` | 2901 载荷 = `string(目标机 ID)` → 服务端 `SendOnly 2900`（空载荷） |
//! | 2902 / 2903 | `Stop` / `StopForward` | 同上 |
//! | 2904 / 2905 | `Update` / `UpdateForward` | `Socks5Info`(6：MachineId/Status/Port/Lans/SetupError/Wan) 原样转发 |

use std::net::IpAddr;

use crate::memorypack::{MpReader, MpWriter};
use crate::tunnel_signal::{read_ip_address, write_ip_address};

/// C# `Socks5MessengerIds`。
pub const SOCKS5_RUN: u16 = 2900;
pub const SOCKS5_RUN_FORWARD: u16 = 2901;
pub const SOCKS5_STOP: u16 = 2902;
pub const SOCKS5_STOP_FORWARD: u16 = 2903;
pub const SOCKS5_UPDATE: u16 = 2904;
pub const SOCKS5_UPDATE_FORWARD: u16 = 2905;
pub const SOCKS5_NONE: u16 = 2999;

/// C# `Socks5Status`（byte）：Normal=0 / Operating=1 / Running=2。
pub const SOCKS5_STATUS_NORMAL: u8 = 0;
pub const SOCKS5_STATUS_OPERATING: u8 = 1;
pub const SOCKS5_STATUS_RUNNING: u8 = 2;

/// 对应 C# `Socks5LanInfo`（`Socks5LanInfoFormatter`，8 成员）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5LanInfo {
    pub ip: IpAddr,
    pub prefix_length: u8,
    pub disabled: bool,
    pub exists: bool,
    pub error: String,
    pub map_ip: IpAddr,
    pub map_prefix_length: u8,
    pub remark: String,
}

impl Default for Socks5LanInfo {
    fn default() -> Self {
        Self {
            ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            prefix_length: 24,
            disabled: false,
            exists: false,
            error: String::new(),
            map_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            map_prefix_length: 24,
            remark: String::new(),
        }
    }
}

impl Socks5LanInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(8));
        write_ip_address(w, &self.ip);
        w.u8(self.prefix_length);
        w.boolean(self.disabled);
        w.boolean(self.exists);
        w.string(Some(&self.error));
        write_ip_address(w, &self.map_ip);
        w.u8(self.map_prefix_length);
        w.string(Some(&self.remark));
    }

    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let mut out = Self::default();
        if let Some(ip) = read_ip_address(r)? {
            out.ip = ip;
        }
        out.prefix_length = r.u8()?;
        out.disabled = r.boolean()?;
        out.exists = r.boolean()?;
        out.error = r.string()?.unwrap_or_default();
        if let Some(ip) = read_ip_address(r)? {
            out.map_ip = ip;
        }
        out.map_prefix_length = r.u8()?;
        out.remark = r.string()?.unwrap_or_default();
        Ok(Some(out))
    }
}

/// 对应 C# `Socks5Info`（`Socks5InfoFormatter`，6 成员；`LastTicks` 不在 formatter 里）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5Info {
    pub machine_id: String,
    /// C# `Socks5Status`（byte）
    pub status: u8,
    pub port: i32,
    pub lans: Vec<Socks5LanInfo>,
    pub setup_error: String,
    /// C# `IPAddress Wan`（默认 `IPAddress.Any`）
    pub wan: IpAddr,
}

impl Default for Socks5Info {
    fn default() -> Self {
        Self {
            machine_id: String::new(),
            status: SOCKS5_STATUS_NORMAL,
            port: 1804,
            lans: Vec::new(),
            setup_error: String::new(),
            wan: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        }
    }
}

impl Socks5Info {
    /// 对应 `Socks5InfoFormatter.Serialize`（成员数 6）。
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(6));
        w.string(Some(&self.machine_id));
        w.u8(self.status);
        w.i32(self.port);
        w.collection_header(Some(self.lans.len()));
        for l in &self.lans {
            l.serialize_into(&mut w);
        }
        w.string(Some(&self.setup_error));
        write_ip_address(&mut w, &self.wan);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let mut out = Self::default();
        out.machine_id = r.string()?.unwrap_or_default();
        out.status = r.u8()?;
        out.port = r.i32()?;
        if let Some(n) = r.collection_header()? {
            out.lans.reserve(n);
            for _ in 0..n {
                if let Some(l) = Socks5LanInfo::deserialize_from(&mut r)? {
                    out.lans.push(l);
                }
            }
        }
        out.setup_error = r.string()?.unwrap_or_default();
        if let Some(ip) = read_ip_address(&mut r)? {
            out.wan = ip;
        }
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn socks5_info_roundtrip() {
        let info = Socks5Info {
            machine_id: "A".to_string(),
            status: SOCKS5_STATUS_RUNNING,
            port: 1804,
            lans: vec![Socks5LanInfo {
                ip: "192.168.1.10".parse().unwrap(),
                prefix_length: 24,
                disabled: false,
                exists: true,
                error: String::new(),
                map_ip: "10.0.0.1".parse().unwrap(),
                map_prefix_length: 24,
                remark: "r".to_string(),
            }],
            setup_error: String::new(),
            wan: "1.2.3.4".parse().unwrap(),
        };
        let b = info.serialize();
        let h = hex(&b);
        // 对象头 06 + MachineId "A" + Status(2) + Port(1804=0c070000) + Lans(1) + 空 SetupError(-1) + Wan
        assert!(h.starts_with("06feffffff010000004102"), "{h}");
        assert!(h.contains("020c070000"), "status=2 + port=1804：{h}");
        assert!(h.contains("01000000"), "Lans 数量 1");
        assert_eq!(Socks5Info::deserialize(&b).unwrap().unwrap(), info);
        // 空 Socks5Info（默认值）
        let d = Socks5Info::default();
        assert_eq!(d.port, 1804);
        assert_eq!(d.status, SOCKS5_STATUS_NORMAL);
        assert_eq!(Socks5Info::deserialize(&d.serialize()).unwrap().unwrap(), d);
        // null / 截断
        assert!(Socks5Info::deserialize(&[0xff]).unwrap().is_none());
        assert!(Socks5Info::deserialize(&b[..b.len() - 3]).is_err());
    }
}
