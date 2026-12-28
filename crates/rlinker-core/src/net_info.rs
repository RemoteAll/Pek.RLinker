//! 公网信息（ISP / 经纬度 / 城市 / NAT 类型）的纯逻辑部分。
//!
//! 对齐 C# `linker.messenger.tunnel.client.TunnelNetworkTransfer`（`TunnelNetworkTransfer.cs`）：
//! - `GetIsp`：`GET http://ip-api.com/json` → `isp` / `countryCode` / `lat` / `lon`；
//! - `GetPosition`：`GET https://api.myip.la/en?json` → `location.city` / `latitude` / `longitude`；
//! - `GetNat`：STUN 行为发现 → `StunNatBehaviorResult.P2PSummary`（见 `crate::stun::nat::p2p_summary`）；
//! - `SignInArgsNet`：`SignInArgsNetInfo{Lat,Lon,City}` 的 JSON 进登录参数 `tunnelNet`；
//! - `UploadNet`：`SignInPushArgInfo{Key:"tunnelNet", Value:同 JSON}` 走 `15 PushArg`。

use serde_json::Value;

/// C# `TunnelNetInfo.Nat` 的默认值（`linker.messenger.tunnel\Config.cs`）。
pub const NAT_UNKNOWN: &str = "Unknown/Unknown/IPV4-0";

/// 对应 C# `linker.messenger.tunnel.TunnelNetInfo`（6 个成员）。
#[derive(Clone, Debug, PartialEq)]
pub struct TunnelNetInfo {
    pub city: String,
    pub country_code: String,
    pub lat: f64,
    pub lon: f64,
    pub isp: String,
    pub nat: String,
}

impl Default for TunnelNetInfo {
    fn default() -> Self {
        Self {
            city: String::new(),
            country_code: String::new(),
            lat: 0.0,
            lon: 0.0,
            isp: String::new(),
            nat: NAT_UNKNOWN.to_string(),
        }
    }
}

impl TunnelNetInfo {
    /// C# `new SignInArgsNetInfo{Lat,Lon,City}.ToJson()`（`SignInArgsNet` 与 `UploadNet` 用的是同一个 JSON）。
    pub fn args_net_json(&self) -> String {
        args_net_json(self.lat, self.lon, &self.city)
    }

    /// C# `TunnelNetInfoFormatter`（`TunnelSerializer.cs:345`，object header 6）：
    /// `CountryCode` / `City` / `Lat` / `Lon` / `Isp` / `Nat`。
    pub fn serialize_into(&self, w: &mut crate::memorypack::MpWriter) {
        w.object_header(Some(6));
        w.string(Some(&self.country_code));
        w.string(Some(&self.city));
        w.f64(self.lat);
        w.f64(self.lon);
        w.string(Some(&self.isp));
        w.string(Some(&self.nat));
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = crate::memorypack::MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    pub fn deserialize_from(
        r: &mut crate::memorypack::MpReader,
    ) -> Result<Option<Self>, String> {
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            country_code: r.string()?.unwrap_or_default(),
            city: r.string()?.unwrap_or_default(),
            lat: r.f64()?,
            lon: r.f64()?,
            isp: r.string()?.unwrap_or_default(),
            nat: r.string()?.unwrap_or_default(),
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = crate::memorypack::MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// 对应 C# `SignInArgsNetInfo`（`SignInArgsNet.cs`：`Lat` / `Lon` / `City`）。
/// 返回 System.Text.Json 默认形态：`{"Lat":31.2,"Lon":121.4,"City":"Shanghai"}`（PascalCase、无空格）。
pub fn args_net_json(lat: f64, lon: f64, city: &str) -> String {
    format!(
        "{{\"Lat\":{},\"Lon\":{},\"City\":\"{}\"}}",
        num_text(lat),
        num_text(lon),
        escape_json(city)
    )
}

/// C# `double.ToString()` / STJ 的最短往返写法：整数不带小数点（`0`、`23`），其余照十进制。
fn num_text(v: f64) -> String {
    if v == 0.0 {
        return "0".to_string();
    }
    format!("{v}")
}

/// STJ 的字符串转义（只做必须的几位：`\` `"` 与三个控制字符；城市名里不会有别的）。
/// JSON 字符串转义（`net_info` / `mesh_signal` 共用）。
pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// C# `GetIsp` 写进 `TunnelNetInfo` 的字段。
#[derive(Clone, Debug, PartialEq)]
pub struct IspInfo {
    pub isp: String,
    pub country_code: String,
    pub lat: f64,
    pub lon: f64,
}

/// C# `GetPosition` 写进 `TunnelNetInfo` 的字段。
#[derive(Clone, Debug, PartialEq)]
pub struct PositionInfo {
    pub city: String,
    pub lat: f64,
    pub lon: f64,
}

/// `double.Parse(json["x"].ToString())`：数字或数字字符串都收（`api.myip.la` 的经纬度是字符串）。
fn num_field(v: &Value, key: &str) -> Option<f64> {
    let x = v.get(key)?;
    if let Some(n) = x.as_f64() {
        return Some(n);
    }
    x.as_str()?.trim().parse::<f64>().ok()
}

/// 解析 `http://ip-api.com/json` 的响应。
///
/// C# `GetIsp` 里任一 `json["x"].ToString()` / `double.Parse` 出问题都会抛异常 → 返回 0（10s 后重试），
/// 所以这里字段缺失或类型不对同样回 `None`。
pub fn parse_ip_api(json: &str) -> Option<IspInfo> {
    let v: Value = serde_json::from_str(json).ok()?;
    Some(IspInfo {
        isp: v.get("isp")?.as_str()?.to_string(),
        country_code: v.get("countryCode")?.as_str()?.to_string(),
        lat: num_field(&v, "lat")?,
        lon: num_field(&v, "lon")?,
    })
}

/// 解析 `https://api.myip.la/en?json` 的响应（`location.city` / `location.latitude` / `location.longitude`）。
pub fn parse_myip_la(json: &str) -> Option<PositionInfo> {
    let v: Value = serde_json::from_str(json).ok()?;
    let loc = v.get("location")?;
    Some(PositionInfo {
        city: loc.get("city")?.as_str()?.to_string(),
        lat: num_field(loc, "latitude")?,
        lon: num_field(loc, "longitude")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 实测响应（2026-12-24 本机）：`http://ip-api.com/json` 与 `https://api.myip.la/en?json`。
    #[test]
    fn parse_ip_api_and_myip_la_match_csharp_fields() {
        let isp = parse_ip_api(
            r#"{"status":"success","country":"China","countryCode":"CN","city":"Guangzhou",
                "lat":23.1317,"lon":113.266,"isp":"Chinanet","query":"183.15.8.229"}"#,
        )
        .unwrap();
        assert_eq!(
            isp,
            IspInfo {
                isp: "Chinanet".to_string(),
                country_code: "CN".to_string(),
                lat: 23.1317,
                lon: 113.266,
            }
        );
        // `latitude`/`longitude` 是字符串（实测），`double.Parse` 一样能解
        let pos = parse_myip_la(
            r#"{"ip":"240e:3bd::1","location":{"city":"Shenzhen","country_code":"CN",
                "latitude":"22.55516","longitude":"114.053879"}}"#,
        )
        .unwrap();
        assert_eq!(
            pos,
            PositionInfo {
                city: "Shenzhen".to_string(),
                lat: 22.55516,
                lon: 114.053879,
            }
        );
        // 字段缺失 → None（C# 抛异常 → 返回 0 下轮重试）
        assert!(parse_ip_api(r#"{"status":"fail","message":"reserved range"}"#).is_none());
        assert!(parse_myip_la(r#"{"ip":"1.2.3.4"}"#).is_none());
    }

    /// `SignInArgsNetInfo` 的 JSON 与 `TunnelNetInfo` 默认值对齐 C#。
    #[test]
    fn args_net_json_and_defaults_match_csharp() {
        assert_eq!(TunnelNetInfo::default().nat, "Unknown/Unknown/IPV4-0");
        assert_eq!(TunnelNetInfo::default().args_net_json(), r#"{"Lat":0,"Lon":0,"City":""}"#);
        let net = TunnelNetInfo {
            city: "Shenzhen".to_string(),
            lat: 22.55516,
            lon: 114.053879,
            ..Default::default()
        };
        assert_eq!(
            net.args_net_json(),
            r#"{"Lat":22.55516,"Lon":114.053879,"City":"Shenzhen"}"#
        );
    }
}
