//! 对齐 C# `linker.messenger\MessengerWrap.cs` 与 TCP 信令流分帧（`linker.messenger\IConnection.cs` `ReadPacket`）。
//!
//! 线格式（全部小端）：
//! - 流分帧：`[u32 LE body_len][body]`（C# `ToArray` 写 `(uint)length - 4`，`ReadPacket` 用 `Int32` 读）
//! - 请求 body：`[ (reply ? 0x10 : 0) | REQUEST(0) ][request_id u32][messenger_id u16][payload]`
//! - 响应 body：`[ RESPONSE(1) ][code u8][request_id u32][payload]`
//!
//! `from_array` 的输入是 **body**（不含 4 字节长度前缀），与 C# `Receive(connection, data)` 收到的一致。
//! 铁律（用户 2026-12-22）：「一定要和C#版本的功能实现一模一样」。

/// 流分帧长度前缀（C# `((uint)length - 4).ToBytes(res)` = int32 LE）。
pub const FRAME_LENGTH_PREFIX_SIZE: usize = 4;
/// C# `MessageTypes`。
pub const MESSAGE_TYPE_REQUEST: u8 = 0;
pub const MESSAGE_TYPE_RESPONSE: u8 = 1;
/// C# `MessageResponeCodes`。
pub const RESPONSE_CODE_OK: u8 = 0;
pub const RESPONSE_CODE_NOT_CONNECT: u8 = 1;
pub const RESPONSE_CODE_NOT_FOUND: u8 = 2;
pub const RESPONSE_CODE_TIMEOUT: u8 = 3;
pub const RESPONSE_CODE_ERROR: u8 = 4;

/// 请求包头（body 内）：1 字节 type/flags + 4 字节 request_id + 2 字节 messenger_id。
pub const REQUEST_HEADER_SIZE: usize = 7;
/// 响应包头（body 内）：1 字节 type + 1 字节 code + 4 字节 request_id。
pub const RESPONSE_HEADER_SIZE: usize = 6;

/// 对应 C# `MessageRequestWrap`。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MessageRequestWrap {
    /// 来自 C# `MessageResponseWrap` 之外的同名字段：默认 0（C# 注释：默认 15000，但线上不传）。
    pub timeout: i32,
    pub messenger_id: u16,
    pub request_id: u32,
    pub reply: bool,
    pub payload: Vec<u8>,
}

impl MessageRequestWrap {
    /// 对应 C# `ToArray(out length)` 的 body（不含 4 字节长度前缀）。
    pub fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REQUEST_HEADER_SIZE + self.payload.len());
        out.push(if self.reply { 0x10 } else { 0x00 } | MESSAGE_TYPE_REQUEST);
        out.extend_from_slice(&self.request_id.to_le_bytes());
        out.extend_from_slice(&self.messenger_id.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// 对应 C# `ToArray(out length)`：`[u32 len][body]`（len = body 长度）。
    pub fn to_array(&self) -> Vec<u8> {
        let body = self.body();
        let mut out = Vec::with_capacity(FRAME_LENGTH_PREFIX_SIZE + body.len());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// 对应 C# `FromArray`：输入 = body（不含 4 字节长度前缀）。
    pub fn from_array(body: &[u8]) -> Result<Self, String> {
        if body.len() < REQUEST_HEADER_SIZE {
            return Err(format!(
                "请求包体过短：{} 字节 < 请求头 {REQUEST_HEADER_SIZE} 字节",
                body.len()
            ));
        }
        Ok(Self {
            timeout: 0,
            messenger_id: u16::from_le_bytes([body[5], body[6]]),
            request_id: u32::from_le_bytes([body[1], body[2], body[3], body[4]]),
            reply: (body[0] >> 4) == 1,
            payload: body[REQUEST_HEADER_SIZE..].to_vec(),
        })
    }
}

/// 对应 C# `MessageResponseWrap`。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MessageResponseWrap {
    pub code: u8,
    pub request_id: u32,
    pub payload: Vec<u8>,
}

impl MessageResponseWrap {
    /// 对应 C# `ToArray(out length)` 的 body（不含 4 字节长度前缀）。
    pub fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RESPONSE_HEADER_SIZE + self.payload.len());
        out.push(MESSAGE_TYPE_RESPONSE);
        out.push(self.code);
        out.extend_from_slice(&self.request_id.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// 对应 C# `ToArray(out length)`：`[u32 len][body]`。
    pub fn to_array(&self) -> Vec<u8> {
        let body = self.body();
        let mut out = Vec::with_capacity(FRAME_LENGTH_PREFIX_SIZE + body.len());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// 对应 C# `FromArray`：输入 = body（不含 4 字节长度前缀）。
    pub fn from_array(body: &[u8]) -> Result<Self, String> {
        if body.len() < RESPONSE_HEADER_SIZE {
            return Err(format!(
                "响应包体过短：{} 字节 < 响应头 {RESPONSE_HEADER_SIZE} 字节",
                body.len()
            ));
        }
        Ok(Self {
            code: body[1],
            request_id: u32::from_le_bytes([body[2], body[3], body[4], body[5]]),
            payload: body[RESPONSE_HEADER_SIZE..].to_vec(),
        })
    }
}

/// 包类型判定（对应 C# `(MessageTypes)(data.Span[0] & 0b0000_1111)`）。
pub fn message_type(body: &[u8]) -> Option<u8> {
    body.first().map(|b| b & 0x0f)
}

/// C# `IConnection.cs` 的 TCP 心跳裸 body（`Encoding.UTF8.GetBytes($"{Helper.GlobalString}.tcp.ping")`，
/// `Helper.GlobalString` = `"snltty"`）：命中 ping 回 pong、命中 pong 记延迟，两者都**不交给上层**。
pub const TCP_PING_BODY: &[u8] = b"snltty.tcp.ping";
pub const TCP_PONG_BODY: &[u8] = b"snltty.tcp.pong";

/// 把裸 body 包成 `[u32 LE len][body]` 帧（C# `SendPingPong`：`data.Length.ToBytes(...)` + data）。
pub fn raw_frame(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_LENGTH_PREFIX_SIZE + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// 从流缓冲里拆一个完整包（对应 C# `ReadPacket`）：返回 `(body, consumed)`；不够一包返回 `None`。
pub fn split_frame(buf: &[u8]) -> Result<Option<(&[u8], usize)>, String> {
    if buf.len() <= FRAME_LENGTH_PREFIX_SIZE {
        return Ok(None);
    }
    let len = i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if len < 0 {
        return Err(format!("信令包长度前缀非法（{len}）"));
    }
    let len = len as usize;
    if len + FRAME_LENGTH_PREFIX_SIZE > buf.len() {
        return Ok(None);
    }
    Ok(Some((
        &buf[FRAME_LENGTH_PREFIX_SIZE..FRAME_LENGTH_PREFIX_SIZE + len],
        len + FRAME_LENGTH_PREFIX_SIZE,
    )))
}

/// 对应 C# `TunnelMessengerIds`（`linker.messenger.tunnel\TunnelMessengerIds.cs`）。
pub mod tunnel_messenger_ids {
    pub const INFO: u16 = 2001;
    pub const INFO_FORWARD: u16 = 2002;
    pub const BEGIN: u16 = 2003;
    pub const BEGIN_FORWARD: u16 = 2004;
    pub const FAIL: u16 = 2005;
    pub const FAIL_FORWARD: u16 = 2006;
    pub const SUCCESS: u16 = 2007;
    pub const SUCCESS_FORWARD: u16 = 2008;
    pub const ROUTE_LEVEL: u16 = 2011;
    pub const ROUTE_LEVEL_FORWARD: u16 = 2012;
    pub const NETWORK: u16 = 2013;
    pub const NETWORK_FORWARD: u16 = 2014;
    pub const TRANSPORT_GET: u16 = 2015;
    pub const TRANSPORT_GET_FORWARD: u16 = 2016;
    pub const TRANSPORT_SET: u16 = 2017;
    pub const TRANSPORT_SET_FORWARD: u16 = 2018;
    pub const UPNP_GET: u16 = 2019;
    pub const UPNP_GET_FORWARD: u16 = 2020;
    pub const UPNP_GET_LOCAL: u16 = 2021;
    pub const UPNP_GET_LOCAL_FORWARD: u16 = 2022;
    pub const UPNP_ADD: u16 = 2023;
    pub const UPNP_ADD_FORWARD: u16 = 2024;
    pub const UPNP_DEL: u16 = 2025;
    pub const UPNP_DEL_FORWARD: u16 = 2026;
    pub const BIND_IPS_FORWARD: u16 = 2027;
    pub const BIND_IPS: u16 = 2028;
    pub const NONE: u16 = 2099;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 心跳裸帧：C# `SendPingPong(pingBytes)` = `0f000000` + "snltty.tcp.ping"（15 字节）。
    #[test]
    fn ping_pong_raw_frame_matches_csharp() {
        assert_eq!(TCP_PING_BODY, b"snltty.tcp.ping");
        assert_eq!(TCP_PING_BODY.len(), 15);
        assert_eq!(TCP_PONG_BODY, b"snltty.tcp.pong");
        let f = raw_frame(TCP_PING_BODY);
        assert_eq!(f.len(), 4 + 15);
        assert_eq!(&f[..4], &[15, 0, 0, 0]);
        assert_eq!(&f[4..], TCP_PING_BODY);
        // `split_frame` 拆出来就是裸 body（不是 MessageRequestWrap）
        let (body, used) = split_frame(&f).unwrap().unwrap();
        assert_eq!(body, TCP_PING_BODY);
        assert_eq!(used, f.len());
        // 若当真按请求帧解，会得到 0x2e79 = 11897 与 payload "tcp.ping"（日志里见过的那个未知 id）
        let w = MessageRequestWrap::from_array(TCP_PING_BODY).unwrap();
        assert_eq!(w.messenger_id, 0x2e79);
        assert_eq!(w.payload, b"tcp.ping");
    }

    #[test]
    fn request_frame_layout_matches_csharp() {
        let wrap = MessageRequestWrap {
            messenger_id: tunnel_messenger_ids::BEGIN,
            request_id: 0x01020304,
            reply: true,
            payload: vec![0xaa, 0xbb, 0xcc],
            timeout: 0,
        };
        // C# 实测：0a0000001004030201d307aabbcc
        assert_eq!(
            wrap.to_array(),
            vec![0x0a, 0x00, 0x00, 0x00, 0x10, 0x04, 0x03, 0x02, 0x01, 0xd3, 0x07, 0xaa, 0xbb, 0xcc]
        );
        let parsed = MessageRequestWrap::from_array(&wrap.body()).unwrap();
        assert!(parsed.reply);
        assert_eq!(parsed.request_id, 0x01020304);
        assert_eq!(parsed.messenger_id, 2003);
        assert_eq!(parsed.payload, vec![0xaa, 0xbb, 0xcc]);
        assert_eq!(message_type(&wrap.body()), Some(MESSAGE_TYPE_REQUEST));
        // 过短要报错
        assert!(MessageRequestWrap::from_array(&[0u8; 3]).is_err());
    }

    #[test]
    fn response_frame_layout_matches_csharp() {
        let wrap = MessageResponseWrap {
            code: RESPONSE_CODE_OK,
            request_id: 0x0a0b0c0d,
            payload: vec![1, 2, 3, 4, 5],
        };
        // C# 实测：0b00000001000d0c0b0a0102030405
        assert_eq!(
            wrap.to_array(),
            vec![0x0b, 0, 0, 0, 0x01, 0x00, 0x0d, 0x0c, 0x0b, 0x0a, 1, 2, 3, 4, 5]
        );
        let parsed = MessageResponseWrap::from_array(&wrap.body()).unwrap();
        assert_eq!(parsed.code, 0);
        assert_eq!(parsed.request_id, 0x0a0b0c0d);
        assert_eq!(parsed.payload, vec![1, 2, 3, 4, 5]);
        assert_eq!(message_type(&wrap.body()), Some(MESSAGE_TYPE_RESPONSE));
        // 空荷载 ERROR 响应：C# 实测 06000000010401000000
        let err = MessageResponseWrap {
            code: RESPONSE_CODE_ERROR,
            request_id: 1,
            payload: Vec::new(),
        };
        assert_eq!(err.to_array(), vec![0x06, 0, 0, 0, 0x01, 0x04, 0x01, 0, 0, 0]);
    }

    #[test]
    fn split_frame_handles_partial_and_multiple_frames() {
        let a = MessageRequestWrap {
            messenger_id: 2003,
            request_id: 7,
            reply: false,
            payload: vec![9, 8],
            timeout: 0,
        };
        let b = MessageResponseWrap {
            code: RESPONSE_CODE_NOT_FOUND,
            request_id: 7,
            payload: Vec::new(),
        };
        let mut stream = a.to_array();
        stream.extend_from_slice(&b.to_array());
        let (body, used) = split_frame(&stream).unwrap().unwrap();
        assert_eq!(body, a.body().as_slice());
        let rest = &stream[used..];
        let (body2, used2) = split_frame(rest).unwrap().unwrap();
        assert_eq!(body2, b.body().as_slice());
        assert_eq!(used2, rest.len());
        // 半个包 → None；长度前缀非法 → Err
        assert!(split_frame(&stream[..6]).unwrap().is_none());
        assert!(split_frame(&[0xff, 0xff, 0xff, 0xff, 0x00]).is_err());
    }
}
