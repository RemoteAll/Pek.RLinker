//! `linker.messenger` 信令帧的黄金向量（Rust 侧）。
//!
//! 对端：C# `tools/cs-signal-vectors`（直接编译 `linker.messenger\MessengerWrap.cs` + `linker.libs\extends\NumberExtends.cs`）。
//! 两边输出必须逐行逐字节一致（`tools/align-cs-signal.ps1` 对比）。

use rlinker_core::messenger::{
    tunnel_messenger_ids, MessageRequestWrap, MessageResponseWrap, MESSAGE_TYPE_REQUEST,
    MESSAGE_TYPE_RESPONSE, RESPONSE_CODE_ERROR, RESPONSE_CODE_NOT_CONNECT,
    RESPONSE_CODE_NOT_FOUND, RESPONSE_CODE_OK, RESPONSE_CODE_TIMEOUT,
};

fn emit(key: &str, bytes: &[u8]) {
    let mut line = String::from(key);
    line.push('=');
    for b in bytes {
        line.push_str(&format!("{b:02x}"));
    }
    println!("{line}");
}

fn emit_text(key: &str, value: &str) {
    println!("{key}={value}");
}

fn main() {
    emit_text("signal.req.type_request", &MESSAGE_TYPE_REQUEST.to_string());
    emit_text("signal.resp.type_response", &MESSAGE_TYPE_RESPONSE.to_string());
    emit_text("signal.code.ok", &RESPONSE_CODE_OK.to_string());
    emit_text("signal.code.not_connect", &RESPONSE_CODE_NOT_CONNECT.to_string());
    emit_text("signal.code.not_found", &RESPONSE_CODE_NOT_FOUND.to_string());
    emit_text("signal.code.timeout", &RESPONSE_CODE_TIMEOUT.to_string());
    emit_text("signal.code.error", &RESPONSE_CODE_ERROR.to_string());

    // 请求帧：MessengerId=2003(Begin) RequestId=0x01020304 Reply=true payload=aa bb cc
    {
        let wrap = MessageRequestWrap {
            messenger_id: tunnel_messenger_ids::BEGIN,
            request_id: 0x0102_0304,
            reply: true,
            payload: vec![0xaa, 0xbb, 0xcc],
            timeout: 0,
        };
        emit("signal.req.encode.1", &wrap.to_array());
        let parsed = MessageRequestWrap::from_array(&wrap.body()).unwrap();
        emit_text("signal.req.decode.1.reply", if parsed.reply { "true" } else { "false" });
        emit_text("signal.req.decode.1.request_id", &parsed.request_id.to_string());
        emit_text(
            "signal.req.decode.1.messenger_id",
            &parsed.messenger_id.to_string(),
        );
        emit("signal.req.decode.1.payload", &parsed.payload);
    }

    // 请求帧：无回复、空荷载、MessengerId=2099(None)
    {
        let wrap = MessageRequestWrap {
            messenger_id: tunnel_messenger_ids::NONE,
            request_id: 0,
            reply: false,
            payload: Vec::new(),
            timeout: 0,
        };
        emit("signal.req.encode.2", &wrap.to_array());
    }

    // 响应帧：OK + payload 01..05
    {
        let wrap = MessageResponseWrap {
            code: RESPONSE_CODE_OK,
            request_id: 0x0a0b_0c0d,
            payload: vec![1, 2, 3, 4, 5],
        };
        emit("signal.resp.encode.1", &wrap.to_array());
        let parsed = MessageResponseWrap::from_array(&wrap.body()).unwrap();
        emit_text("signal.resp.decode.1.code", &parsed.code.to_string());
        emit_text("signal.resp.decode.1.request_id", &parsed.request_id.to_string());
        emit("signal.resp.decode.1.payload", &parsed.payload);
    }

    // 响应帧：ERROR + 空荷载
    {
        let wrap = MessageResponseWrap {
            code: RESPONSE_CODE_ERROR,
            request_id: 1,
            payload: Vec::new(),
        };
        emit("signal.resp.encode.2", &wrap.to_array());
    }
}
