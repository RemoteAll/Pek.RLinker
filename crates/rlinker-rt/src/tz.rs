//! 本地时区偏移（秒，东区为正）：给 C# `DateTime.Now` 口径用（`FlowInfo.Start/Now` 是 Local kind）。

/// Windows：`GetTimeZoneInformation`（`Bias` 分钟，西区为正 → 取负）。
#[cfg(windows)]
pub fn local_tz_offset_seconds() -> i64 {
    #[repr(C)]
    struct SystemTime {
        w_year: u16,
        w_month: u16,
        w_day_of_week: u16,
        w_day: u16,
        w_hour: u16,
        w_minute: u16,
        w_second: u16,
        w_milliseconds: u16,
    }
    #[repr(C)]
    struct TzInfo {
        bias: i32,
        standard_name: [u16; 32],
        standard_date: SystemTime,
        standard_bias: i32,
        daylight_name: [u16; 32],
        daylight_date: SystemTime,
        daylight_bias: i32,
    }
    extern "system" {
        fn GetTimeZoneInformation(tzi: *mut TzInfo) -> u32;
    }
    let mut info: TzInfo = unsafe { std::mem::zeroed() };
    let r = unsafe { GetTimeZoneInformation(&mut info) };
    // 返回值 2 = TIME_ZONE_ID_DAYLIGHT，其余按标准时间
    let bias = if r == 2 {
        info.bias + info.daylight_bias
    } else {
        info.bias
    };
    -(bias as i64) * 60
}

/// Unix：`localtime_r` 的 `tm_gmtoff`。
#[cfg(unix)]
pub fn local_tz_offset_seconds() -> i64 {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return 0;
        }
        tm.tm_gmtoff as i64
    }
}

/// 其它平台：0（UTC）。
#[cfg(not(any(windows, unix)))]
pub fn local_tz_offset_seconds() -> i64 {
    0
}
