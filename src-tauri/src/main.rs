//! Tauri 桌面壳（薄封装）。
//!
//! 设计：内核能力（打洞/组网/配置）全部由 `rlinker-rt` 与 agent 的 Web 配置 API 提供；
//! 桌面壳只负责展示与调用，保证桌面 / 手机(Tauri2 mobile) / 浏览器 / 嵌入式 共用同一套逻辑。
//!
//! 说明：本 crate 独立于主工作区（见根 Cargo.toml 的 `exclude = ["src-tauri"]`），
//! 需要 Tauri 工具链（`cargo install tauri-cli` 或 `npm install`）后单独构建。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running rlinker desktop");
}
