//! 可执行入口（桌面 / Linux / 无头）。
//! 逻辑全部在 lib（`rlinker_agent::run`），手机端把同一个库链接进 App 进程（见 `crates/rlinker-mobile`）。

fn main() -> anyhow::Result<()> {
    rlinker_agent::run()
}
