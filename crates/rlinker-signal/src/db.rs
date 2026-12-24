//! SQLite 连接封装（公共库 `pek-rcode`）。
//!
//! C# 用一个 LiteDB 文件 `configs/db.db` 存多张表（`signs` / `whiteList` / `relay_server_master` …）；
//! 本项目同样**一个 SQLite 文件**（默认 `signal.db`），各模块在各自的 `open_db` 里建自己的表。

use pek_rcode::dal::Dal;
use pek_rcode::session::SqlSession;

/// 已打开的 SQLite 连接（`Dal` 要一直握着：session 可能借用它的池；`SqlSession: Send`）。
pub(crate) struct Db {
    _dal: Dal,
    pub(crate) session: Box<dyn SqlSession>,
}

/// 打开（或创建）SQLite 文件并开一个会话。失败返回可读原因（调用方决定 warn / 回落内存）。
pub(crate) fn open(path: &str) -> Result<Db, String> {
    let conn = format!("Data Source={path};Provider=SQLite");
    let dal = Dal::open(&conn).map_err(|e| format!("Dal::open 失败：{e}"))?;
    let session = dal
        .open_session()
        .map_err(|e| format!("open_session 失败：{e}"))?;
    Ok(Db { _dal: dal, session })
}
