//! 对应 C# `linker.messenger.action`（`ActionMessengerIds` 3601~3604）——「自定义验证参数」。
//!
//! | id | 名字 | 载荷 → 应答 |
//! |---|---|---|
//! | 3601 / 3602 | `Get` / `GetForward` | 3601 回 `string`（静态验证参数）；3602 载荷 `string(目标)` → `SendReply 3601`（**空载荷**）→ OK 且非空才回 |
//! | 3603 / 3604 | `Set` / `SetForward` | 3603 收 `string`（**不回包**：C# `ActionClientMessenger.Set` 不 `connection.Write`，服务端 `Reply` 就不发）；3604 载荷 `KeyValuePair<string,string>`（Key=目标，Value=参数）→ `SendReply 3603` |

pub const ACTION_GET: u16 = 3601;
pub const ACTION_GET_FORWARD: u16 = 3602;
pub const ACTION_SET: u16 = 3603;
pub const ACTION_SET_FORWARD: u16 = 3604;
pub const ACTION_NONE: u16 = 3699;
