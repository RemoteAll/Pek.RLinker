// SOCKS5 协议解析/组装的黄金向量（C# 侧）。
// 编译 G:\GitHub\linker\src\linker.libs\socks5\Socks5Parser.cs / Socks5Enum.cs 真源码，
// 输出 socks5.* 行；Rust 侧 crates/rlinker-core/examples/socks5_vectors.rs 对称输出，
// tools/align-cs-socks5.ps1 逐行对比（两边必须一模一样）。
using linker.libs.socks5;
using System.Net;
using System.Text;

static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();
static void Emit(string key, string value) => Console.WriteLine($"{key}={value}");

// ---- 校验器 ----
byte[] greet = [5, 1, 0];
Emit("socks5.validate.request.valid", Socks5Parser.ValidateRequestData(greet).ToString());
Emit("socks5.validate.request.too_short1", Socks5Parser.ValidateRequestData(new byte[] { 5, 2, 0 }).ToString());
Emit("socks5.validate.request.too_short2", Socks5Parser.ValidateRequestData(new byte[] { 5 }).ToString());

byte[] cmdIpv4 = [5, 1, 0, 1, 127, 0, 0, 1, 0x4a, 0x38];
Emit("socks5.validate.command.valid", Socks5Parser.ValidateCommandData(cmdIpv4).ToString());
Emit("socks5.validate.command.too_short", Socks5Parser.ValidateCommandData(cmdIpv4.AsSpan(0, 9).ToArray()).ToString());

byte[] domName = Encoding.UTF8.GetBytes("baidu.com");
byte[] cmdDomain = [5, 1, 0, 3, (byte)domName.Length, .. domName, 0x00, 0x50];
Emit("socks5.validate.command.domain_valid", Socks5Parser.ValidateCommandData(cmdDomain).ToString());
Emit("socks5.validate.command.domain_too_short", Socks5Parser.ValidateCommandData(cmdDomain.AsSpan(0, cmdDomain.Length - 1).ToArray()).ToString());

byte[] auth = [1, 4, (byte)'u', (byte)'s', (byte)'e', (byte)'r', 3, (byte)'p', (byte)'w', (byte)'d'];
Emit("socks5.validate.auth.password_valid", Socks5Parser.ValidateAuthData(auth, Socks5EnumAuthType.Password).ToString());
Emit("socks5.validate.auth.password_too_short", Socks5Parser.ValidateAuthData(auth.AsSpan(0, 5).ToArray(), Socks5EnumAuthType.Password).ToString());
Emit("socks5.validate.auth.no_auth", Socks5Parser.ValidateAuthData(new byte[] { 5, 1, 0 }, Socks5EnumAuthType.NoAuth).ToString());

Emit("socks5.validate.data.step_request", Socks5Parser.ValidateData(Socks5EnumStep.Request, greet).ToString());
Emit("socks5.validate.data.step_command", Socks5Parser.ValidateData(Socks5EnumStep.Command, cmdIpv4).ToString());
Emit("socks5.validate.data.step_auth", Socks5Parser.ValidateData(Socks5EnumStep.Auth, auth).ToString());
Emit("socks5.validate.data.step_forward", Socks5Parser.ValidateData(Socks5EnumStep.Forward, new byte[] { 1 }).ToString());
Emit("socks5.validate.data.step_forward_udp", Socks5Parser.ValidateData(Socks5EnumStep.ForwardUdp, new byte[] { 1 }).ToString());

// ---- 认证辅助 ----
Emit("socks5.auth_methods", Hex(Socks5Parser.GetAuthMethods(new byte[] { 5, 2, 0, 2 }).Select(m => (byte)m).ToArray()));
var (user, pass) = Socks5Parser.GetPasswordAuthInfo(auth.AsSpan());
Emit("socks5.password_auth", user + "|" + pass);

// ---- 远端地址解析（命令 / UDP 中继头复用同一函数） ----
{
    ReadOnlyMemory<byte> ep = Socks5Parser.GetRemoteEndPoint(cmdIpv4, out Socks5EnumAddressType atyp, out ushort port, out int index);
    Emit("socks5.endpoint.ipv4.atyp", ((byte)atyp).ToString());
    Emit("socks5.endpoint.ipv4.addr", Hex(ep.ToArray()));
    Emit("socks5.endpoint.ipv4.port", port.ToString());
    Emit("socks5.endpoint.ipv4.index", index.ToString());
}
{
    ReadOnlyMemory<byte> ep = Socks5Parser.GetRemoteEndPoint(cmdDomain, out Socks5EnumAddressType atyp, out ushort port, out int index);
    Emit("socks5.endpoint.domain.atyp", ((byte)atyp).ToString());
    Emit("socks5.endpoint.domain.addr", Hex(ep.ToArray()));
    Emit("socks5.endpoint.domain.port", port.ToString());
    Emit("socks5.endpoint.domain.index", index.ToString());
}
byte[] udpDatagram = [0, 0, 0, 1, 192, 168, 1, 10, 0x1f, 0x90, (byte)'h', (byte)'e', (byte)'l', (byte)'l', (byte)'o'];
{
    ReadOnlyMemory<byte> ep = Socks5Parser.GetRemoteEndPoint(udpDatagram, out Socks5EnumAddressType atyp, out ushort port, out int index);
    Emit("socks5.endpoint.udp.atyp", ((byte)atyp).ToString());
    Emit("socks5.endpoint.udp.addr", Hex(ep.ToArray()));
    Emit("socks5.endpoint.udp.port", port.ToString());
    Emit("socks5.endpoint.udp.index", index.ToString());
    Emit("socks5.udp_data", Hex(Socks5Parser.GetUdpData(udpDatagram).ToArray()));
}

// ---- CONNECT 回复（C# 缺陷：端口写在整块 buffer 末尾；这里只取 0.0.0.0:0 这种两边一致的输入） ----
{
    byte[] buf = new byte[1024];
    Memory<byte> resp = Socks5Parser.MakeConnectResponse(buf, new IPEndPoint(IPAddress.Any, 0), 0);
    Emit("socks5.make_connect_response.ipv4_any0", Hex(resp.ToArray()));
    Emit("socks5.make_connect_response.ipv4_any0.len", resp.Length.ToString());
}
