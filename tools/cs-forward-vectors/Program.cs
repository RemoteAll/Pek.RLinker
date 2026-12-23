// 端口转发报头黄金向量（C# 侧）。
// 编译 G:\GitHub\linker\src\linker.forward\ForwardReadPacket.cs / ForwardWritePacket.cs / ForwardFlags.cs 真源码，
// 输出 forward.* 行；Rust 侧 crates/rlinker-core/examples/forward_vectors.rs 对称输出，
// tools/align-cs-forward.ps1 逐行对比（两边必须一模一样）。
using linker.forward;
using System.Net.Sockets;

static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

static void Emit(string key, string value) => Console.WriteLine($"{key}={value}");

static void EmitHeader(string name, ForwardFlags flag, ProtocolType proto, byte bufferSize,
    ushort port, uint srcAddr, ushort srcPort, uint dstAddr, ushort dstPort, byte[] data)
{
    byte[] buffer = new byte[ForwardReadPacket.HeaderLength + data.Length];
    ForwardReadPacket pkt = new ForwardReadPacket(buffer);
    try
    {
        pkt.ProtocolType = proto;
        pkt.BufferSize = bufferSize;
        pkt.Port = port;
        pkt.SrcAddr = srcAddr;
        pkt.SrcPort = srcPort;
        pkt.DstAddr = dstAddr;
        pkt.DstPort = dstPort;
        data.CopyTo(buffer, ForwardReadPacket.HeaderLength);
        pkt.Flag = flag;
        // Length 会写 [0..2] = 总长-2、[2]=0、[3]=0
        pkt.Length = data.Length;

        byte[] memory = pkt.Memory.ToArray();
        byte[] body = memory.AsSpan(4).ToArray(); // PayloadData（= 隧道 Receive 交给上层的部分）
        Emit($"forward.hdr.{name}.prefix", Hex(memory.AsSpan(0, 4).ToArray()));
        Emit($"forward.hdr.{name}", Hex(body));

        ForwardWritePacket w = new ForwardWritePacket(body);
        Emit($"forward.write.{name}.flag", ((byte)w.Flag).ToString());
        Emit($"forward.write.{name}.protocol", ((byte)w.ProtocolType).ToString());
        Emit($"forward.write.{name}.buffer_size", w.BufferSize.ToString());
        Emit($"forward.write.{name}.port", w.Port.ToString());
        Emit($"forward.write.{name}.src_addr", w.SrcAddr.ToString());
        Emit($"forward.write.{name}.src_port", w.SrcPort.ToString());
        Emit($"forward.write.{name}.dst_addr", w.DstAddr.ToString());
        Emit($"forward.write.{name}.dst_port", w.DstPort.ToString());
        byte[] dataPart = body.AsSpan(ForwardReadPacket.HeaderLength - 4).ToArray();
        Emit($"forward.write.{name}.data", Hex(dataPart));
    }
    finally
    {
        pkt.Dispose();
    }
}

Emit("forward.header_length.read", ForwardReadPacket.HeaderLength.ToString());

// 常量
Emit("forward.flag.fin", ((byte)ForwardFlags.Fin).ToString());
Emit("forward.flag.syn", ((byte)ForwardFlags.Syn).ToString());
Emit("forward.flag.rst", ((byte)ForwardFlags.Rst).ToString());
Emit("forward.flag.psh", ((byte)ForwardFlags.Psh).ToString());
Emit("forward.flag.ack", ((byte)ForwardFlags.Ack).ToString());
Emit("forward.flag.urg", ((byte)ForwardFlags.Urg).ToString());
Emit("forward.flag.syn_ack", ((byte)ForwardFlags.SynAck).ToString());
Emit("forward.flag.psh_ack", ((byte)ForwardFlags.PshAck).ToString());
Emit("forward.flag.rst_ack", ((byte)ForwardFlags.RstAck).ToString());
Emit("forward.protocol.tcp", ((byte)ProtocolType.Tcp).ToString());
Emit("forward.protocol.udp", ((byte)ProtocolType.Udp).ToString());

uint lo = 0x7F000001;   // 127.0.0.1（NetworkHelper.ToValue：大端读四字节）
uint lan = 0xC0A8010A;  // 192.168.1.10

// TCP SYN（带数据：C# HandleSynTcp 会把 SYN 的载荷直接写给目标）
EmitHeader("tcp_syn", ForwardFlags.Syn, ProtocolType.Tcp, 3, 19001, 0, 0, lo, 19000,
    System.Text.Encoding.UTF8.GetBytes("ping-syn"));
// TCP SYN + 无数据（标准握手）
EmitHeader("tcp_syn_empty", ForwardFlags.Syn, ProtocolType.Tcp, 3, 19001, 0, 0, lo, 19000, Array.Empty<byte>());
// TCP SYN-ACK（对端回执：SrcAddr/SrcPort = 目标侧连目标用的本地端点）
EmitHeader("tcp_syn_ack", ForwardFlags.SynAck, ProtocolType.Tcp, 3, 19001, lo, 50000, lo, 19000, Array.Empty<byte>());
// TCP PSH（正向数据）
EmitHeader("tcp_psh", ForwardFlags.Psh, ProtocolType.Tcp, 3, 19001, lo, 50000, lo, 19000,
    System.Text.Encoding.UTF8.GetBytes("hello-psh"));
// TCP PSH-ACK（反向数据：目标回的）
EmitHeader("tcp_psh_ack", ForwardFlags.PshAck, ProtocolType.Tcp, 3, 19001, lo, 50000, lan, 8080,
    System.Text.Encoding.UTF8.GetBytes("reply"));
// TCP PSH-ACK 窗口帧（BufferSize=0 暂停，无数据）
EmitHeader("tcp_window0", ForwardFlags.PshAck, ProtocolType.Tcp, 0, 19001, lo, 50000, lo, 19000, Array.Empty<byte>());
// TCP RST / RST-ACK
EmitHeader("tcp_rst", ForwardFlags.Rst, ProtocolType.Tcp, 3, 19001, 0, 0, lo, 19000, Array.Empty<byte>());
EmitHeader("tcp_rst_ack", ForwardFlags.RstAck, ProtocolType.Tcp, 3, 19001, lo, 50000, lo, 19000, Array.Empty<byte>());
// UDP PSH
EmitHeader("udp_psh", ForwardFlags.Psh, ProtocolType.Udp, 3, 0, lo, 40000, lo, 19000,
    System.Text.Encoding.UTF8.GetBytes("udp-payload"));
