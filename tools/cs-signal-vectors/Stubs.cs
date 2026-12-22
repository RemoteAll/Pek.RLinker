// 只为了让 linker.messenger\MessengerWrap.cs 在本工程里能编译：它只把 IConnection 当属性类型引用。
// （真实实现在 G:\GitHub\linker\src\linker.messenger\IConnection.cs，依赖很多，向量只需要帧编解码。）
namespace linker.messenger
{
    public interface IConnection
    {
    }
}
