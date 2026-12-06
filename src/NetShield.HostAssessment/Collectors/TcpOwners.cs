using System.Net;
using System.Runtime.InteropServices;

namespace NetShield.Agent.Collectors;

public record TcpListener(IPAddress Address, int Port, int ProcessId);

/// <summary>
/// Which process owns each listening TCP port, from the Windows IP Helper table (GetExtendedTcpTable, listening sockets only).
/// The parsing is separate from the system call so it can be tested with hand-built buffers. If the call fails the caller falls
/// back to the plain listener list without owners: the report then simply has no Program column values.
/// </summary>
public static class TcpOwners
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidListener = 3;
    private const uint ErrorInsufficientBuffer = 122;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int addressFamily, int tableClass, uint reserved);

    /// <summary>A port number is stored in the low 16 bits of a DWORD, in network byte order.</summary>
    internal static int DecodePort(int dword) => ((dword & 0xFF) << 8) | ((dword >> 8) & 0xFF);

    /// <summary>MIB_TCPTABLE_OWNER_PID: a count, then rows of 24 bytes (state, local address, local port, remote address, remote port, pid).</summary>
    public static List<TcpListener> ParseV4(ReadOnlySpan<byte> table)
    {
        var result = new List<TcpListener>();
        if (table.Length < 4) return result;

        var count = BitConverter.ToInt32(table[..4]);
        const int rowSize = 24;
        for (var i = 0; i < count; i++)
        {
            var offset = 4 + i * rowSize;
            if (offset + rowSize > table.Length) break;

            var address = new IPAddress(table.Slice(offset + 4, 4));
            var port = DecodePort(BitConverter.ToInt32(table.Slice(offset + 8, 4)));
            var pid = BitConverter.ToInt32(table.Slice(offset + 20, 4));
            result.Add(new TcpListener(address, port, pid));
        }
        return result;
    }

    /// <summary>MIB_TCP6TABLE_OWNER_PID: rows of 56 bytes (local address 16, scope 4, port 4, remote address 16, scope 4, port 4, state 4, pid 4).</summary>
    public static List<TcpListener> ParseV6(ReadOnlySpan<byte> table)
    {
        var result = new List<TcpListener>();
        if (table.Length < 4) return result;

        var count = BitConverter.ToInt32(table[..4]);
        const int rowSize = 56;
        for (var i = 0; i < count; i++)
        {
            var offset = 4 + i * rowSize;
            if (offset + rowSize > table.Length) break;

            var scope = BitConverter.ToUInt32(table.Slice(offset + 16, 4));
            var address = new IPAddress(table.Slice(offset, 16), scope);
            var port = DecodePort(BitConverter.ToInt32(table.Slice(offset + 20, 4)));
            var pid = BitConverter.ToInt32(table.Slice(offset + 52, 4));
            result.Add(new TcpListener(address, port, pid));
        }
        return result;
    }

    /// <summary>Empty when the system call is unavailable or fails.</summary>
    public static List<TcpListener> Collect()
    {
        try
        {
            var all = new List<TcpListener>();
            all.AddRange(ParseV4(ReadTable(AfInet)));
            all.AddRange(ParseV6(ReadTable(AfInet6)));
            return all;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or InvalidOperationException)
        {
            return new List<TcpListener>();
        }
    }

    private static byte[] ReadTable(int addressFamily)
    {
        var size = 0;
        for (var attempt = 0; attempt < 4; attempt++)
        {
            var probe = GetExtendedTcpTable(IntPtr.Zero, ref size, true, addressFamily, TcpTableOwnerPidListener, 0);
            if (probe != ErrorInsufficientBuffer && probe != 0) throw new InvalidOperationException($"GetExtendedTcpTable failed ({probe}).");

            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                var result = GetExtendedTcpTable(buffer, ref size, true, addressFamily, TcpTableOwnerPidListener, 0);
                if (result == 0)
                {
                    var bytes = new byte[size];
                    Marshal.Copy(buffer, bytes, 0, size);
                    return bytes;
                }
                if (result != ErrorInsufficientBuffer) throw new InvalidOperationException($"GetExtendedTcpTable failed ({result}).");
                // the table grew between the two calls: try again with the new size
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        throw new InvalidOperationException("The TCP table kept changing size.");
    }
}
