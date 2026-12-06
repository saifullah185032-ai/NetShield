using System.Runtime.InteropServices;

namespace NetShield.Scanner.Native;

// Minimal, read-only subset of the Windows Native Wifi (WLAN) API.
// Only queries interface state and visible network lists — never touches
// profiles, keys, or connection actions. See Microsoft docs: wlanapi.h.

[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
internal struct WLAN_INTERFACE_INFO
{
    public Guid InterfaceGuid;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
    public string strInterfaceDescription;
    public WLAN_INTERFACE_STATE isState;
}

internal enum WLAN_INTERFACE_STATE
{
    NotReady = 0, Connected = 1, AdHocNetworkFormed = 2, Disconnecting = 3,
    Disconnected = 4, Associating = 5, Discovering = 6, Authenticating = 7
}

[StructLayout(LayoutKind.Sequential)]
internal struct WLAN_INTERFACE_INFO_LIST
{
    public uint dwNumberOfItems;
    public uint dwIndex;
    // Followed by dwNumberOfItems WLAN_INTERFACE_INFO structs (marshaled manually).
}

[StructLayout(LayoutKind.Sequential)]
internal struct DOT11_SSID
{
    public uint uSSIDLength;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
    public byte[] ucSSID;
}

[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
internal struct WLAN_AVAILABLE_NETWORK
{
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
    public string strProfileName;
    public DOT11_SSID dot11Ssid;
    public uint dot11BssType;
    public uint uNumberOfBssids;
    public bool bNetworkConnectable;
    public uint wlanNotConnectableReason;
    public uint uNumberOfPhyTypes;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
    public uint[] dot11PhyTypes;
    public bool bMorePhyTypes;
    public uint wlanSignalQuality; // 0-100
    public bool bSecurityEnabled;
    public uint dot11DefaultAuthAlgorithm;
    public uint dot11DefaultCipherAlgorithm;
    public uint dwFlags;
    public uint dwReserved;
}

internal static class WlanNativeMethods
{
    [DllImport("wlanapi.dll")]
    internal static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved,
        out uint pdwNegotiatedVersion, out IntPtr phClientHandle);

    [DllImport("wlanapi.dll")]
    internal static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

    [DllImport("wlanapi.dll")]
    internal static extern uint WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved,
        out IntPtr ppInterfaceList);

    [DllImport("wlanapi.dll")]
    internal static extern uint WlanGetAvailableNetworkList(IntPtr hClientHandle,
        ref Guid pInterfaceGuid, uint dwFlags, IntPtr pReserved, out IntPtr ppAvailableNetworkList);

    [DllImport("wlanapi.dll")]
    internal static extern void WlanFreeMemory(IntPtr pMemory);
}
