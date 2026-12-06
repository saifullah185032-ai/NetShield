using System.Runtime.InteropServices;

namespace NetShield.Scanner.Native;

// Native Wifi (WLAN) calls for *saved profiles*. Kept apart from WlanInterop.cs
// on purpose: that file is the strictly read-only scanning surface (interface
// state, visible networks) and says it never touches profiles or keys. These
// two calls are used only by the explicitly user-initiated "Wi-Fi Credential
// Recovery" feature for networks this same machine has already joined.

[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
internal struct WLAN_PROFILE_INFO
{
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
    public string strProfileName;
    public uint dwFlags;
}

internal static class WlanProfileNativeMethods
{
    // WLAN_PROFILE_GET_PLAINTEXT_KEY: ask for the key unencrypted. Windows only
    // honours this for a caller with the necessary rights (an elevated process);
    // otherwise the key stays encrypted and the XML says <protected>true</protected>.
    internal const uint WLAN_PROFILE_GET_PLAINTEXT_KEY = 4;

    internal const uint ERROR_ACCESS_DENIED = 5;
    internal const uint ERROR_NOT_FOUND = 1168;
    internal const uint ERROR_PRIVILEGE_NOT_HELD = 1314;

    [DllImport("wlanapi.dll")]
    internal static extern uint WlanGetProfileList(IntPtr hClientHandle, ref Guid pInterfaceGuid,
        IntPtr pReserved, out IntPtr ppProfileList);

    [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
    internal static extern uint WlanGetProfile(IntPtr hClientHandle, ref Guid pInterfaceGuid,
        string strProfileName, IntPtr pReserved, out IntPtr pstrProfileXml,
        ref uint pdwFlags, out uint pdwGrantedAccess);
}
