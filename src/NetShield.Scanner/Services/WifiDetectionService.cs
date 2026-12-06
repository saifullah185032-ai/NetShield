using System.Runtime.InteropServices;
using System.Text;
using NetShield.Scanner.Native;

namespace NetShield.Scanner.Services;

public record WifiNetworkInfo(
    string Ssid,
    bool IsConnected,
    bool SecurityEnabled,
    int SignalQualityPercent,
    uint AuthAlgorithm,
    uint CipherAlgorithm);

/// <summary>
/// Enumerates visible Wi-Fi networks and the current connection using the
/// Windows WLAN API. Read-only: no profile creation, no key retrieval, no
/// connect/disconnect actions. Windows-only (requires net10.0-windows).
/// </summary>
public class WifiDetectionService
{
    /// <summary>WLAN_AVAILABLE_NETWORK_CONNECTED: set on the one listed network the adapter is currently joined to.</summary>
    private const uint WlanAvailableNetworkConnected = 0x00000001;

    public List<WifiNetworkInfo> GetVisibleNetworks()
    {
        // Native interop with a system DLL is the one place a single bad
        // offset or a driver quirk can bring down the whole process. This
        // method must never throw past its own boundary — worst case, the
        // UI sees an empty list and can retry, not a crash.
        try
        {
            return GetVisibleNetworksCore();
        }
        catch
        {
            return new List<WifiNetworkInfo>();
        }
    }

    private List<WifiNetworkInfo> GetVisibleNetworksCore()
    {
        var results = new List<WifiNetworkInfo>();

        var openResult = WlanNativeMethods.WlanOpenHandle(2, IntPtr.Zero, out _, out var clientHandle);
        if (openResult != 0) return results; // WLAN service unavailable — return empty, don't throw

        try
        {
            var enumResult = WlanNativeMethods.WlanEnumInterfaces(clientHandle, IntPtr.Zero, out var interfaceListPtr);
            if (enumResult != 0) return results;

            try
            {
                var numberOfItems = Marshal.ReadInt32(interfaceListPtr);
                var listIterator = IntPtr.Add(interfaceListPtr, 8); // past dwNumberOfItems + dwIndex

                for (var i = 0; i < numberOfItems; i++)
                {
                    var ifaceInfo = Marshal.PtrToStructure<WLAN_INTERFACE_INFO>(listIterator);
                    var guid = ifaceInfo.InterfaceGuid;

                    var netListResult = WlanNativeMethods.WlanGetAvailableNetworkList(
                        clientHandle, ref guid, 0, IntPtr.Zero, out var networkListPtr);

                    if (netListResult == 0)
                    {
                        try
                        {
                            var networkCount = Marshal.ReadInt32(networkListPtr);
                            var networkStructSize = Marshal.SizeOf<WLAN_AVAILABLE_NETWORK>();
                            var networkIterator = IntPtr.Add(networkListPtr, 8);

                            for (var n = 0; n < networkCount; n++)
                            {
                                var net = Marshal.PtrToStructure<WLAN_AVAILABLE_NETWORK>(networkIterator);

                                // Defensive clamp: uSSIDLength comes straight from the OS and
                                // the SSID buffer (ucSSID) is a fixed 32 bytes per DOT11_SSID.
                                // Never trust the reported length past that buffer's actual
                                // size, whatever the cause of a mismatch might be.
                                var ssidLen = Math.Clamp((int)net.dot11Ssid.uSSIDLength, 0, net.dot11Ssid.ucSSID?.Length ?? 0);
                                var ssid = ssidLen > 0
                                    ? Encoding.UTF8.GetString(net.dot11Ssid.ucSSID!, 0, ssidLen)
                                    : "(hidden)";

                                results.Add(new WifiNetworkInfo(
                                    Ssid: ssid,
                                    // The adapter being connected says nothing about WHICH listed network it is
                                    // connected to; Windows marks that one with WLAN_AVAILABLE_NETWORK_CONNECTED.
                                    // (Every visible network used to show "Connected: True".)
                                    IsConnected: ifaceInfo.isState == WLAN_INTERFACE_STATE.Connected &&
                                                 (net.dwFlags & WlanAvailableNetworkConnected) != 0,
                                    SecurityEnabled: net.bSecurityEnabled,
                                    SignalQualityPercent: (int)net.wlanSignalQuality,
                                    AuthAlgorithm: net.dot11DefaultAuthAlgorithm,
                                    CipherAlgorithm: net.dot11DefaultCipherAlgorithm));

                                networkIterator = IntPtr.Add(networkIterator, networkStructSize);
                            }
                        }
                        finally
                        {
                            WlanNativeMethods.WlanFreeMemory(networkListPtr);
                        }
                    }

                    var ifaceStructSize = Marshal.SizeOf<WLAN_INTERFACE_INFO>();
                    listIterator = IntPtr.Add(listIterator, ifaceStructSize);
                }
            }
            finally
            {
                WlanNativeMethods.WlanFreeMemory(interfaceListPtr);
            }
        }
        finally
        {
            WlanNativeMethods.WlanCloseHandle(clientHandle, IntPtr.Zero);
        }

        return CollapseDuplicates(results);
    }

    /// <summary>
    /// Windows can list the same SSID more than once (e.g. a 2.4/5 GHz or mesh pair, or two security
    /// profiles). One row per SSID is what a person expects: the connected one if there is one,
    /// otherwise the strongest signal. Hidden networks have no name to merge on, so all are kept.
    /// </summary>
    internal static List<WifiNetworkInfo> CollapseDuplicates(List<WifiNetworkInfo> networks)
    {
        var result = new List<WifiNetworkInfo>();
        foreach (var group in networks.GroupBy(n => n.Ssid, StringComparer.Ordinal))
        {
            if (group.Key == "(hidden)") { result.AddRange(group); continue; }
            result.Add(group.OrderByDescending(n => n.IsConnected).ThenByDescending(n => n.SignalQualityPercent).First());
        }
        return result;
    }

    /// Human-readable encryption label from the raw auth/cipher algorithm codes,
    /// used by the Wi-Fi audit module (Phase 5) to flag legacy/weak configurations.
    public static string DescribeEncryption(uint authAlgorithm, uint cipherAlgorithm)
    {
        var auth = authAlgorithm switch
        {
            1 => "Open",
            2 => "Shared Key (WEP)",
            3 => "WPA-Enterprise",
            4 => "WPA-PSK",
            5 => "WPA-None",
            6 => "RSNA (WPA2-Enterprise)",
            7 => "RSNA-PSK (WPA2-PSK)",
            8 => "WPA3-SAE",
            _ => "Unknown"
        };
        var cipher = cipherAlgorithm switch
        {
            0 => "None",
            1 => "WEP40",
            2 => "TKIP",
            4 => "CCMP (AES)",
            5 => "WEP104",
            _ => "Unknown"
        };
        return $"{auth} / {cipher}";
    }
}
