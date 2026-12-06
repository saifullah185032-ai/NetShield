using System.Runtime.InteropServices;
using System.Xml;
using System.Xml.Linq;
using NetShield.Scanner.Native;

namespace NetShield.Scanner.Services;

public record WifiSavedProfile(string Name);

/// <summary>
/// Authorized recovery of Wi-Fi passwords already saved on this Windows
/// machine, through the Windows WLAN API — the same data the "Network and
/// Sharing Center" UI can show. It never touches any network, local or
/// remote; it only reads Windows' own stored profile data for networks this
/// machine has already joined. Revealing a key (not just listing profile
/// names) requires the process to run as Administrator — a clear error is
/// raised if not, rather than a cryptic failure.
///
/// This replaced parsing the text output of `netsh wlan ...`, which only
/// worked on English-language Windows (it searched for the literal labels
/// "All User Profile" and "Key Content") and could misfire on any output
/// containing the word "administrator". The WLAN API returns structured data
/// whatever the display language, and nothing is written to disk.
/// </summary>
public class WifiCredentialService
{
    private const string AccessMessage =
        "Windows did not release the saved key. Run NetShield as Administrator to reveal Wi-Fi passwords.";

    public Task<List<WifiSavedProfile>> ListSavedProfilesAsync() => Task.Run(ListSavedProfilesCore);

    /// <summary>Returns the saved key for one profile, or null if the profile has
    /// no pre-shared key (open or enterprise network). Throws with a specific
    /// message when Windows withholds the key (not elevated) or the WLAN
    /// service is unavailable.</summary>
    public Task<string?> RevealKeyAsync(string profileName) => Task.Run(() => RevealKeyCore(profileName));

    private static List<WifiSavedProfile> ListSavedProfilesCore()
    {
        var names = new List<string>();

        WithEachInterface((handle, guid) =>
        {
            var guidCopy = guid;
            if (WlanProfileNativeMethods.WlanGetProfileList(handle, ref guidCopy, IntPtr.Zero, out var listPtr) != 0)
                return false;
            try
            {
                var count = Marshal.ReadInt32(listPtr);
                var itemSize = Marshal.SizeOf<WLAN_PROFILE_INFO>();
                var iterator = IntPtr.Add(listPtr, 8); // past dwNumberOfItems + dwIndex
                for (var i = 0; i < count; i++)
                {
                    var info = Marshal.PtrToStructure<WLAN_PROFILE_INFO>(iterator);
                    if (!string.IsNullOrWhiteSpace(info.strProfileName)) names.Add(info.strProfileName.Trim());
                    iterator = IntPtr.Add(iterator, itemSize);
                }
            }
            finally
            {
                WlanNativeMethods.WlanFreeMemory(listPtr);
            }
            return false; // keep going: profiles are stored per interface
        });

        return names.Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(n => n, StringComparer.CurrentCultureIgnoreCase)
            .Select(n => new WifiSavedProfile(n))
            .ToList();
    }

    private static string? RevealKeyCore(string profileName)
    {
        string? result = null;
        var found = false;

        WithEachInterface((handle, guid) =>
        {
            var guidCopy = guid;
            uint flags = WlanProfileNativeMethods.WLAN_PROFILE_GET_PLAINTEXT_KEY;
            var rc = WlanProfileNativeMethods.WlanGetProfile(
                handle, ref guidCopy, profileName, IntPtr.Zero, out var xmlPtr, ref flags, out _);

            if (rc == WlanProfileNativeMethods.ERROR_NOT_FOUND) return false; // profile lives on another interface
            if (rc is WlanProfileNativeMethods.ERROR_ACCESS_DENIED or WlanProfileNativeMethods.ERROR_PRIVILEGE_NOT_HELD)
                throw new InvalidOperationException(AccessMessage);
            if (rc != 0)
                throw new InvalidOperationException($"Windows could not read the profile (error {rc}).");

            try
            {
                var xml = Marshal.PtrToStringUni(xmlPtr) ?? string.Empty;
                result = ExtractKeyFromProfileXml(xml);
                found = true;
            }
            finally
            {
                WlanNativeMethods.WlanFreeMemory(xmlPtr);
            }
            return true; // stop searching
        });

        if (!found)
            throw new InvalidOperationException($"No saved Wi-Fi profile named '{profileName}' was found.");
        return result;
    }

    /// <summary>
    /// Pulls the pre-shared key out of a WLAN profile XML document. Language-
    /// and namespace-independent (matches element local names). Returns null
    /// when the profile has no shared key; throws the access message when the
    /// key is still encrypted (<c>&lt;protected&gt;true</c>), which is what
    /// Windows returns to a non-elevated caller. Internal for unit testing.
    /// </summary>
    internal static string? ExtractKeyFromProfileXml(string xml)
    {
        using var reader = XmlReader.Create(new StringReader(xml),
            new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
        var doc = XDocument.Load(reader);

        var sharedKey = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "sharedKey");
        if (sharedKey is null) return null;

        var keyMaterial = sharedKey.Elements().FirstOrDefault(e => e.Name.LocalName == "keyMaterial")?.Value;
        if (string.IsNullOrWhiteSpace(keyMaterial)) return null;

        var isProtected = sharedKey.Elements().FirstOrDefault(e => e.Name.LocalName == "protected")?.Value;
        if (string.Equals(isProtected, "true", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(AccessMessage);

        return keyMaterial.Trim();
    }

    /// <summary>Opens a WLAN client handle, enumerates interfaces, and calls
    /// <paramref name="visit"/> for each until it returns true.</summary>
    private static void WithEachInterface(Func<IntPtr, Guid, bool> visit)
    {
        var open = WlanNativeMethods.WlanOpenHandle(2, IntPtr.Zero, out _, out var clientHandle);
        if (open != 0)
            throw new InvalidOperationException(
                "The Windows WLAN service is not available (no Wi-Fi adapter, or the WLAN AutoConfig service is stopped).");

        try
        {
            if (WlanNativeMethods.WlanEnumInterfaces(clientHandle, IntPtr.Zero, out var interfaceListPtr) != 0)
                return;
            try
            {
                var count = Marshal.ReadInt32(interfaceListPtr);
                var itemSize = Marshal.SizeOf<WLAN_INTERFACE_INFO>();
                var iterator = IntPtr.Add(interfaceListPtr, 8);
                for (var i = 0; i < count; i++)
                {
                    var info = Marshal.PtrToStructure<WLAN_INTERFACE_INFO>(iterator);
                    if (visit(clientHandle, info.InterfaceGuid)) return;
                    iterator = IntPtr.Add(iterator, itemSize);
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
    }
}
