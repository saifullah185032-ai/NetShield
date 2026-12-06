using System.Text.RegularExpressions;
using NetShield.Vulnerability;

namespace NetShield.Agent.Collectors;

/// <summary>
/// Maps an installed program to its CPE name so NVD can be asked about its exact version. The mapping is a small, hand-curated list of
/// widely used products whose NVD vendor/product names are well established: guessing CPEs for arbitrary programs would produce wrong
/// matches, so a program that is not on the list is simply not checked (the report says how many were).
/// Add entries only when the NVD CPE vendor and product are known to be right.
/// </summary>
public static class SoftwareCpe
{
    private record Alias(string NamePrefix, string Vendor, string Product);

    private static readonly Alias[] Aliases =
    {
        new("7-Zip", "7-zip", "7-zip"),
        new("Google Chrome", "google", "chrome"),
        new("Mozilla Firefox", "mozilla", "firefox"),
        new("Mozilla Thunderbird", "mozilla", "thunderbird"),
        new("VLC media player", "videolan", "vlc_media_player"),
        new("Notepad++", "notepad-plus-plus", "notepad++"),
        new("WinRAR", "rarlab", "winrar"),
        new("OpenVPN", "openvpn", "openvpn"),
        new("Wireshark", "wireshark", "wireshark"),
        new("Nmap", "nmap", "nmap"),
        new("PuTTY", "putty", "putty"),
        new("FileZilla", "filezilla-project", "filezilla_client"),
        new("WinSCP", "winscp", "winscp"),
        new("Python", "python", "python"),
        new("Node.js", "nodejs", "node.js"),
        new("Git", "git-scm", "git"),
        new("LibreOffice", "libreoffice", "libreoffice"),
        new("Oracle VM VirtualBox", "oracle", "vm_virtualbox"),
        new("VMware Workstation", "vmware", "workstation"),
        new("TeamViewer", "teamviewer", "teamviewer"),
        new("AnyDesk", "anydesk", "anydesk"),
        new("Audacity", "audacityteam", "audacity"),
        new("GIMP", "gimp", "gimp"),
        new("Apache HTTP Server", "apache", "http_server"),
        new("PostgreSQL", "postgresql", "postgresql"),
        new("MySQL Server", "oracle", "mysql"),
    };

    private static readonly Regex SafeVersion = new(@"^[0-9A-Za-z][0-9A-Za-z._+-]{0,40}$", RegexOptions.Compiled);

    /// <summary>The CPE 2.3 name for a recognised program with a usable version, otherwise null.</summary>
    public static string? TryBuild(SoftwareItem item)
    {
        if (string.IsNullOrWhiteSpace(item.Version)) return null;
        var version = item.Version.Trim();
        if (!SafeVersion.IsMatch(version)) return null;

        var alias = Aliases.FirstOrDefault(a => item.Name.StartsWith(a.NamePrefix, StringComparison.OrdinalIgnoreCase) &&
                                                (item.Name.Length == a.NamePrefix.Length || !char.IsLetter(item.Name[a.NamePrefix.Length])));
        if (alias is null) return null;

        return CpeName.TryToCpe23($"cpe:/a:{alias.Vendor}:{alias.Product}:{version}", out var cpe23) ? cpe23 : null;
    }
}
