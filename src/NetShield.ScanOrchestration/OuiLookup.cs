namespace NetShield.ScanOrchestration;

/// <summary>
/// Manufacturer from the first three bytes of a MAC address, using the table Nmap already ships
/// ("nmap-mac-prefixes" in its install folder). Nmap itself never reports a vendor for the machine it runs on,
/// so this PC showed a blank manufacturer even though its MAC clearly belongs to a known maker.
/// If Nmap's table cannot be found the lookup simply returns null (nothing is invented).
/// </summary>
public static class OuiLookup
{
    private static readonly Lazy<Dictionary<string, string>> Table = new(LoadFromNmapFolder);

    public static string? TryGetVendor(string? mac) => Lookup(Table.Value, mac);

    /// <summary>Lines look like "48A472 Intel Corporate"; '#' starts a comment.</summary>
    public static Dictionary<string, string> Parse(IEnumerable<string> lines)
    {
        var table = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length < 8 || line[0] == '#') continue;
            var prefix = line[..6];
            if (!prefix.All(Uri.IsHexDigit) || line[6] != ' ' && line[6] != '\t') continue;
            var vendor = line[7..].Trim();
            if (vendor.Length > 0) table[prefix] = vendor;
        }
        return table;
    }

    public static string? Lookup(IReadOnlyDictionary<string, string> table, string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac)) return null;
        var hex = new string(mac.Where(Uri.IsHexDigit).ToArray());
        if (hex.Length < 6) return null;
        return table.TryGetValue(hex[..6], out var vendor) ? vendor : null;
    }

    private static Dictionary<string, string> LoadFromNmapFolder()
    {
        try
        {
            foreach (var folder in CandidateFolders())
            {
                var file = Path.Combine(folder, "nmap-mac-prefixes");
                if (File.Exists(file)) return Parse(File.ReadLines(file));
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        return new Dictionary<string, string>();
    }

    private static IEnumerable<string> CandidateFolders()
    {
        var path = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var dir in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            if (File.Exists(Path.Combine(dir.Trim(), "nmap.exe")) || File.Exists(Path.Combine(dir.Trim(), "nmap")))
                yield return dir.Trim();

        foreach (var special in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 })
        {
            var root = Environment.GetFolderPath(special);
            if (!string.IsNullOrEmpty(root)) yield return Path.Combine(root, "Nmap");
        }
    }
}
