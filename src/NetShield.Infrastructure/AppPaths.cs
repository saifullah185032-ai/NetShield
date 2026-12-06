namespace NetShield.Infrastructure;

/// <summary>
/// Single source of truth for where NetShield keeps its data. Earlier builds
/// used a relative "Data Source=netshield.db" and a relative "logs/" folder,
/// which resolve against whatever the working directory happens to be: the
/// Desktop app and the API could end up with different databases, and an
/// installed copy under Program Files could not write at all.
/// Everything now lives in %LocalAppData%\NetShield.
/// </summary>
public static class AppPaths
{
    public static string DataDirectory { get; } = EnsureDirectory(
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetShield"));

    public static string LogsDirectory { get; } = EnsureDirectory(Path.Combine(DataDirectory, "logs"));

    public static string DatabasePath => Path.Combine(DataDirectory, "netshield.db");

    public static string SqliteConnectionString => $"Data Source={DatabasePath}";

    /// <summary>
    /// One-time, non-destructive carry-over: if a database from an older
    /// build exists next to the app (or in the working directory) and there is
    /// no database in the new location yet, copy it across. The original is
    /// left in place. Returns a message to log/show when a copy happened.
    /// </summary>
    public static string? CopyLegacyDatabaseIfNeeded()
    {
        if (File.Exists(DatabasePath)) return null;

        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "netshield.db"),
            Path.Combine(Directory.GetCurrentDirectory(), "netshield.db"),
        };

        foreach (var candidate in candidates.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!File.Exists(candidate)) continue;
            File.Copy(candidate, DatabasePath);
            return $"Copied your existing database from '{candidate}' to '{DatabasePath}'. " +
                   "The original file was left untouched.";
        }
        return null;
    }

    private static string EnsureDirectory(string path)
    {
        Directory.CreateDirectory(path);
        return path;
    }
}
