using System.Security.Cryptography;
using System.Text;

namespace NetShield.ScanOrchestration;

/// <summary>
/// The shared secret between this app and the Python engine. It is generated
/// randomly the first time either side needs it and kept in a per-user file
/// (%LocalAppData%\NetShield\engine.token) that the engine reads too — see
/// python-engine/app/security.py. Nothing is hardcoded in source or in
/// appsettings.json.
///
/// Overrides (mainly for tests/CI): NETSHIELD_ENGINE_TOKEN supplies the value
/// directly; NETSHIELD_TOKEN_FILE changes the file location.
/// </summary>
public static class EngineToken
{
    public static string FilePath
    {
        get
        {
            var overridePath = Environment.GetEnvironmentVariable("NETSHIELD_TOKEN_FILE");
            if (!string.IsNullOrWhiteSpace(overridePath)) return overridePath;
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetShield", "engine.token");
        }
    }

    public static string GetOrCreate()
    {
        var fromEnvironment = Environment.GetEnvironmentVariable("NETSHIELD_ENGINE_TOKEN");
        if (!string.IsNullOrWhiteSpace(fromEnvironment)) return fromEnvironment.Trim();

        var path = FilePath;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);

        for (var attempt = 0; attempt < 30; attempt++)
        {
            try
            {
                if (File.Exists(path))
                {
                    var existing = File.ReadAllText(path).Trim();
                    if (existing.Length > 0) return existing;
                }
            }
            catch (IOException)
            {
                // The other side (the engine) is mid-write — retry shortly.
            }

            try
            {
                var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
                    .TrimEnd('=').Replace('+', '-').Replace('/', '_');

                // CreateNew: exactly one side wins the creation race.
                using (var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
                using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
                {
                    writer.Write(token);
                }
                return token;
            }
            catch (IOException)
            {
                Thread.Sleep(100);
            }
        }

        throw new InvalidOperationException($"Could not read or create the engine token file at '{path}'.");
    }
}
