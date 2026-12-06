namespace NetShield.RiskAssessment;

/// <summary>
/// Loads a logo image for the report cover as a data: URI. PNG, JPEG and GIF only, checked by the file's own signature
/// bytes (not just its extension), at most 512 KB. SVG is refused on purpose: an SVG can carry script.
/// </summary>
public static class ReportLogo
{
    public const int MaxBytes = 512 * 1024;

    public static string? TryLoadDataUri(string? path, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(path)) return null;

        try
        {
            var info = new FileInfo(path.Trim());
            if (!info.Exists) { error = "The logo file was not found."; return null; }
            if (info.Length > MaxBytes) { error = $"The logo is larger than {MaxBytes / 1024} KB; use a smaller image."; return null; }

            var bytes = File.ReadAllBytes(info.FullName);
            var mime = DetectMime(bytes);
            if (mime is null) { error = "The logo must be a PNG, JPEG or GIF image."; return null; }

            return $"data:{mime};base64,{Convert.ToBase64String(bytes)}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            error = "The logo file could not be read: " + ex.Message;
            return null;
        }
    }

    public static string? DetectMime(byte[] b)
    {
        if (b.Length >= 8 && b[0] == 0x89 && b[1] == 0x50 && b[2] == 0x4E && b[3] == 0x47) return "image/png";
        if (b.Length >= 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF) return "image/jpeg";
        if (b.Length >= 6 && b[0] == 0x47 && b[1] == 0x49 && b[2] == 0x46 && b[3] == 0x38) return "image/gif";
        return null;
    }
}
