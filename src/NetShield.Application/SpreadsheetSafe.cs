namespace NetShield.Application;

/// <summary>
/// Spreadsheet (CSV / Excel) formula-injection guard. Text taken from the network (hostnames,
/// service banners) or from imported files can start with '=', '+', '-' or '@'; opened in Excel
/// such a cell is evaluated as a formula. Prefixing a single quote makes every spreadsheet
/// application treat it as plain text (the OWASP-recommended mitigation).
/// </summary>
public static class SpreadsheetSafe
{
    private static readonly char[] DangerousFirstChars = { '=', '+', '-', '@', '\t', '\r', '\n' };

    public static string Neutralize(string? value)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        return value.IndexOfAny(DangerousFirstChars) == 0 ? "'" + value : value;
    }
}
