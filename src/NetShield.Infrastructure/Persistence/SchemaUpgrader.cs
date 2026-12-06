using System.Data;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;

namespace NetShield.Infrastructure.Persistence;

/// <summary>The SQL the upgrader runs. Plain constants so they can be reviewed (and tested) on their own.</summary>
public static class SchemaScripts
{
    public const string AddVulnerabilityStatus =
        "ALTER TABLE Vulnerabilities ADD COLUMN Status INTEGER NOT NULL DEFAULT 0;";

    public const string AddVulnerabilityStatusNote =
        "ALTER TABLE Vulnerabilities ADD COLUMN StatusNote TEXT NULL;";

    public const string AddVulnerabilityStatusChangedUtc =
        "ALTER TABLE Vulnerabilities ADD COLUMN StatusChangedUtc TEXT NULL;";
}

/// <summary>
/// Bridges the gap until real EF Migrations exist. The database is created with EnsureCreated(), which
/// never changes a database that already exists, so new columns would never reach an existing install.
/// This adds them, idempotently, using SQLite's PRAGMA user_version as the schema number:
/// a brand-new database (already created from the current model) is recognised and left alone,
/// and running it twice does nothing. Each step is "add the column only if it is missing".
///
/// When EF Migrations are introduced (roadmap), baseline them at CurrentVersion and retire this class.
/// </summary>
public static class SchemaUpgrader
{
    /// <summary>Bump when a script is added below.</summary>
    public const int CurrentVersion = 1;

    public static async Task ApplyAsync(NetShieldDbContext db, CancellationToken ct = default)
    {
        var connection = db.Database.GetDbConnection();
        var openedHere = connection.State != ConnectionState.Open;
        if (openedHere) await connection.OpenAsync(ct);
        try
        {
            var version = Convert.ToInt32(await ScalarAsync(connection, "PRAGMA user_version;", ct));
            if (version >= CurrentVersion) return;

            if (!await ColumnExistsAsync(connection, "Vulnerabilities", "Status", ct))
                await ExecuteAsync(connection, SchemaScripts.AddVulnerabilityStatus, ct);
            if (!await ColumnExistsAsync(connection, "Vulnerabilities", "StatusNote", ct))
                await ExecuteAsync(connection, SchemaScripts.AddVulnerabilityStatusNote, ct);
            if (!await ColumnExistsAsync(connection, "Vulnerabilities", "StatusChangedUtc", ct))
                await ExecuteAsync(connection, SchemaScripts.AddVulnerabilityStatusChangedUtc, ct);

            await ExecuteAsync(connection, $"PRAGMA user_version = {CurrentVersion};", ct);
        }
        finally
        {
            if (openedHere) await connection.CloseAsync();
        }
    }

    private static async Task<bool> ColumnExistsAsync(DbConnection connection, string table, string column, CancellationToken ct)
    {
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = '{column}';";
        return Convert.ToInt32(await command.ExecuteScalarAsync(ct)) > 0;
    }

    private static async Task<object?> ScalarAsync(DbConnection connection, string sql, CancellationToken ct)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return await command.ExecuteScalarAsync(ct);
    }

    private static async Task ExecuteAsync(DbConnection connection, string sql, CancellationToken ct)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync(ct);
    }
}
