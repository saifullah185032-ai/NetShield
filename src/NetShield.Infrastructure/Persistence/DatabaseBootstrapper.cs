using System.Data;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;

namespace NetShield.Infrastructure.Persistence;

/// <summary>
/// The single entry point that makes the database ready at startup (desktop app and API).
///
/// Today there are no EF Migrations in the repository, so it does what 0.5 did: EnsureCreated, then
/// <see cref="SchemaUpgrader"/>. The moment a migration exists (one command, see tools/Create-Baseline-Migration.bat:
/// <c>dotnet ef migrations add Baseline</c>), it switches to real migrations by itself, with NO code change:
///  - a database that already has tables but no migration history (everything created by 0.2-0.5) is first brought
///    to the current shape by SchemaUpgrader and then stamped as "baseline already applied";
///  - everything else simply runs <c>Migrate()</c>.
/// The first migration is treated as the baseline, so it must be generated from the 0.6 model.
/// </summary>
public static class DatabaseBootstrapper
{
    private const string HistoryTable = "__EFMigrationsHistory";

    public static async Task ApplyAsync(NetShieldDbContext db, CancellationToken ct = default)
    {
        var migrations = db.Database.GetMigrations().ToList();
        if (migrations.Count == 0)
        {
            await db.Database.EnsureCreatedAsync(ct);
            await SchemaUpgrader.ApplyAsync(db, ct);
            return;
        }

        var connection = db.Database.GetDbConnection();
        var openedHere = connection.State != ConnectionState.Open;
        if (openedHere) await connection.OpenAsync(ct);
        try
        {
            var hasHistory = await TableExistsAsync(connection, HistoryTable, ct);
            var hasAppTables = await TableExistsAsync(connection, "Devices", ct);

            if (!hasHistory && hasAppTables)
            {
                // Created by EnsureCreated in an earlier version: update its shape, then declare the baseline applied.
                await SchemaUpgrader.ApplyAsync(db, ct);
                await ExecuteAsync(connection,
                    $"CREATE TABLE IF NOT EXISTS \"{HistoryTable}\" (\"MigrationId\" TEXT NOT NULL CONSTRAINT \"PK_{HistoryTable}\" PRIMARY KEY, \"ProductVersion\" TEXT NOT NULL);", ct);
                var version = typeof(DbContext).Assembly.GetName().Version?.ToString(3) ?? "10.0.0";
                await ExecuteAsync(connection,
                    $"INSERT OR IGNORE INTO \"{HistoryTable}\" (\"MigrationId\", \"ProductVersion\") VALUES ('{migrations[0]}', '{version}');", ct);
            }
        }
        finally
        {
            if (openedHere) await connection.CloseAsync();
        }

        await db.Database.MigrateAsync(ct);
    }

    private static async Task<bool> TableExistsAsync(DbConnection connection, string table, CancellationToken ct)
    {
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '{table}';";
        return Convert.ToInt32(await command.ExecuteScalarAsync(ct)) > 0;
    }

    private static async Task ExecuteAsync(DbConnection connection, string sql, CancellationToken ct)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync(ct);
    }
}
