using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace NetShield.Infrastructure.Persistence;

/// <summary>
/// Enables `dotnet ef migrations add ...` from the command line without
/// needing the full host (Desktop/API) to build a context at design time.
/// </summary>
public class NetShieldDbContextFactory : IDesignTimeDbContextFactory<NetShieldDbContext>
{
    public NetShieldDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<NetShieldDbContext>()
            .UseSqlite("Data Source=netshield.db")
            .Options;
        return new NetShieldDbContext(options);
    }
}
