using System.Globalization;
using Microsoft.Win32;
using NetShield.Domain.Entities;

namespace NetShield.Agent.Collectors;

/// <summary>
/// Read-only security-configuration checks from well-known registry settings. Each returns Pass, Fail or Unknown:
/// a setting that is absent or unreadable is "Unknown" with the reason, never silently a pass.
/// Nothing secret is ever read (for example the automatic-sign-in check looks only at whether the feature is on).
/// </summary>
public static class PostureChecks
{
    private const RegistryHive Hklm = RegistryHive.LocalMachine;
    private const RegistryView V64 = RegistryView.Registry64;

    public static List<PostureCheck> Evaluate(IRegistryReader reg, DateTime? nowUtc = null)
    {
        var checks = new List<PostureCheck>
        {
            Firewall(reg, "domain", "DomainProfile", Severity.Medium),
            Firewall(reg, "private", "StandardProfile", Severity.Medium),
            Firewall(reg, "public", "PublicProfile", Severity.High),
            Smb1(reg),
            RemoteDesktop(reg),
            Uac(reg),
            Llmnr(reg),
            AutoLogon(reg),
            DefenderPolicy(reg),
            DefenderRealtime(reg),
            UpdateRecency(reg, nowUtc ?? DateTime.UtcNow),
            PendingRestart(reg),
        };
        return checks;
    }

    private static object? Read(IRegistryReader reg, string key, string name) => reg.GetValue(Hklm, V64, key, name);

    private static PostureCheck Firewall(IRegistryReader reg, string id, string profile, Severity severityIfOff)
    {
        var key = $@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{profile}";
        // A Group Policy setting, when present, overrides the local one: read it first so the result is the effective state.
        var policyKey = $@"SOFTWARE\Policies\Microsoft\WindowsFirewall\{profile}";
        var policy = RegistryValues.AsInt(Read(reg, policyKey, "EnableFirewall"));
        var enabled = policy ?? RegistryValues.AsInt(Read(reg, key, "EnableFirewall"));
        var source = policy is not null ? "EnableFirewall (set by policy)" : "EnableFirewall";
        var title = $"Windows Firewall is on for the {id} network profile";
        var problem = $"Windows Firewall is OFF for the {id} network profile";
        const string fix = "Turn Windows Firewall on for this profile (Windows Security > Firewall & network protection).";

        return enabled switch
        {
            1 => new PostureCheck($"firewall-{id}", title, CheckStatus.Pass, Severity.Informational, $"{source} = 1", fix),
            0 => new PostureCheck($"firewall-{id}", title, CheckStatus.Fail, severityIfOff, $"{source} = 0 (the firewall is off for this profile)", fix, problem),
            _ => new PostureCheck($"firewall-{id}", title, CheckStatus.Unknown, Severity.Informational,
                "The setting could not be read, so the firewall state is not known.", fix),
        };
    }

    /// <summary>Nothing set for the server: a disabled SMBv1 driver (service mrxsmb10, Start = 4) is a positive sign; otherwise it stays Unknown, never guessed.</summary>
    private static PostureCheck SmbDriverCheck(IRegistryReader reg, string title, string fix)
    {
        var start = RegistryValues.AsInt(Read(reg, @"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start"));
        return start == 4
            ? new PostureCheck("smb1-server", title, CheckStatus.Pass, Severity.Informational, "The SMBv1 driver (mrxsmb10) is disabled (Start = 4)", fix)
            : new PostureCheck("smb1-server", title, CheckStatus.Unknown, Severity.Informational,
                "Not explicitly configured: the default depends on the Windows version and installed features.", fix);
    }

    private static PostureCheck Smb1(IRegistryReader reg)
    {
        var value = RegistryValues.AsInt(Read(reg, @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1"));
        const string title = "SMBv1 server is disabled";
        const string fix = "Disable SMBv1 (Windows Features > SMB 1.0/CIFS File Sharing Support, or Set-SmbServerConfiguration -EnableSMB1Protocol $false).";

        return value switch
        {
            0 => new PostureCheck("smb1-server", title, CheckStatus.Pass, Severity.Informational, "SMB1 = 0", fix),
            1 => new PostureCheck("smb1-server", title, CheckStatus.Fail, Severity.High, "SMB1 = 1 (SMBv1 server is enabled; EternalBlue-class exposure)", fix,
                "SMBv1 server is enabled (EternalBlue-class exposure)"),
            _ => SmbDriverCheck(reg, title, fix),
        };
    }

    private static PostureCheck RemoteDesktop(IRegistryReader reg)
    {
        var deny = RegistryValues.AsInt(Read(reg, @"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"));
        var nla = RegistryValues.AsInt(Read(reg, @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication"));
        const string title = "Remote Desktop is off, or requires Network Level Authentication";
        const string fix = "Turn Remote Desktop off if it is not needed; otherwise require Network Level Authentication and restrict it to a VPN/management network.";

        if (deny == 1) return new PostureCheck("rdp", title, CheckStatus.Pass, Severity.Informational, "fDenyTSConnections = 1 (Remote Desktop is off)", fix);
        if (deny == 0 && nla == 0)
            return new PostureCheck("rdp", title, CheckStatus.Fail, Severity.High,
                "Remote Desktop is on and does NOT require Network Level Authentication (UserAuthentication = 0)", fix,
                "Remote Desktop is enabled without Network Level Authentication");
        if (deny == 0)
            return new PostureCheck("rdp", title, CheckStatus.Fail, Severity.Low,
                $"Remote Desktop is on (NLA {(nla == 1 ? "required" : "setting not readable")}); exposure depends on who can reach port 3389", fix,
                "Remote Desktop is enabled");
        return new PostureCheck("rdp", title, CheckStatus.Unknown, Severity.Informational, "The Remote Desktop setting could not be read.", fix);
    }

    private static PostureCheck Uac(IRegistryReader reg)
    {
        var value = RegistryValues.AsInt(Read(reg, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA"));
        const string title = "User Account Control (UAC) is on";
        const string fix = "Turn UAC on (Control Panel > User Accounts > Change User Account Control settings) and restart.";

        return value switch
        {
            1 => new PostureCheck("uac", title, CheckStatus.Pass, Severity.Informational, "EnableLUA = 1", fix),
            0 => new PostureCheck("uac", title, CheckStatus.Fail, Severity.High, "EnableLUA = 0 (UAC is off: programs run with full rights without a prompt)", fix,
                "User Account Control (UAC) is turned off"),
            _ => new PostureCheck("uac", title, CheckStatus.Unknown, Severity.Informational, "The UAC setting could not be read.", fix),
        };
    }

    private static PostureCheck Llmnr(IRegistryReader reg)
    {
        var value = RegistryValues.AsInt(Read(reg, @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast"));
        const string title = "LLMNR name resolution is disabled by policy";
        const string fix = "Disable LLMNR by policy (Computer Configuration > Administrative Templates > Network > DNS Client > Turn off multicast name resolution).";

        return value == 0
            ? new PostureCheck("llmnr", title, CheckStatus.Pass, Severity.Informational, "EnableMulticast = 0", fix)
            : new PostureCheck("llmnr", title, CheckStatus.Fail, Severity.Low,
                "No policy disables LLMNR (it is on by default); on a shared network it can be abused to capture credentials", fix,
                "LLMNR name resolution is not disabled (it is on by default)");
    }

    private static PostureCheck AutoLogon(IRegistryReader reg)
    {
        var enabled = Read(reg, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AutoAdminLogon")?.ToString()?.Trim();
        const string title = "Automatic Windows sign-in is not configured";
        const string fix = "Turn automatic sign-in off so a password is required (netplwiz), and remove any stored sign-in password.";

        // Only whether the feature is switched on: the stored password value is never read.
        return enabled == "1"
            ? new PostureCheck("autologon", title, CheckStatus.Fail, Severity.Medium,
                "AutoAdminLogon = 1 (Windows signs in without a password; the stored credential is not read by this tool)", fix,
                "Automatic Windows sign-in is configured")
            : new PostureCheck("autologon", title, CheckStatus.Pass, Severity.Informational, "AutoAdminLogon is not enabled", fix);
    }

    private static PostureCheck DefenderPolicy(IRegistryReader reg)
    {
        var disabled = RegistryValues.AsInt(Read(reg, @"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware"));
        const string title = "Microsoft Defender is not disabled by policy";
        const string fix = "Remove the policy that disables Microsoft Defender, or confirm another endpoint-protection product is actively protecting this machine.";

        return disabled == 1
            ? new PostureCheck("defender-policy", title, CheckStatus.Fail, Severity.High,
                "DisableAntiSpyware = 1 (a policy turns Microsoft Defender off)", fix,
                "Microsoft Defender is disabled by policy")
            : new PostureCheck("defender-policy", title, CheckStatus.Pass, Severity.Informational,
                "No policy disables Microsoft Defender (this does not prove real-time protection is running)", fix);
    }

    private static PostureCheck DefenderRealtime(IRegistryReader reg)
    {
        var disabled = RegistryValues.AsInt(Read(reg, @"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring"));
        const string title = "Microsoft Defender real-time protection is on";
        const string fix = "Turn real-time protection on (Windows Security > Virus & threat protection), or confirm another endpoint-protection product is active.";

        return disabled switch
        {
            0 => new PostureCheck("defender-realtime", title, CheckStatus.Pass, Severity.Informational, "DisableRealtimeMonitoring = 0", fix),
            1 => new PostureCheck("defender-realtime", title, CheckStatus.Fail, Severity.High, "DisableRealtimeMonitoring = 1 (real-time protection is off)", fix,
                "Microsoft Defender real-time protection is off"),
            _ => new PostureCheck("defender-realtime", title, CheckStatus.Unknown, Severity.Informational,
                "Not recorded: another security product may be providing protection, or Defender stores this elsewhere on this Windows version.", fix),
        };
    }

    /// <summary>Only the date of the last successful update installation: individual missing patches are NOT identified.</summary>
    private static PostureCheck UpdateRecency(IRegistryReader reg, DateTime nowUtc)
    {
        const string title = "Windows updates were installed within the last 45 days";
        const string fix = "Install pending Windows updates (Settings > Windows Update) and check that automatic updates are not blocked.";
        var text = Read(reg, @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install", "LastSuccessTime") as string;

        if (!DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var last))
            return new PostureCheck("updates-recent", title, CheckStatus.Unknown, Severity.Informational,
                "The date of the last update installation is not recorded where this tool looks (some Windows versions keep it elsewhere).", fix);

        var days = (int)Math.Floor((nowUtc - last).TotalDays);
        var evidence = $"Last successful update installation: {last:yyyy-MM-dd} ({days} days ago)";
        if (days <= 45) return new PostureCheck("updates-recent", title, CheckStatus.Pass, Severity.Informational, evidence, fix);
        return new PostureCheck("updates-recent", title, CheckStatus.Fail, days > 90 ? Severity.High : Severity.Medium, evidence, fix,
            $"No Windows update has been installed for {days} days");
    }

    private static PostureCheck PendingRestart(IRegistryReader reg)
    {
        const string title = "No restart is pending for installed updates";
        const string fix = "Restart the computer so the installed updates take effect.";
        var update = reg.GetSubKeyNames(Hklm, V64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update");
        var servicing = reg.GetSubKeyNames(Hklm, V64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing");

        var pending = update.Contains("RebootRequired", StringComparer.OrdinalIgnoreCase) ||
                      servicing.Contains("RebootPending", StringComparer.OrdinalIgnoreCase);
        return pending
            ? new PostureCheck("restart-pending", title, CheckStatus.Fail, Severity.Low, "Windows reports a restart is required to finish installing updates", fix,
                "A restart is pending to finish installing updates")
            : new PostureCheck("restart-pending", title, CheckStatus.Pass, Severity.Informational, "No pending-restart marker found", fix);
    }
}
