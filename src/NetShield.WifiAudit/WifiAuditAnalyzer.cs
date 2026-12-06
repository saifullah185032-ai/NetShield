using NetShield.Domain.Entities;
using NetShield.Scanner.Services;

namespace NetShield.WifiAudit;

public record WifiAuditFinding(string Ssid, Severity Severity, string Message);

public record WifiAuditSummary(
    List<WifiAuditEntity> Audits,
    List<WifiAuditFinding> Findings);

/// <summary>
/// Analyzes networks visible via WLAN API (Scanner.WifiDetectionService) for
/// weak/legacy encryption and open-network exposure.
///
/// Access points are grouped by (SSID, encryption) rather than reported
/// one-per-BSSID: a mesh network or multi-AP setup broadcasts the same
/// SSID from several access points, and reporting the identical finding
/// once per AP was confusing/redundant (confirmed by a user screenshot
/// showing "HS-Home 5G" with the same finding twice). If access points
/// sharing an SSID report DIFFERENT encryption from each other, that's
/// flagged explicitly — unlike an identical duplicate, that inconsistency
/// is itself worth knowing about (could indicate a misconfigured AP, or
/// in the worst case a rogue access point impersonating a trusted SSID).
///
/// NOT implemented here, and explicitly out of scope for this pass: WPS
/// exposure detection and rogue-AP identification via a weaker signal
/// here both require parsing raw 802.11 management frames (beacon/probe
/// IEs), which the WLAN API's WlanGetAvailableNetworkList does not
/// expose. That needs a monitor-mode capture path (e.g. via Npcap) — a
/// separate, larger piece of work for a later phase. The same-SSID/
/// different-encryption check above is a weaker, WLAN-API-only signal,
/// not a replacement for that.
/// </summary>
public class WifiAuditAnalyzer
{
    public WifiAuditSummary Analyze(IEnumerable<WifiNetworkInfo> networks, Guid networkId)
    {
        var audits = new List<WifiAuditEntity>();
        var findings = new List<WifiAuditFinding>();

        var bySsid = networks.GroupBy(n => n.Ssid).ToList();

        foreach (var ssidGroup in bySsid)
        {
            var ssid = ssidGroup.Key;
            var byEncryption = ssidGroup.GroupBy(n => (n.AuthAlgorithm, n.CipherAlgorithm)).ToList();

            if (byEncryption.Count > 1)
            {
                findings.Add(new WifiAuditFinding(ssid, Severity.Medium,
                    $"Access points broadcasting this SSID report {byEncryption.Count} different encryption " +
                    "configurations — this could be a misconfigured access point, or in the worst case a rogue " +
                    "AP impersonating this network. Verify every AP with this SSID is one you manage."));
            }

            foreach (var encGroup in byEncryption)
            {
                var (authAlgorithm, cipherAlgorithm) = encGroup.Key;
                var apCount = encGroup.Count();
                var strongestSignal = encGroup.Max(n => n.SignalQualityPercent);
                var isConnected = encGroup.Any(n => n.IsConnected);

                // netFindings holds everything stored against the WifiAuditEntity
                // row (for the Wi-Fi Audit screen's "Findings" column); the
                // severity-tagged `findings` list below is what feeds the
                // severity-filtered summary elsewhere (e.g. Dashboard counts).
                // These two must stay in sync on COUNT and CONTENT but not
                // necessarily on severity — a secondary/contextual note (weak
                // signal, multi-AP visibility) is not itself the same kind of
                // security concern as the encryption finding it rides along
                // with, so it's tagged Informational rather than inheriting
                // the primary finding's severity. Mixing them under one
                // severity previously meant a single encryption finding and
                // an unrelated informational note both counted as, say, two
                // separate "Low" findings from one access-point group —
                // caught by a regression test asserting exactly one.
                var netFindings = new List<string>();
                var severity = Severity.Informational;
                string? primaryMessage = null;

                if (authAlgorithm == 1 /* Open */)
                {
                    primaryMessage = "Network is open (no encryption) — all traffic is visible to anyone in range.";
                    severity = Severity.High;
                }
                else if (authAlgorithm == 2 /* WEP */)
                {
                    primaryMessage = "WEP encryption is cryptographically broken and crackable in minutes with freely available tools.";
                    severity = Severity.Critical;
                }
                else if (cipherAlgorithm == 2 /* TKIP */)
                {
                    primaryMessage = "TKIP cipher (WPA/WPA-PSK) is deprecated; prefer WPA2/WPA3 with CCMP (AES).";
                    severity = Severity.Medium;
                }
                else if (authAlgorithm is 6 or 7 /* RSNA / RSNA-PSK, i.e. WPA2 */)
                {
                    primaryMessage = "WPA2 detected — acceptable, but WPA3 is recommended where supported.";
                    severity = Severity.Low;
                }
                else if (authAlgorithm == 8 /* WPA3-SAE */)
                {
                    primaryMessage = "WPA3-SAE detected — current best practice.";
                    severity = Severity.Informational;
                }

                if (primaryMessage != null)
                {
                    netFindings.Add(primaryMessage);
                    findings.Add(new WifiAuditFinding(ssid, severity, primaryMessage));
                }

                if (strongestSignal < 20)
                {
                    const string signalMessage = "Very weak signal — may indicate distance or interference affecting reliability.";
                    netFindings.Add(signalMessage);
                    findings.Add(new WifiAuditFinding(ssid, Severity.Informational, signalMessage));
                }

                if (apCount > 1)
                {
                    var apCountMessage = $"Seen via {apCount} access points with this configuration " +
                                          "(normal for a mesh/multi-AP network; each is not reported separately).";
                    netFindings.Add(apCountMessage);
                    findings.Add(new WifiAuditFinding(ssid, Severity.Informational, apCountMessage));
                }

                audits.Add(new WifiAuditEntity
                {
                    NetworkId = networkId,
                    Ssid = ssid,
                    Encryption = WifiDetectionService.DescribeEncryption(authAlgorithm, cipherAlgorithm),
                    SignalStrengthPercent = strongestSignal,
                    WpsEnabled = false, // not detectable via this API path — see class remarks; never asserted true without evidence
                    Findings = netFindings
                });

                _ = isConnected; // reserved for a future "currently connected" badge in the UI
            }
        }

        return new WifiAuditSummary(audits, findings);
    }
}
