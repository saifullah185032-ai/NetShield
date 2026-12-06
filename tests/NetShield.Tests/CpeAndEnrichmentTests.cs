using System.Net;
using FluentAssertions;
using NetShield.Application.DTOs;
using NetShield.Scanner.Services;
using NetShield.Vulnerability;
using Xunit;

namespace NetShield.Tests;

public class CpeNameTests
{
    [Theory]
    [InlineData("cpe:/a:openbsd:openssh:7.4", "cpe:2.3:a:openbsd:openssh:7.4:*:*:*:*:*:*:*")]
    [InlineData("cpe:/a:igor_sysoev:nginx:1.18.0", "cpe:2.3:a:igor_sysoev:nginx:1.18.0:*:*:*:*:*:*:*")]
    [InlineData("CPE:/A:Apache:HTTP_Server:2.4.49", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")]
    [InlineData("cpe:/a:vendor:prod:1.0%2b", "cpe:2.3:a:vendor:prod:1.0\\+:*:*:*:*:*:*:*")]   // percent-decoded, then 2.3-escaped
    [InlineData("cpe:/a:openbsd:openssh:7.4:p1", "cpe:2.3:a:openbsd:openssh:7.4:p1:*:*:*:*:*:*")]
    [InlineData("cpe:2.3:a:openbsd:openssh:7.4:*:*:*:*:*:*:*", "cpe:2.3:a:openbsd:openssh:7.4:*:*:*:*:*:*:*")]
    public void Valid_cpes_are_converted_to_the_form_NVD_expects(string input, string expected)
    {
        CpeName.TryToCpe23(input, out var converted).Should().BeTrue();
        converted.Should().Be(expected);
    }

    [Theory]
    [InlineData("cpe:/o:linux:linux_kernel")]          // no version: too broad to match precisely
    [InlineData("cpe:/a:openbsd:openssh:-")]           // "-" = not applicable
    [InlineData("cpe:/a:openbsd:openssh:*")]
    [InlineData("cpe:/x:vendor:product:1.0")]          // unknown part
    [InlineData("cpe:/a::openssh:1.0")]                // missing vendor
    [InlineData("openssh 7.4")]
    [InlineData("")]
    [InlineData(null)]
    public void Cpes_that_cannot_support_a_precise_match_are_rejected(string? input)
    {
        CpeName.TryToCpe23(input, out _).Should().BeFalse();
    }

    [Fact]
    public void Targets_prefer_an_application_cpe_and_skip_unusable_ones()
    {
        var device = new DiscoveredDeviceDto("192.168.1.10", null, null, null,
            new List<int> { 22, 445 },
            new Dictionary<int, string> { [22] = "ssh OpenSSH 7.4", [445] = "microsoft-ds" },
            new Dictionary<int, List<string>>
            {
                [22] = new() { "cpe:/o:linux:linux_kernel", "cpe:/a:openbsd:openssh:7.4" },
                [445] = new() { "cpe:/o:microsoft:windows" },  // no version
            });

        var targets = CveLookupTarget.FromDevices(new[] { device });

        targets.Single(t => t.Port == 22).Cpe.Should().Be("cpe:2.3:a:openbsd:openssh:7.4:*:*:*:*:*:*:*");
        targets.Single(t => t.Port == 445).Cpe.Should().BeNull();
    }
}

public class CveEnrichmentTests
{
    private sealed class RoutingHandler : HttpMessageHandler
    {
        public readonly List<Uri> Requests = new();
        public readonly List<bool> SawApiKeyHeader = new();
        private readonly Func<Uri, HttpResponseMessage> _route;
        public RoutingHandler(Func<Uri, HttpResponseMessage> route) => _route = route;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add(request.RequestUri!);
            SawApiKeyHeader.Add(request.Headers.Contains("apiKey"));
            return Task.FromResult(_route(request.RequestUri!));
        }
    }

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json") };

    private static CveLookupService Service(RoutingHandler h) =>
        new(new HttpClient(h) { BaseAddress = new Uri("https://nvd.test/") }, NvdCache.CreateInMemory());

    private const string Cpe = "cpe:2.3:a:openbsd:openssh:7.4:*:*:*:*:*:*:*";

    private const string TwoCves = """
        {"totalResults":2,"vulnerabilities":[
          {"cve":{"id":"CVE-2099-0001","descriptions":[{"lang":"en","value":"Low-scored but exploited"}],
            "cisaExploitAdd":"2024-05-01",
            "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":2.0}}]}}},
          {"cve":{"id":"CVE-2099-0002","descriptions":[{"lang":"en","value":"Plain"}],
            "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":6.0}}]}}}]}
        """;

    private static List<CveLookupTarget> OneCpeTarget() => new() { new("192.168.1.10", 22, "ssh OpenSSH 7.4", Cpe) };

    [Fact]
    public async Task A_cpe_target_is_queried_by_cpeName_and_labelled_as_a_cpe_match()
    {
        var handler = new RoutingHandler(uri => uri.Host == "api.first.org" ? Json("{\"data\":[]}") : Json(TwoCves));

        var report = await Service(handler).LookupTargetsAsync(OneCpeTarget(), CancellationToken.None);

        var nvdRequest = handler.Requests.First(r => r.Host == "nvd.test");
        nvdRequest.Query.Should().Contain("cpeName=").And.NotContain("keywordSearch");
        Uri.UnescapeDataString(nvdRequest.Query).Should().Contain(Cpe);
        report.Matches.Should().OnlyContain(m => m.MatchBasis == CveMatch.BasisCpe);
        report.Matches.Select(m => m.CveId).Should().Equal("CVE-2099-0001", "CVE-2099-0002"); // exploited first
    }

    [Fact]
    public async Task A_cve_on_the_CISA_KEV_list_is_flagged_and_never_reported_below_High()
    {
        var handler = new RoutingHandler(uri => uri.Host == "api.first.org" ? Json("{\"data\":[]}") : Json(TwoCves));

        var report = await Service(handler).LookupTargetsAsync(OneCpeTarget(), CancellationToken.None);

        var exploited = report.Matches.Single(m => m.CveId == "CVE-2099-0001");
        exploited.KnownExploited.Should().BeTrue();
        exploited.CvssScore.Should().Be(2.0);
        exploited.Severity.Should().Be(NetShield.Domain.Entities.Severity.High, "KEV raises a low-scored CVE to at least High");
        report.Matches.Single(m => m.CveId == "CVE-2099-0002").Severity.Should().Be(NetShield.Domain.Entities.Severity.Medium);
        report.KnownExploitedCount.Should().Be(1);
        exploited.Tags.Should().Contain("CISA KEV");
    }

    [Fact]
    public async Task EPSS_scores_are_attached_when_FIRST_answers()
    {
        var handler = new RoutingHandler(uri => uri.Host == "api.first.org"
            ? Json("{\"data\":[{\"cve\":\"CVE-2099-0001\",\"epss\":\"0.97224\",\"percentile\":\"0.99\"}]}")
            : Json(TwoCves));

        var report = await Service(handler).LookupTargetsAsync(OneCpeTarget(), CancellationToken.None);

        report.Matches.Single(m => m.CveId == "CVE-2099-0001").EpssScore.Should().BeApproximately(0.97224, 1e-9);
        report.Matches.Single(m => m.CveId == "CVE-2099-0002").EpssScore.Should().BeNull();
        report.EnrichmentNote.Should().BeNull();
    }

    [Fact]
    public async Task If_EPSS_is_down_the_matches_are_still_returned_with_a_note()
    {
        var handler = new RoutingHandler(uri => uri.Host == "api.first.org"
            ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
            : Json(TwoCves));

        var report = await Service(handler).LookupTargetsAsync(OneCpeTarget(), CancellationToken.None);

        report.Matches.Should().HaveCount(2);
        report.EnrichmentNote.Should().Contain("EPSS");
    }

    [Fact]
    public async Task The_NVD_api_key_is_never_sent_to_another_host()
    {
        Environment.SetEnvironmentVariable("NETSHIELD_NVD_API_KEY", "test-key-123");
        try
        {
            var handler = new RoutingHandler(uri => uri.Host == "api.first.org" ? Json("{\"data\":[]}") : Json(TwoCves));
            await Service(handler).LookupTargetsAsync(OneCpeTarget(), CancellationToken.None);

            for (var i = 0; i < handler.Requests.Count; i++)
                handler.SawApiKeyHeader[i].Should().Be(handler.Requests[i].Host == "nvd.test",
                    $"request to {handler.Requests[i].Host}");
        }
        finally
        {
            Environment.SetEnvironmentVariable("NETSHIELD_NVD_API_KEY", null);
        }
    }

    [Fact]
    public async Task An_unrecognised_cpe_falls_back_to_keyword_search_and_says_so()
    {
        var handler = new RoutingHandler(uri =>
            uri.Host == "api.first.org" ? Json("{\"data\":[]}")
            : uri.Query.Contains("cpeName") ? new HttpResponseMessage(HttpStatusCode.NotFound)
            : Json(TwoCves));

        // The fallback waits out NVD's throttle before its second request; cancel is not needed,
        // but keep the test fast by using a single target and accepting the (key-less) delay only once.
        Environment.SetEnvironmentVariable("NETSHIELD_NVD_API_KEY", "test-key-123"); // 1 s throttle instead of 7 s
        try
        {
            var report = await Service(handler).LookupTargetsAsync(OneCpeTarget(), CancellationToken.None);

            report.Matches.Should().NotBeEmpty();
            report.Matches.Should().OnlyContain(m => m.MatchBasis == CveMatch.BasisKeywordVersion);
            report.Statuses.Single().Detail.Should().Contain("fell back to keyword");
            handler.Requests.Select(r => r.Query).Should().Contain(q => q.Contains("keywordSearch"));
        }
        finally
        {
            Environment.SetEnvironmentVariable("NETSHIELD_NVD_API_KEY", null);
        }
    }

    [Fact]
    public async Task A_second_identical_lookup_is_served_from_the_cache_without_calling_NVD()
    {
        var handler = new RoutingHandler(uri => uri.Host == "api.first.org" ? Json("{\"data\":[]}") : Json(TwoCves));
        var service = Service(handler);

        await service.LookupTargetsAsync(OneCpeTarget(), CancellationToken.None);
        var nvdCallsAfterFirst = handler.Requests.Count(r => r.Host == "nvd.test");
        await service.LookupTargetsAsync(OneCpeTarget(), CancellationToken.None);

        nvdCallsAfterFirst.Should().Be(1);
        handler.Requests.Count(r => r.Host == "nvd.test").Should().Be(1);
    }

    [Fact]
    public async Task A_failed_lookup_is_never_cached_so_it_cannot_be_replayed_as_no_cves()
    {
        var failing = true;
        var handler = new RoutingHandler(uri =>
            uri.Host == "api.first.org" ? Json("{\"data\":[]}")
            : failing ? new HttpResponseMessage(HttpStatusCode.InternalServerError) : Json(TwoCves));
        var service = Service(handler);

        var first = await service.LookupTargetsAsync(OneCpeTarget(), CancellationToken.None);
        first.Statuses.Single().State.Should().Be(CveLookupState.Failed);

        failing = false;
        var second = await service.LookupTargetsAsync(OneCpeTarget(), CancellationToken.None);
        second.Matches.Should().HaveCount(2);
    }
}

public class WifiCollapseTests
{
    private static WifiNetworkInfo Net(string ssid, bool connected, int signal) =>
        new(ssid, connected, true, signal, 7, 4);

    [Fact]
    public void One_row_per_ssid_preferring_the_connected_one_then_the_strongest()
    {
        var input = new List<WifiNetworkInfo>
        {
            Net("HS-Home 5G", false, 94),
            Net("TP-LINK_7BE0", false, 35),
            Net("HS-Home 5G", true, 88),
        };

        var result = WifiDetectionService.CollapseDuplicates(input);

        result.Should().HaveCount(2);
        result.Single(n => n.Ssid == "HS-Home 5G").IsConnected.Should().BeTrue();
        result.Single(n => n.Ssid == "TP-LINK_7BE0").IsConnected.Should().BeFalse();
    }

    [Fact]
    public void Hidden_networks_are_all_kept()
    {
        var input = new List<WifiNetworkInfo> { Net("(hidden)", false, 40), Net("(hidden)", false, 20) };

        WifiDetectionService.CollapseDuplicates(input).Should().HaveCount(2);
    }
}
