using System.Net.NetworkInformation;
using FluentAssertions;
using NetShield.Application;
using NetShield.Scanner.Services;
using Xunit;

namespace NetShield.Tests;

public class Round11Tests
{
    [Fact]
    public void An_interface_type_with_no_name_in_the_enum_gets_a_readable_label_not_a_bare_number()
    {
        NetworkInfoService.DescribeType((NetworkInterfaceType)53).Should().Be("Virtual (VPN)");
        NetworkInfoService.DescribeType((NetworkInterfaceType)9999).Should().Be("Other (9999)");
        NetworkInfoService.DescribeType(NetworkInterfaceType.Ethernet).Should().Be("Ethernet");
        NetworkInfoService.DescribeType(NetworkInterfaceType.Tunnel).Should().Be("Tunnel"); // AdapterFilter relies on this exact word
    }

    [Fact]
    public void Completing_an_activity_is_always_safe_even_for_the_do_nothing_tracker()
    {
        using var handle = NullActivityTracker.Instance.Begin("Network Discovery", "192.168.100.0/24");

        var act = () =>
        {
            handle.Complete("6 device(s) found");
            handle.Complete("scan did not complete", success: false);
        };

        act.Should().NotThrow();
    }
}

public class CveCoverageTests
{
    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _respond;
        public readonly List<string> Queries = new();
        public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) => _respond = respond;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Queries.Add(request.RequestUri!.Query);
            return Task.FromResult(_respond(request));
        }
    }

    private static NetShield.Vulnerability.CveLookupService Service(StubHandler handler) =>
        new(new HttpClient(handler) { BaseAddress = new Uri("https://nvd.test/") }, NetShield.Vulnerability.NvdCache.CreateInMemory());

    private static HttpResponseMessage Json(string body) =>
        new(System.Net.HttpStatusCode.OK) { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json") };

    private static NetShield.Vulnerability.CveLookupTarget T(string ip, int port, string text, string? cpe = null) => new(ip, port, text, cpe);

    [Fact]
    public async Task Services_with_only_a_generic_name_are_reported_as_not_searched_never_as_no_match()
    {
        var handler = new StubHandler(_ => Json("{\"vulnerabilities\":[]}"));

        var report = await Service(handler).LookupTargetsAsync(
            new List<NetShield.Vulnerability.CveLookupTarget> { T("192.168.100.10", 445, "microsoft-ds"), T("192.168.100.10", 135, "msrpc") }, CancellationToken.None);

        handler.Queries.Should().BeEmpty("nothing specific was available to ask NVD");
        report.Statuses.Should().HaveCount(2).And.OnlyContain(s => s.State == NetShield.Vulnerability.CveLookupState.NotSearchable);
        report.CheckedCount.Should().Be(0);
        report.Summary.Should().Contain("Nothing was searched").And.Contain("NOT evidence");
    }

    [Fact]
    public async Task The_nmap_protocol_label_is_dropped_from_the_keyword_because_NVD_needs_every_word_to_appear()
    {
        NetShield.Vulnerability.CveLookupService.KeywordFor("ssh OpenSSH 7.4").Should().Be("OpenSSH 7.4");
        NetShield.Vulnerability.CveLookupService.KeywordFor("http Apache httpd 2.4.49").Should().Be("Apache httpd 2.4.49");
        NetShield.Vulnerability.CveLookupService.KeywordFor("OpenSSH 7.4").Should().Be("OpenSSH 7.4");
        NetShield.Vulnerability.CveLookupService.KeywordFor("ms-wbt-server").Should().Be("ms-wbt-server");

        var handler = new StubHandler(_ => Json("{\"vulnerabilities\":[]}"));
        await Service(handler).LookupTargetsAsync(new List<NetShield.Vulnerability.CveLookupTarget> { T("10.0.0.5", 22, "ssh OpenSSH 7.4") }, CancellationToken.None);

        handler.Queries.Single().Should().Contain("keywordSearch=OpenSSH%207.4").And.NotContain("ssh%20OpenSSH");
    }

    [Fact]
    public async Task A_mix_reports_what_was_searched_and_what_was_not()
    {
        var handler = new StubHandler(_ => Json("{\"vulnerabilities\":[]}"));

        var report = await Service(handler).LookupTargetsAsync(
            new List<NetShield.Vulnerability.CveLookupTarget> { T("10.0.0.5", 22, "OpenSSH 7.4"), T("10.0.0.5", 445, "microsoft-ds") }, CancellationToken.None);

        report.CheckedCount.Should().Be(1);
        report.NotSearchableCount.Should().Be(1);
        report.Summary.Should().Contain("1 of 1 searchable").And.Contain("microsoft-ds");
        report.Warning.Should().BeNull("a not-searched service is explained in the summary, it is not a failure");
    }

    [Fact]
    public async Task Only_devices_whose_every_searchable_service_was_answered_may_have_old_CVE_rows_closed()
    {
        var handler = new StubHandler(_ => Json("{\"vulnerabilities\":[]}"));
        var targets = new List<NetShield.Vulnerability.CveLookupTarget>
        {
            T("10.0.0.5", 22, "OpenSSH 7.4"),          // answered
            T("10.0.0.6", 445, "microsoft-ds"),        // nothing searchable on this device
        };

        var report = await Service(handler).LookupTargetsAsync(targets, CancellationToken.None);

        NetShield.Vulnerability.CveLookupService.DevicesWithCompleteAnswers(targets, report).Should().Equal("10.0.0.5");
    }

    [Fact]
    public async Task The_self_test_passes_when_NVD_returns_the_known_record_and_fails_clearly_when_it_does_not()
    {
        const string known = """
            {"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2017-5689","descriptions":[{"lang":"en","value":"Intel AMT"}],
              "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8}}]},"cisaExploitAdd":"2022-05-25"}}]}
            """;
        var good = new StubHandler(req => req.RequestUri!.Query.Contains("keywordSearch")
            ? Json("{\"totalResults\":120,\"vulnerabilities\":[]}")
            : req.RequestUri.Host == "nvd.test" ? Json(known) : Json("{\"data\":[]}"));
        var bad = new StubHandler(_ => Json("{\"totalResults\":0,\"vulnerabilities\":[]}"));

        var ok = await ServiceFast(good).SelfTestAsync(CancellationToken.None);
        var fail = await ServiceFast(bad).SelfTestAsync(CancellationToken.None);

        ok.Ok.Should().BeTrue();
        ok.Summary.Should().Contain("CVE-2017-5689").And.Contain("9.8").And.Contain("known-exploited");
        fail.Ok.Should().BeFalse();
        fail.Summary.Should().Contain("not in the reply");
    }

    // The real service waits 7 seconds between NVD requests; with a key it waits 1. Tests must not wait.
    private static NetShield.Vulnerability.CveLookupService ServiceFast(StubHandler handler)
    {
        Environment.SetEnvironmentVariable("NETSHIELD_NVD_API_KEY", "test-key");
        try { return Service(handler); }
        finally { Environment.SetEnvironmentVariable("NETSHIELD_NVD_API_KEY", null); }
    }
}

public class CveLeadTests
{
    private sealed class Stub : HttpMessageHandler
    {
        private readonly string _body;
        public Stub(string body) => _body = body;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent(_body, System.Text.Encoding.UTF8, "application/json")
            });
    }

    private const string OldCritical = """
        {"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2008-4250","descriptions":[{"lang":"en","value":"Server service in Windows 2000 SP4"}],
          "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8}}]},"cisaExploitAdd":"2009-01-01"}}]}
        """;

    private static NetShield.Vulnerability.CveLookupService Service(string body) =>
        new(new HttpClient(new Stub(body)) { BaseAddress = new Uri("https://nvd.test/") }, NetShield.Vulnerability.NvdCache.CreateInMemory());

    [Fact]
    public async Task A_product_name_only_hit_is_a_lead_with_informational_severity_even_if_its_CVSS_is_critical()
    {
        var report = await Service(OldCritical).LookupTargetsAsync(
            new List<NetShield.Vulnerability.CveLookupTarget> { new("192.168.100.10", 135, "msrpc Microsoft Windows RPC", null) }, CancellationToken.None);

        var match = report.Matches.Should().ContainSingle().Subject;
        match.IsLeadOnly.Should().BeTrue();
        match.Severity.Should().Be(NetShield.Domain.Entities.Severity.Informational);
        match.CvssScore.Should().Be(9.8, "the score stays visible, only the claimed severity is held back");
    }

    [Fact]
    public async Task A_hit_found_with_a_version_is_still_a_real_finding()
    {
        var report = await Service(OldCritical).LookupTargetsAsync(
            new List<NetShield.Vulnerability.CveLookupTarget> { new("10.0.0.5", 22, "ssh OpenSSH 7.4", null) }, CancellationToken.None);

        var match = report.Matches.Should().ContainSingle().Subject;
        match.IsLeadOnly.Should().BeFalse();
        match.Severity.Should().Be(NetShield.Domain.Entities.Severity.Critical);
    }

    [Fact]
    public void Cancelled_is_always_safe_even_for_the_do_nothing_tracker()
    {
        using var handle = NullActivityTracker.Instance.Begin("Network Discovery", "192.168.100.0/24");

        var act = () => handle.Cancelled("cancelled by you");

        act.Should().NotThrow();
    }
}

public class CoreExtractionTests
{
    [Theory]
    [InlineData(NetShield.Domain.Entities.FindingStatus.Open, true)]
    [InlineData(NetShield.Domain.Entities.FindingStatus.Acknowledged, true)]
    [InlineData(NetShield.Domain.Entities.FindingStatus.AcceptedRisk, false)]
    [InlineData(NetShield.Domain.Entities.FindingStatus.Fixed, false)]
    [InlineData(NetShield.Domain.Entities.FindingStatus.FalsePositive, false)]
    public void Which_statuses_still_count_is_decided_in_one_place_and_the_store_agrees(NetShield.Domain.Entities.FindingStatus status, bool expected)
    {
        NetShield.RiskAssessment.FindingStatusRules.IsActive(status).Should().Be(expected);
        NetShield.RiskAssessment.FindingStore.IsActive(status).Should().Be(expected, "FindingStore delegates to the Core rule, so the two can never disagree");
    }
}
