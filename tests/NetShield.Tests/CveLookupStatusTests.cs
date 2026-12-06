using System.Net;
using FluentAssertions;
using NetShield.Vulnerability;
using Xunit;

namespace NetShield.Tests;

public class CveLookupStatusTests
{
    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _respond;
        public int Calls;
        public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) => _respond = respond;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult(_respond(request));
        }
    }

    private static CveLookupService Service(StubHandler handler) =>
        new(new HttpClient(handler) { BaseAddress = new Uri("https://nvd.test/") }, NvdCache.CreateInMemory());

    private static List<(string, int?, string)> Services(params string[] texts) =>
        texts.Select((t, i) => ("192.168.1.10", (int?)(22 + i), t)).ToList();

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json") };

    [Fact]
    public async Task A_rate_limited_response_is_reported_not_treated_as_no_cves()
    {
        var handler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.TooManyRequests));

        var report = await Service(handler).LookupWithStatusAsync(
            Services("OpenSSH 7.4", "Apache httpd 2.4.49", "nginx 1.18.0"), CancellationToken.None);

        report.Matches.Should().BeEmpty();
        report.Statuses.Select(s => s.State).Should().Equal(
            CveLookupState.RateLimited, CveLookupState.Skipped, CveLookupState.Skipped);
        handler.Calls.Should().Be(1, "NVD must not be hammered after a rate-limit response");
        report.Warning.Should().Contain("NOT evidence");
    }

    [Fact]
    public async Task A_server_error_is_reported_as_failed()
    {
        var handler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.InternalServerError));

        var report = await Service(handler).LookupWithStatusAsync(Services("OpenSSH 7.4"), CancellationToken.None);

        report.Statuses.Single().State.Should().Be(CveLookupState.Failed);
        report.UnansweredCount.Should().Be(1);
    }

    [Fact]
    public async Task A_genuine_empty_answer_is_no_match_with_no_warning()
    {
        var handler = new StubHandler(_ => Json("{\"vulnerabilities\":[]}"));

        var report = await Service(handler).LookupWithStatusAsync(Services("OpenSSH 7.4"), CancellationToken.None);

        report.Statuses.Single().State.Should().Be(CveLookupState.NoMatch);
        report.Warning.Should().BeNull();
    }

    [Fact]
    public async Task Matches_are_returned_with_their_cvss_score()
    {
        const string body = """
            {"vulnerabilities":[{"cve":{"id":"CVE-2099-0001",
              "descriptions":[{"lang":"en","value":"Example flaw"}],
              "metrics":{"cvssMetricV31":[
                {"type":"Secondary","cvssData":{"baseScore":5.0}},
                {"type":"Primary","cvssData":{"baseScore":9.8}}]}}}]}
            """;
        var handler = new StubHandler(_ => Json(body));

        var report = await Service(handler).LookupWithStatusAsync(Services("OpenSSH 7.4"), CancellationToken.None);

        var match = report.Matches.Single();
        match.CveId.Should().Be("CVE-2099-0001");
        match.CvssScore.Should().Be(9.8, "NVD's Primary score is preferred over a secondary source");
        report.Statuses.Single().State.Should().Be(CveLookupState.Matched);
    }

    [Fact]
    public void PickScore_prefers_primary_then_falls_back_to_the_first_entry()
    {
        var secondaryOnly = new List<CveLookupService.NvdCvssMetric>
            { new("Secondary", new CveLookupService.NvdCvssData(4.3)) };
        CveLookupService.PickScore(secondaryOnly).Should().Be(4.3);
        CveLookupService.PickScore(null).Should().BeNull();
        CveLookupService.PickScore(new List<CveLookupService.NvdCvssMetric>()).Should().BeNull();
    }
}
