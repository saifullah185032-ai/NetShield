using FluentAssertions;
using NetShield.Vulnerability;
using Xunit;

namespace NetShield.Tests;

public class CveLookupServiceTests
{
    [Theory]
    [InlineData("domain")]   // regression: matched irrelevant 1999 "Apollo Domain OS" CVEs
    [InlineData("http")]     // regression: matched decades-old NCSA/Apache 1.x CVEs
    [InlineData("https")]
    [InlineData("ftp")]
    [InlineData("ssh")]
    [InlineData("unknown")]
    [InlineData("")]
    [InlineData("   ")]
    public void Bare_generic_protocol_names_are_never_queried(string serviceText)
    {
        CveLookupService.ShouldQuery(serviceText).Should().BeFalse();
    }

    [Theory]
    [InlineData("microsoft-ds")]  // regression: the IANA name of port 445 matched a 2002 "Windows 2000" CVE on modern PCs
    [InlineData("msrpc")]
    [InlineData("netbios-ssn")]
    [InlineData("ms-wbt-server")]
    public void Windows_protocol_names_are_never_keyword_searched(string serviceText)
    {
        CveLookupService.ShouldQuery(serviceText).Should().BeFalse();
    }

    [Theory]
    [InlineData("realserver")]
    [InlineData("amt-soap-http")]
    [InlineData("afs3-callback")]
    [InlineData("vcom-tunnel")]
    [InlineData("teradataordbms")]
    public void A_single_word_with_no_version_is_only_nmaps_protocol_label_and_is_not_searched(string serviceText)
    {
        // Seen on a real scan: these labels were sent to NVD as keywords and came back "NO MATCH", which reads like a clean result although nothing meaningful was asked.
        CveLookupService.ShouldQuery(serviceText).Should().BeFalse();
    }

    [Theory]
    [InlineData("OpenSSH 7.4", true)]
    [InlineData("Apache httpd 2.4.49", true)]
    [InlineData("ProFTPD 1.3.5e", true)]
    [InlineData("nginx 1.18.0", true)]
    [InlineData("afs3-callback", false)]
    [InlineData("msrpc Microsoft Windows RPC", false)]
    [InlineData("http-proxy WebServer", false)]
    public void A_version_is_a_dotted_number_not_just_any_digit(string text, bool expected)
    {
        CveLookupService.HasVersion(text).Should().Be(expected);
    }

    [Theory]
    [InlineData("OpenSSH 7.4")]
    [InlineData("Apache httpd 2.4.41")]
    [InlineData("http Microsoft IIS 10.0")] // even though it starts with a blocked word, the
                                              // presence of real product+version info should
                                              // still make this worth searching
    public void Product_and_version_strings_are_always_queried_even_if_they_contain_a_generic_word(string serviceText)
    {
        CveLookupService.ShouldQuery(serviceText).Should().BeTrue();
    }

    [Fact]
    public void Generic_protocol_name_check_is_case_insensitive()
    {
        CveLookupService.ShouldQuery("DOMAIN").Should().BeFalse();
        CveLookupService.ShouldQuery("Http").Should().BeFalse();
    }
}
