using FluentAssertions;
using NetShield.Scanner.Services;
using Xunit;

namespace NetShield.Tests;

public class WifiCredentialServiceTests
{
    private static string Profile(string sharedKeyBlock) => $"""
        <?xml version="1.0"?>
        <WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
          <name>HomeNet</name>
          <MSM><security><authEncryption><authentication>WPA2PSK</authentication></authEncryption>
          {sharedKeyBlock}
          </security></MSM>
        </WLANProfile>
        """;

    [Fact]
    public void A_plaintext_key_is_returned()
    {
        var xml = Profile("<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>correct horse</keyMaterial></sharedKey>");

        WifiCredentialService.ExtractKeyFromProfileXml(xml).Should().Be("correct horse");
    }

    [Fact]
    public void An_encrypted_key_means_the_process_is_not_elevated()
    {
        // What Windows returns to a non-admin caller: the key is still protected.
        var xml = Profile("<sharedKey><keyType>passPhrase</keyType><protected>true</protected><keyMaterial>01000000D08C9DDF</keyMaterial></sharedKey>");

        var act = () => WifiCredentialService.ExtractKeyFromProfileXml(xml);

        act.Should().Throw<InvalidOperationException>().WithMessage("*Administrator*");
    }

    [Fact]
    public void A_profile_without_a_shared_key_returns_null()
    {
        WifiCredentialService.ExtractKeyFromProfileXml(Profile(string.Empty)).Should().BeNull();
    }

    [Fact]
    public void Doctype_declarations_are_refused()
    {
        var xml = "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///c:/windows/win.ini\">]><WLANProfile>&e;</WLANProfile>";

        var act = () => WifiCredentialService.ExtractKeyFromProfileXml(xml);

        act.Should().Throw<System.Xml.XmlException>();
    }
}
