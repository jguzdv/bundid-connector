using OpenTelemetry.Trace;
using Sustainsys.Saml2;
using Sustainsys.Saml2.Saml2P;
using Sustainsys.Saml2.WebSso;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml.Linq;

namespace JGUZDV.BundId.SAMLProxy.SAML2;

internal static class BundIDHelpers
{
    public static List<X509Certificate2> LoadCertificate(IConfiguration configuration, string configPath = "SAML2:BundId")
    {
        var certPath = configuration[$"{configPath}:CertificatesPath"]
            ?? throw new ArgumentNullException($"{configPath}:CertificatesPath");

        var certPassword = configuration[$"{configPath}:CertificatePassword"];

        var result = new List<X509Certificate2>();

        foreach (var certFile in Directory.GetFiles(certPath, "*.pfx"))
        {
            try
            {
                var cert = X509CertificateLoader.LoadPkcs12FromFile(certFile, certPassword);
                if (cert.HasPrivateKey && cert.NotAfter > DateTimeOffset.UtcNow)
                {
                    result.Add(cert);
                }
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException($"Failed to load certificate from {certFile}.", ex);
            }
        }

        return result;
    }

    private static XElement? AuthnRequestElement { get; set; }
    private static readonly object AuthnRequestElementLock = new object();

    public static void OnAuthenticationRequestCreated(Saml2AuthenticationRequest request, IdentityProvider provider, IDictionary<string, string> dictionary)
    {
        if (AuthnRequestElement == null)
        {
            lock (AuthnRequestElementLock)
            {
                if (AuthnRequestElement != null)
                {
                    request.ExtensionContents.Add(AuthnRequestElement);
                    return;
                }

                var authMethods = new StringBuilder();
                foreach (var method in BundIdConfig.EnabledAuthenticationMethods)
                {
                    authMethods.AppendLine($"""
                            <akdb:{method.Name}><akdb:Enabled>true</akdb:Enabled></akdb:{method.Name}>
                    """);
                }

                var requestedAttributes = new StringBuilder();
                foreach (var (attribute, isRequired) in BundIdConfig.RequestedAttributes)
                {
                    requestedAttributes.AppendLine($"""
                            <akdb:RequestedAttribute Name="{attribute}" RequiredAttribute="{isRequired.ToString().ToLower()}" />
                    """);
                }


                var xmlContent = $"""
                    <akdb:AuthenticationRequest xmlns:akdb="https://www.akdb.de/request/2018/09" EnableStatusDetail="true" Version="2">
                        <akdb:AuthnMethods>
                            {authMethods}
                        </akdb:AuthnMethods>
                        <akdb:RequestedAttributes>
                            {requestedAttributes}
                        </akdb:RequestedAttributes>
                        <akdb:DisplayInformation>
                            <classic-ui:Version xmlns:classic-ui="https://www.akdb.de/request/2018/09/classic-ui/v1">
                                <classic-ui:OrganizationDisplayName>
                                    <![CDATA[{BundIdConfig.OrganizationDisplayName}]]>
                                </classic-ui:OrganizationDisplayName>
                                <classic-ui:Lang>de</classic-ui:Lang>
                            </classic-ui:Version>
                        </akdb:DisplayInformation>
                    </akdb:AuthenticationRequest>
                    """;

                AuthnRequestElement = XElement.Parse(xmlContent);
            }
        }

        request.ExtensionContents.Add(AuthnRequestElement);
        return;
    }

    public static void OnAcsCommandResultCreated(CommandResult result, Saml2Response response)
    {
        // If the user was successfully authenticated via BundID, we'll try to locate him in our local LDAP and add the UPN as claim.
        // This will allow us to 1) identify, if we have a new BundID or an known user.
        // Also we'll add the issuer of the SAML response as claim.

        // First check, if the response indicates success
        if(response.Status != Saml2StatusCode.Success)
        {
            return;
        }

        var identity = result.Principal.Identities.First();

        var claims = new List<Claim>
        {
            // Add the issuer of the SAML response.
            new("issuer", response.Issuer.Id)
        };

        // Try to get the BPK2 claim from the response.
        var bpk2Claim = identity.FindFirst(BundIdAttributes.BPK2)?.Value;

        if (string.IsNullOrEmpty(bpk2Claim)) 
        {
            throw new InvalidOperationException("bpk2 claim is missing in the SAML response.");
        }

        var storkQAALevelClaimTypes = new HashSet<string>();
        var bundIdAttributes = response.GetBundIdAttributes();
        foreach(var attribute in bundIdAttributes)
        {
            claims.Add(new Claim(attribute.Type, attribute.Value));
            if (attribute.storkQaaLevel.HasValue)
            {
                if (storkQAALevelClaimTypes.Add(attribute.Type))
                {
                    claims.Add(new Claim($"{attribute.Type}_STORK-QAA-Level", $"{(int)attribute.storkQaaLevel}"));
                }
            }
        }

        result.Principal = new ClaimsPrincipal(new ClaimsIdentity(claims, identity.AuthenticationType));
    }
}
