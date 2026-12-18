using JGUZDV.ActiveDirectory.Claims;
using JGUZDV.BundId.SAMLProxy.ActiveDirectory;
using JGUZDV.BundId.SAMLProxy.SAML2;
using Microsoft.AspNetCore.Authentication.Cookies;
using System.Security.Claims;

namespace JGUZDV.BundId.SAMLProxy;

public class BundIDCookieAuthenticationEvents : CookieAuthenticationEvents
{
    public BundIDCookieAuthenticationEvents()
    {
    }

    public override async Task SigningIn(CookieSigningInContext context)
    {
        //if (context.Principal == null)
        //{
        //    return;
        //}

        //var bpk2 = context.Principal!.Claims.FirstOrDefault(x => x.Type == BundIdAttributes.BPK2)?.Value;
        //var issuer = context.Principal.Claims.FirstOrDefault(x => x.Type == "issuer")?.Value;
        //if (string.IsNullOrWhiteSpace(bpk2) || string.IsNullOrWhiteSpace(issuer)) {
        //    throw new InvalidOperationException("BPK2 or issuer claim is missing in the principal.");
        //}

        //List<Claim> claims = [
        //    .. context.Principal.Claims
        //];

        //var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, context.Scheme.Name));
        //context.Principal = principal;
    }
}
