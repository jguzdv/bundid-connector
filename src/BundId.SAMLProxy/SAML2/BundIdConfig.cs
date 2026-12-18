namespace JGUZDV.BundId.SAMLProxy.SAML2
{
    public record BundIdAuthMethod(string Name)
    {
        /// <summary>
        /// Eine Anmeldevariante, die in Bayern vorgehalten wird, sieht aus wie Elster ohne Steuern.
        /// </summary>
        /// <remarks>
        /// Von einer Benutzung wird abgeraten.
        /// </remarks>
        public static readonly BundIdAuthMethod Authega = new BundIdAuthMethod("Authega");

        /// <summary>
        /// Benutzername/Kennwort
        /// </summary>
        public static readonly BundIdAuthMethod Benutzername = new BundIdAuthMethod("Benutzername");

        /// <summary>
        /// Unklar
        /// </summary>
        public static readonly BundIdAuthMethod Diia = new BundIdAuthMethod("Diia");

        /// <summary>
        /// Anmeldung per Personalausweis
        /// </summary>
        public static readonly BundIdAuthMethod eID = new BundIdAuthMethod("eID");

        /// <summary>
        /// Unklar
        /// </summary>
        public static readonly BundIdAuthMethod eIDAS = new BundIdAuthMethod("eIDAS");

        /// <summary>
        /// Anmeldung per Elster
        /// </summary>
        public static readonly BundIdAuthMethod Elster = new BundIdAuthMethod("Elster");

        /// <summary>
        /// Unklar
        /// </summary>
        public static readonly BundIdAuthMethod FINK = new BundIdAuthMethod("FINK");
    }

    public static class BundIdConfig
    {
        public static BundIdAuthMethod[] EnabledAuthenticationMethods { get; set; } = [
            BundIdAuthMethod.Benutzername, 
            BundIdAuthMethod.eID, 
            BundIdAuthMethod.eIDAS, 
            BundIdAuthMethod.Elster
        ];

        public static (string Attribute, bool IsRequired)[] RequestedAttributes { get; set; } = [
            (BundIdAttributes.BPK2, true),
            (BundIdAttributes.Gender, false),
            (BundIdAttributes.PersonalTitle, false),
            (BundIdAttributes.GivenName, true),
            (BundIdAttributes.Surname, true),
            (BundIdAttributes.Birthdate, true),
            (BundIdAttributes.BirthName, false),
            (BundIdAttributes.PlaceOfBirth, true),
            (BundIdAttributes.PostalCode, true),
            (BundIdAttributes.LocalityName, true),
            (BundIdAttributes.PostalAddress, true),
            (BundIdAttributes.Country, true),
            (BundIdAttributes.Nationality, false)
        ];

        public static string OrganizationDisplayName { get; set; } = "N/A";
    }
}
