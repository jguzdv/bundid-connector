using Sustainsys.Saml2.Saml2P;

namespace JGUZDV.BundId.SAMLProxy.SAML2;

public static class Saml2ResponseExtensions
{
    extension(Saml2Response response)
    {
        public IEnumerable<BundIdAssertionInfo> GetBundIdAttributes()
        {
            // Since allAssertionElementNodes is private, we resort to reflection to read the values.
            var allAssertionElementNodesField = typeof(Saml2Response).GetField("allAssertionElementNodes", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);

            if (allAssertionElementNodesField?.GetValue(response) is not IEnumerable<System.Xml.XmlElement> allAssertionElementNodes)
            {
                return [];
            }

            var result = new List<BundIdAssertionInfo>();

            // Walk over the attribute assertion nodes and extract the attributes.
            foreach (var assertionNode in allAssertionElementNodes)
            {
                if (assertionNode.LocalName != "Assertion")
                {
                    continue;
                }

                ReadAuthNStatement(assertionNode, result);
                ReadAttributeStatements(assertionNode, result);
            }

            return result;
        }

        private static void ReadAuthNStatement(System.Xml.XmlElement assertionNode, List<BundIdAssertionInfo> result)
        {
            var authnStatementNode = assertionNode.ChildNodes.OfType<System.Xml.XmlElement>()
                .Where(node => node.LocalName == "AuthnStatement")
                .FirstOrDefault();

            if (authnStatementNode == null)
            {
                return;
            }

            var authnContextNode = authnStatementNode.ChildNodes.OfType<System.Xml.XmlElement>()
                .FirstOrDefault(node => node.LocalName == "AuthnContext");

            if (authnContextNode != null)
            {
                var authnContextClassRefNode = authnContextNode.ChildNodes.OfType<System.Xml.XmlElement>()
                    .FirstOrDefault(node => node.LocalName == "AuthnContextClassRef");

                if (authnContextClassRefNode != null)
                {
                    result.Add(new("STORK-QAA-Level", authnContextClassRefNode.InnerText, null));
                }
            }
        }

        private static void ReadAttributeStatements(System.Xml.XmlElement assertionNode, List<BundIdAssertionInfo> result)
        {
            var attributeStatementNodes = assertionNode.ChildNodes.OfType<System.Xml.XmlElement>()
                                .Where(node => node.LocalName == "AttributeStatement");

            foreach (var attributeStatementNode in attributeStatementNodes)
            {
                var attributeNodes = attributeStatementNode.ChildNodes.OfType<System.Xml.XmlElement>()
                    .Where(node => node.LocalName == "Attribute");

                foreach (var attributeNode in attributeNodes)
                {
                    var type = attributeNode.GetAttribute("Name");
                    var valueNodes = attributeNode.ChildNodes.OfType<System.Xml.XmlElement>()
                        .Where(valueNode => valueNode.LocalName == "AttributeValue");

                    var trustLevel = attributeNode.GetAttribute("TrustLevel", "https://www.akdb.de/request/2018/09");
                    var storkQaaLevel = trustLevel.ToLowerInvariant() switch
                    {
                        "untergeordnet" => STORKQAALevel.Low,
                        "basisregistrierung" => STORKQAALevel.Low,
                        "normal" => STORKQAALevel.Mid,
                        "niedrig" => STORKQAALevel.Mid,
                        "substanziell" => STORKQAALevel.High,
                        "hoch" => STORKQAALevel.VeryHigh,
                        _ => (STORKQAALevel?)null
                    };

                    foreach (var valueNode in valueNodes)
                    {
                        result.Add(new(type, valueNode.InnerText, storkQaaLevel));
                    }
                }
            }
        }
    }
}

public record BundIdAssertionInfo(string Type, string Value, STORKQAALevel? storkQaaLevel);

public enum STORKQAALevel
{
    /// <summary>
    /// STORK-QAA-Level 1
    /// </summary>
    Low = 1,

    /// <summary>
    /// STORK-QAA-Level 2
    /// </summary>
    Mid = 2,

    /// <summary>
    /// STORK-QAA-Level 3
    /// </summary>
    High = 3,

    /// <summary>
    /// STORK-QAA-Level 4
    /// </summary>
    VeryHigh = 4
}