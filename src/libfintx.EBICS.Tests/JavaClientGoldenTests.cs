using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using libfintx.EBICS.Version3;

// Cross-implementation check: the key-management requests (INI, HIA, HPB) produced by
// Ebics3Client must have the same structure as those produced by ebics-java-client 2.2.1
// (EBICS 3.0, LGPL-2.1, used as an external tool only; nothing of it is copied here).
// The Java requests are committed under Fixtures/java-client-2.2.1-*.xml; see
// Fixtures/README-java-client.md for how they were captured. They contain public data only.
//
// The comparison is structural (element names, namespaces, attributes), because nonces,
// timestamps, keys and signatures are different on every run. Known differences are listed
// explicitly below, so that a new difference makes this test fail.
internal static partial class Program
{
    // Java sends Version="H003" on key-management requests and uses German as the product language.
    // Both are valid for ProtocolVersionType (pattern H\d{3}). Ebics3Client sends Version="H005".
    static readonly string[] JavaOnlyElements = { "X509SubjectName" };

    static IEnumerable<string> Skeleton(XElement element, int depth = 0, bool root = true)
    {
        var attributes = element.Attributes()
            .Where(a => !a.IsNamespaceDeclaration)
            .Where(a => !(root && a.Name.LocalName == "Version"))
            .Where(a => !(element.Name.LocalName == "Product" && a.Name.LocalName == "Language"))
            .Select(a => a.Name.LocalName + "=" + (a.Name.LocalName == "Revision" || a.Name.LocalName == "authenticate" ? a.Value : "*"))
            .OrderBy(a => a, StringComparer.Ordinal);
        yield return new string(' ', depth * 2) + element.Name + " [" + string.Join(",", attributes) + "]";
        foreach (var child in element.Elements().Where(e => !JavaOnlyElements.Contains(e.Name.LocalName)))
            foreach (var line in Skeleton(child, depth + 1, false)) yield return line;
    }

    static XElement OrderDataPayload(XElement request)
    {
        var data = request.Descendants().FirstOrDefault(e => e.Name.LocalName == "OrderData");
        return data == null ? null : XElement.Parse(System.Text.Encoding.UTF8.GetString(Decompress(Convert.FromBase64String(data.Value))));
    }

    sealed class RecordingHandler : HttpMessageHandler
    {
        public readonly List<string> Requests = new List<string>();
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add(await request.Content.ReadAsStringAsync(ct));
            return new HttpResponseMessage(HttpStatusCode.InternalServerError);
        }
    }

    static async Task JavaClientGoldenTests()
    {
        var cfg = Config();
        var recorder = new RecordingHandler();
        using (var http = new HttpClient(recorder)) using (var client = new Ebics3Client(cfg, http))
        {
            try { await client.INIAsync(); } catch (HttpRequestException) { }
            try { await client.HIAAsync(); } catch (HttpRequestException) { }
            try { await client.HPBAsync(new byte[32], new byte[32]); } catch (HttpRequestException) { }
        }
        Check(recorder.Requests.Count == 3, "Expected INI, HIA and HPB requests");

        var orders = new[] { "ini", "hia", "hpb" };
        for (var i = 0; i < orders.Length; i++)
        {
            var java = XElement.Load(Path.Combine(AppContext.BaseDirectory, "Fixtures/java-client-2.2.1-" + orders[i] + ".xml"));
            var net = XElement.Parse(recorder.Requests[i]);
            var name = orders[i].ToUpperInvariant();

            Check(java.Name == net.Name, name + " root element");
            Check(java.Attribute("Version").Value == "H003" && net.Attribute("Version").Value == "H005", name + " Version attributes (documented difference)");
            Check(Skeleton(java).SequenceEqual(Skeleton(net)), name + " request structure equals ebics-java-client");

            var javaPayload = OrderDataPayload(java);
            var netPayload = OrderDataPayload(net);
            Check((javaPayload == null) == (netPayload == null), name + " order data presence");
            if (javaPayload != null)
                Check(Skeleton(javaPayload).SequenceEqual(Skeleton(netPayload)), name + " order data structure equals ebics-java-client");
        }
    }
}
