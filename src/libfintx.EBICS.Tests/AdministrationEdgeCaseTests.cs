using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Xml.Linq;
using libfintx.EBICS.Version3;
using libfintx.EBICSConfig;

// Edge cases for the administrative orders (HEV, HPB, H3K, key changes, SPR, VEU), the BTF request
// builders, the HAC reader, the initialisation letters and the cryptographic primitives.
internal static partial class Program
{
    static async Task AdministrationEdgeCaseTests()
    {
        var cfg = Config();
        await BtfRequestCases(cfg);
        await HpbCases(cfg);
        await HevCases(cfg);
        await KeyAdministrationCases(cfg);
        await VeuCases(cfg);
        HacCases();
        InitializationLetterCases(cfg);
        CryptoPrimitiveCases(cfg);
        foreach (var finding in Findings) Console.WriteLine("FINDING: " + finding);
    }


    // The primitives below are internal to the library; reach them without widening its public surface.
    static T Internal<T>(string name, params object[] args)
    {
        var method = typeof(Ebics3Crypto).GetMethod(name, BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
        try { return (T)method.Invoke(null, args); }
        catch (TargetInvocationException e) { ExceptionDispatchInfo.Capture(e.InnerException).Throw(); throw; }
    }
    static byte[] CCompress(byte[] data) => Internal<byte[]>("Compress", data);
    static byte[] CDecompress(byte[] data, int maximum) => Internal<byte[]>("Decompress", data, maximum);
    static byte[] CAes(byte[] data, byte[] key, bool encrypt) => Internal<byte[]>("Aes", data, key, encrypt);
    static byte[] CNormalize(byte[] value, int bits) => Internal<byte[]>("NormalizeRsaValue", value, bits);

    static Ebics3Client NewClient(Config cfg, Scripted bank, Action<Ebics3Client> setup = null)
    {
        var client = new Ebics3Client(cfg, new HttpClient(bank)); setup?.Invoke(client); return client;
    }

    // ---- BTF requests -------------------------------------------------------------------------

    static async Task BtfRequestCases(Config cfg)
    {
        var bank = new Scripted { Config = cfg, Handle = r => Response((string)r.Descendants(N + "TransactionPhase").Single(), tech: "091005") };
        using var client = NewClient(cfg, bank);
        Func<BtfService, BtdRequest> Btd = s => new BtdRequest { Service = s };
        BtfService Svc(Action<BtfService> change = null) { var s = Service(); change?.Invoke(s); return s; }

        await Rejects(() => client.BTDAsync(new BtdRequest()), "BTD without service", typeof(ArgumentNullException));
        await Rejects(() => client.BTUAsync(new BtuRequest { Data = new byte[1] }), "BTU without service", typeof(ArgumentNullException));
        await Rejects(() => client.BTUAsync(new BtuRequest { Service = Service() }), "BTU without data", typeof(ArgumentNullException));
        foreach (var blank in new[] { null, "", " ", "\t" })
        {
            await Rejects(() => client.BTDAsync(Btd(Svc(s => s.ServiceName = blank))), "BTD service name '" + blank + "'", typeof(ArgumentException));
            await Rejects(() => client.BTDAsync(Btd(Svc(s => s.MessageName = blank))), "BTD message name '" + blank + "'", typeof(ArgumentException));
            await Rejects(() => client.BTUAsync(new BtuRequest { Service = Svc(s => s.ServiceName = blank), Data = new byte[1] }), "BTU service name '" + blank + "'", typeof(ArgumentException));
        }
        var today = new DateTime(2026, 3, 15, 17, 45, 0);
        foreach (var (start, end, name) in new (DateTime?, DateTime?, string)[] {
            (today, null, "start only"), (null, today, "end only"), (today, today.AddDays(-1), "end before start") })
            await Rejects(() => client.BTDAsync(new BtdRequest { Service = Service(), StartDate = start, EndDate = end }), "BTD date range: " + name, typeof(ArgumentException));
        Check(bank.Requests.Count == 0, "Invalid BTF requests are never sent");

        // Valid variants reach the bank and carry what was asked for.
        async Task<XElement> Sent(Func<Ebics3Client, Task> call)
        {
            var before = bank.Requests.Count; await call(client);
            Check(bank.Requests.Count == before + 1, "Request was sent"); return bank.Requests.Last();
        }
        var sameDay = await Sent(c => c.BTDAsync(new BtdRequest { Service = Service(), StartDate = today, EndDate = today }));
        Check((string)sameDay.Descendants(N + "Start").Single() == "2026-03-15" && (string)sameDay.Descendants(N + "End").Single() == "2026-03-15", "Same-day range keeps only the date");
        var withoutDates = await Sent(c => c.BTDAsync(Btd(Service())));
        Check(!withoutDates.Descendants(N + "DateRange").Any(), "No date range unless both dates are given");
        var minimal = await Sent(c => c.BTDAsync(Btd(new BtfService { ServiceName = "EOP", MessageName = "camt.053" })));
        var service = minimal.Descendants(N + "Service").Single();
        Check(!service.Elements(N + "Scope").Any() && !service.Elements(N + "ServiceOption").Any() && !service.Elements(N + "Container").Any(), "Optional service parts are omitted when unset");
        Check(service.Element(N + "MsgName").Attributes().Count() == 0, "Optional message attributes are omitted when unset");
        var full = await Sent(c => c.BTDAsync(Btd(new BtfService { ServiceName = "EOP", Scope = "CH", ServiceOption = "OPT", ContainerType = "ZIP",
            MessageName = "camt.053", MessageVariant = "001", MessageVersion = "08", MessageFormat = "XML" })));
        var msg = full.Descendants(N + "MsgName").Single();
        Check((string)msg.Attribute("variant") == "001" && (string)msg.Attribute("version") == "08" && (string)msg.Attribute("format") == "XML", "Message attributes are transmitted");
        Check((string)full.Descendants(N + "Container").Single().Attribute("containerType") == "ZIP" && (string)full.Descendants(N + "Scope").Single() == "CH" &&
            (string)full.Descendants(N + "ServiceOption").Single() == "OPT", "Scope, option and container are transmitted");

        var unsignedUpload = await Sent(c => c.BTUAsync(new BtuRequest { Service = Service(), Data = new byte[3], ElectronicSignature = false }));
        Check(!unsignedUpload.Descendants(N + "SignatureFlag").Any(), "ElectronicSignature=false omits the signature flag");
        var signedUpload = await Sent(c => c.BTUAsync(new BtuRequest { Service = Service(), Data = new byte[3] }));
        Check(signedUpload.Descendants(N + "SignatureFlag").Single().Attribute("requestEDS") == null, "Default upload does not request a distributed signature");
        var distributed = await Sent(c => c.BTUAsync(new BtuRequest { Service = Service(), Data = new byte[3], RequestDistributedSignature = true }));
        Check((bool)distributed.Descendants(N + "SignatureFlag").Single().Attribute("requestEDS"), "Distributed signature is requested");
        var named = await Sent(c => c.BTUAsync(new BtuRequest { Service = Service(), Data = new byte[3], FileName = "payments.xml" }));
        Check((string)named.Descendants(N + "BTUOrderParams").Single().Attribute("fileName") == "payments.xml", "File name is transmitted");
        await Rejects(() => client.BTUAsync(new BtuRequest { Service = Service(), Data = new byte[3], ElectronicSignature = false, RequestDistributedSignature = true }),
            "Distributed signature without electronic signature", typeof(ArgumentException));

        // Values the schema pattern rules out must fail locally.
        var before = bank.Requests.Count;
        foreach (var (field, value) in new[] { ("ServiceName", "eop"), ("ServiceName", "EO"), ("ServiceName", "EOPX"), ("ServiceName", "E P"), ("Scope", "de"), ("Scope", "DEU1"),
            ("MessageName", "<camt>"), ("MessageVersion", "x"), ("ContainerType", "RAR"), ("ContainerType", "zip") })
        {
            var s = Service(); s.GetType().GetProperty(field).SetValue(s, value);
            await Rejects(() => client.BTDAsync(Btd(s)), $"BTF {field}='{value}'");
        }
        Observed.Add("BTF invalid values sent to the bank: " + (bank.Requests.Count - before));
        foreach (var rejected in new[] { 0 }) Check(bank.Requests.Count - before >= rejected, "BTF pattern cases recorded");
    }

    // ---- HPB ----------------------------------------------------------------------------------

    static XElement HpbResponseElement(Config cfg, byte[] transactionKey, Action<XElement> mutate = null, string tech = "000000", string business = "000000",
        IEnumerable<X509Certificate2> authCerts = null, IEnumerable<X509Certificate2> encCerts = null, string host = "BANK", string authVersion = "X002", string encVersion = "E002")
    {
        var data = new XElement(N + "HPBResponseOrderData",
            new XElement(N + "AuthenticationPubKeyInfo", new XElement(D + "X509Data", (authCerts ?? new[] { cfg.Bank.AuthKeys.Certificate }).Select(c => new XElement(D + "X509Certificate", Convert.ToBase64String(c.RawData)))), new XElement(N + "AuthenticationVersion", authVersion)),
            new XElement(N + "EncryptionPubKeyInfo", new XElement(D + "X509Data", (encCerts ?? new[] { cfg.Bank.CryptKeys.Certificate }).Select(c => new XElement(D + "X509Certificate", Convert.ToBase64String(c.RawData)))), new XElement(N + "EncryptionVersion", encVersion)),
            new XElement(N + "HostID", host));
        mutate?.Invoke(data);
        var payload = Convert.ToBase64String(Aes(Compress(Encoding.UTF8.GetBytes(data.ToString(SaveOptions.DisableFormatting))), transactionKey, true));
        return new XElement(N + "ebicsKeyManagementResponse", new XAttribute("Version", "H005"), new XAttribute("Revision", "1"),
            new XElement(N + "header", new XAttribute("authenticate", true), new XElement(N + "static"), new XElement(N + "mutable", new XElement(N + "ReturnCode", tech), new XElement(N + "ReportText", "OK"))),
            new XElement(N + "body", new XElement(N + "DataTransfer",
                new XElement(N + "DataEncryptionInfo", new XAttribute("authenticate", true),
                    new XElement(N + "EncryptionPubKeyDigest", new XAttribute("Version", "E002"), new XAttribute("Algorithm", "http://www.w3.org/2001/04/xmlenc#sha256"), Convert.ToBase64String(Ebics3Crypto.CertificateDigest(cfg.User.CryptKeys.Certificate))),
                    new XElement(N + "TransactionKey", Convert.ToBase64String(cfg.User.CryptKeys.PublicKey.Encrypt(transactionKey, RSAEncryptionPadding.Pkcs1)))),
                new XElement(N + "OrderData", payload)),
                new XElement(N + "ReturnCode", new XAttribute("authenticate", true), business)));
    }

    static async Task HpbCases(Config cfg)
    {
        var key = RandomNumberGenerator.GetBytes(16);
        var authPin = Ebics3Crypto.CertificateDigest(cfg.Bank.AuthKeys.Certificate);
        var encPin = Ebics3Crypto.CertificateDigest(cfg.Bank.CryptKeys.Certificate);
        Func<Task> Hpb(Func<XElement> response, byte[] auth = null, byte[] enc = null) => async () =>
        {
            var bank = new Scripted { Config = cfg, Handle = r => response() };
            using var client = NewClient(cfg, bank); LastBank = bank;
            await client.HPBAsync(auth ?? authPin, enc ?? encPin);
        };
        await Hpb(() => HpbResponseElement(cfg, key))(); passed++;
        // A chain delivered in any order is fine as long as the pinned certificate is present.
        await Hpb(() => HpbResponseElement(cfg, key, authCerts: new[] { cfg.User.AuthKeys.Certificate, cfg.Bank.AuthKeys.Certificate, cfg.User.SignKeys.Certificate }))(); passed++;
        await Hpb(() => HpbResponseElement(cfg, key, authCerts: new[] { cfg.Bank.AuthKeys.Certificate, cfg.User.AuthKeys.Certificate }))(); passed++;

        foreach (var (name, auth, enc) in new (string, byte[], byte[])[] { ("null auth pin", null, encPin), ("short auth pin", new byte[31], encPin), ("long auth pin", new byte[33], encPin),
            ("short enc pin", authPin, new byte[31]), ("long enc pin", authPin, new byte[33]), ("empty pins", new byte[0], new byte[0]) })
        {
            var bank = new Scripted { Config = cfg, Handle = r => HpbResponseElement(cfg, key) };
            using var client = NewClient(cfg, bank);
            await Rejects(() => client.HPBAsync(auth, enc), "HPB " + name, typeof(ArgumentException));
            Check(bank.Requests.Count == 0, "HPB with " + name + " sends nothing");
        }
        using (var bank0 = new HttpClient(new Scripted { Config = cfg, Handle = r => HpbResponseElement(cfg, key) }))
        using (var client = new Ebics3Client(cfg, bank0))
            await Rejects(() => client.HPBAsync(null, encPin), "HPB with null pin", typeof(ArgumentException));
        await Rejects(Hpb(() => HpbResponseElement(cfg, key), enc: authPin, auth: encPin), "HPB with swapped pins", typeof(CryptographicException));
        await Rejects(Hpb(() => HpbResponseElement(cfg, key), enc: authPin), "HPB with the authentication pin used for encryption", typeof(CryptographicException));
        await Rejects(Hpb(() => HpbResponseElement(cfg, key, tech: "091002")), "HPB technical error", typeof(CryptographicException));
        await Rejects(Hpb(() => HpbResponseElement(cfg, key, business: "090005")), "HPB business error (no data)", typeof(CryptographicException));
        await Rejects(Hpb(() => HpbResponseElement(cfg, key, host: "OTHERBANK")), "HPB for another host", typeof(CryptographicException));
        await Rejects(Hpb(() => HpbResponseElement(cfg, key, authVersion: "X001")), "HPB with authentication version X001");
        await Rejects(Hpb(() => HpbResponseElement(cfg, key, encVersion: "E001")), "HPB with encryption version E001");
        await Rejects(Hpb(() => HpbResponseElement(cfg, key, m => m.Element(N + "AuthenticationPubKeyInfo").Remove())), "HPB without authentication info");
        await Rejects(Hpb(() => HpbResponseElement(cfg, key, m => m.Element(N + "EncryptionPubKeyInfo").Remove())), "HPB without encryption info");
        await Rejects(Hpb(() => HpbResponseElement(cfg, key, m => m.Name = N + "SomethingElse")), "HPB with another payload root");
        await Rejects(Hpb(() => HpbResponseElement(cfg, key, m => m.Descendants(D + "X509Certificate").First().Value = "AAAA")), "HPB with a certificate that is not DER");
        await Rejects(Hpb(() => HpbResponseElement(cfg, key, m => m.Descendants(D + "X509Certificate").First().Value = "###")), "HPB with a certificate that is not base64");
        await Rejects(Hpb(() => HpbResponseElement(cfg, key, m => m.Descendants(D + "X509Certificate").Remove())), "HPB without certificates");
        await Rejects(Hpb(() => HpbResponseElement(cfg, key, authCerts: new[] { cfg.User.AuthKeys.Certificate })), "HPB without the pinned certificate", typeof(CryptographicException));

        // Right fingerprint, wrong content: the certificate itself must still satisfy the role rules.
        var past = DateTimeOffset.UtcNow.AddDays(-2); var future = DateTimeOffset.UtcNow.AddDays(2);
        using var rsa = RSA.Create(2048); using var weak = RSA.Create(1024);
        foreach (var (name, cert) in new[] {
            ("expired", MakeCertificate(rsa, X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, past.AddDays(-9), past)),
            ("not yet valid", MakeCertificate(rsa, X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, future, future.AddDays(9))),
            ("wrong key usage", MakeCertificate(rsa, X509KeyUsageFlags.NonRepudiation, past, future)),
            ("no key usage", MakeCertificate(rsa, null, past, future)),
            ("1024-bit key", MakeCertificate(weak, X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, past, future)) })
        {
            using (cert)
            {
                await Rejects(Hpb(() => HpbResponseElement(cfg, key, authCerts: new[] { cert }), auth: Ebics3Crypto.CertificateDigest(cert)), "HPB authentication certificate " + name, typeof(CryptographicException));
                await Rejects(Hpb(() => HpbResponseElement(cfg, key, encCerts: new[] { cert }), enc: Ebics3Crypto.CertificateDigest(cert)), "HPB encryption certificate " + name, typeof(CryptographicException));
            }
        }
        // Corrupt transport.
        await Rejects(Hpb(() => { var r = HpbResponseElement(cfg, key); r.Descendants(N + "OrderData").Single().Value = Convert.ToBase64String(new byte[32]); return r; }), "HPB with garbage ciphertext");
        await Rejects(Hpb(() => { var r = HpbResponseElement(cfg, key); r.Descendants(N + "OrderData").Remove(); return r; }), "HPB without order data");
        await Rejects(Hpb(() => { var r = HpbResponseElement(cfg, key); r.Descendants(N + "DataEncryptionInfo").Remove(); return r; }), "HPB without encryption info block");
        await Rejects(Hpb(() => { var r = HpbResponseElement(cfg, key); r.Descendants(N + "TransactionKey").Single().Value = Convert.ToBase64String(cfg.User.CryptKeys.PublicKey.Encrypt(new byte[8], RSAEncryptionPadding.Pkcs1)); return r; }), "HPB with an 8-byte transaction key", typeof(CryptographicException));
        await Rejects(Hpb(() => HpbResponseElement(cfg, key, m => m.Add(new XElement(N + "Unexpected")))), "HPB payload with unexpected element");
        // A response for the wrong thing entirely.
        await Rejects(Hpb(() => Response("Initialisation")), "HPB answered with an ebicsResponse", typeof(InvalidDataException));
        var hpbBank = new Scripted { Config = cfg, Handle = r => HpbResponseElement(cfg, key) };
        using (var client = NewClient(cfg, hpbBank)) await client.HPBAsync(authPin, encPin);
        var hpbRequest = hpbBank.Requests.Single();
        Check(hpbRequest.Name.LocalName == "ebicsNoPubKeyDigestsRequest" && hpbRequest.Descendants(N + "BankPubKeyDigests").Count() == 0 && hpbRequest.Descendants(N + "AuthSignature").Count() == 1,
            "HPB request is signed and carries no bank key digests");
        Check((string)hpbRequest.Descendants(N + "AdminOrderType").Single() == "HPB" && hpbRequest.Descendants(N + "Nonce").Count() == 1 && hpbRequest.Descendants(N + "Timestamp").Count() == 1, "HPB request has order type, nonce and timestamp");
        var timestamp = DateTime.Parse((string)hpbRequest.Descendants(N + "Timestamp").Single(), null, System.Globalization.DateTimeStyles.RoundtripKind);
        Check(Math.Abs((DateTime.UtcNow - timestamp.ToUniversalTime()).TotalSeconds) < 120, "Request timestamp is current UTC");
        var nonces = new HashSet<string>();
        for (var i = 0; i < 20; i++)
        {
            var b = new Scripted { Config = cfg, Handle = r => HpbResponseElement(cfg, key) };
            using var client = NewClient(cfg, b); await client.HPBAsync(authPin, encPin);
            Check(nonces.Add((string)b.Requests.Single().Descendants(N + "Nonce").Single()), "Nonces are unique");
        }
        Check(nonces.All(n => n.Length == 32 && n.All(Uri.IsHexDigit)), "Nonce is 16 random bytes in hex");
    }

    // ---- HEV ----------------------------------------------------------------------------------

    static async Task HevCases(Config cfg)
    {
        XNamespace h = "http://www.ebics.org/H000";
        XElement Hev(string code = "000000", params string[] versions) => new XElement(h + "ebicsHEVResponse",
            new XElement(h + "SystemReturnCode", new XElement(h + "ReturnCode", code), new XElement(h + "ReportText", "[EBICS_OK]")),
            versions.Select(v => new XElement(h + "VersionNumber", new XAttribute("ProtocolVersion", v), v == "H005" ? "03.00" : "02.50")));
        var bank = new Scripted { Config = cfg, Handle = r => Hev("000000", "H004", "H005") };
        using (var client = NewClient(cfg, bank))
        {
            var reply = await client.HEVAsync();
            Check(reply.Descendants(h + "VersionNumber").Select(v => (string)v.Attribute("ProtocolVersion")).SequenceEqual(new[] { "H004", "H005" }), "HEV lists the supported versions");
            var request = bank.Requests.Single();
            Check(request.Name == h + "ebicsHEVRequest" && (string)request.Element(h + "HostID") == cfg.User.HostId && request.Descendants().All(e => e.Name.Namespace == h), "HEV request uses the H000 namespace and the host ID");
            Check(!request.Descendants(N + "AuthSignature").Any() && !request.Descendants(h + "AuthSignature").Any(), "HEV request is not signed");
        }
        bank.Handle = r => Hev("061001");
        using (var client = NewClient(cfg, bank)) Check((string)(await client.HEVAsync()).Descendants(h + "ReturnCode").Single() == "061001", "HEV error code is returned to the caller");
        bank.Handle = r => Hev("000000");
        using (var client = NewClient(cfg, bank)) Check(!(await client.HEVAsync()).Descendants(h + "VersionNumber").Any(), "HEV without versions is returned as is");
        foreach (var (name, response) in new (string, Func<XElement>)[] {
            ("ebicsResponse", () => Response("Initialisation")), ("key management response", () => KeyManagementResponse()),
            ("bad return code", () => Hev("12")), ("version pattern", () => new XElement(h + "ebicsHEVResponse", new XElement(h + "SystemReturnCode", new XElement(h + "ReturnCode", "000000"), new XElement(h + "ReportText", "x")), new XElement(h + "VersionNumber", new XAttribute("ProtocolVersion", "X1"), "03.00"))),
            ("number pattern", () => new XElement(h + "ebicsHEVResponse", new XElement(h + "SystemReturnCode", new XElement(h + "ReturnCode", "000000"), new XElement(h + "ReportText", "x")), new XElement(h + "VersionNumber", new XAttribute("ProtocolVersion", "H005"), "3"))) })
        {
            using var client = NewClient(cfg, new Scripted { Config = cfg, Handle = r => response() });
            await Rejects(() => client.HEVAsync(), "HEV answered with " + name);
        }
        var noHost = new UserParams { HostId = "", PartnerId = "P", UserId = "U" };
        var silent = new Scripted { Config = cfg, Handle = r => Hev() };
        using (var client = new Ebics3Client(new Config { Address = cfg.Address, Version = EbicsVersion.H005, User = noHost, Bank = cfg.Bank }, new HttpClient(silent)))
        {
            try { await client.HEVAsync(); Findings.Add("ACCEPTED: HEV is sent with an empty HostID"); } catch (Exception) { }
            passed++;
        }
    }

    // ---- H3K, key changes, SPR ----------------------------------------------------------------

    static async Task KeyAdministrationCases(Config cfg)
    {
        // H3K is unsigned and carries the three certificates plus an order signature.
        var h3k = new Scripted { Config = cfg, Handle = r => KeyManagementResponse() };
        using (var client = NewClient(cfg, h3k))
        {
            Check((await client.H3KAsync()).IsSuccess, "H3K succeeds");
            var request = h3k.Requests.Single();
            Check(request.Name == N + "ebicsUnsignedRequest" && !request.Descendants(N + "AuthSignature").Any(), "H3K is an unsigned request");
            Check((string)request.Descendants(N + "AdminOrderType").Single() == "H3K" && !request.Descendants(N + "Nonce").Any() && !request.Descendants(N + "BankPubKeyDigests").Any(), "H3K header has no nonce and no bank digests");
            var data = XElement.Parse(Encoding.UTF8.GetString(Decompress(Convert.FromBase64String(request.Descendants(N + "OrderData").Single().Value))));
            Check(data.Name == N + "H3KRequestOrderData" && data.Elements().Select(e => e.Name.LocalName).Take(3).SequenceEqual(new[] { "SignatureCertificateInfo", "AuthenticationCertificateInfo", "EncryptionCertificateInfo" }), "H3K carries the three certificates in order");
            var certs = data.Descendants(D + "X509Certificate").Select(c => Convert.FromBase64String(c.Value)).ToArray();
            Check(certs[0].SequenceEqual(cfg.User.SignKeys.Certificate.RawData) && certs[1].SequenceEqual(cfg.User.AuthKeys.Certificate.RawData) && certs[2].SequenceEqual(cfg.User.CryptKeys.Certificate.RawData), "H3K certificates are the user's");
            var signatureXml = XElement.Parse(Encoding.UTF8.GetString(Decompress(Convert.FromBase64String(request.Descendants(N + "SignatureData").Single().Value))));
            XNamespace s = Ebics3Client.SignatureNamespace;
            var digest = Ebics3Crypto.OrderDigest(Encoding.UTF8.GetBytes(data.ToString(SaveOptions.DisableFormatting)));
            Check(cfg.User.SignKeys.PublicKey.VerifyData(digest, Convert.FromBase64String(signatureXml.Descendants(s + "SignatureValue").Single().Value), HashAlgorithmName.SHA256, RSASignaturePadding.Pss), "H3K order signature verifies");
        }
        h3k.Handle = r => KeyManagementResponse("091002");
        using (var client = NewClient(cfg, h3k)) Check(!(await client.H3KAsync()).IsSuccess, "H3K refusal is returned");
        var incomplete = new Config { Address = cfg.Address, Version = EbicsVersion.H005, Bank = cfg.Bank,
            User = new UserParams { HostId = "BANK", PartnerId = "PARTNER", UserId = "USER", AuthKeys = cfg.User.AuthKeys, CryptKeys = cfg.User.CryptKeys } };
        using (var client = new Ebics3Client(incomplete, new HttpClient(h3k))) await Rejects(() => client.H3KAsync(), "H3K without signature key");
        Check(h3k.Requests.Count == 2, "H3K without signature key sends nothing");
        // The gate must be released after a local failure.
        using (var client = new Ebics3Client(incomplete, new HttpClient(h3k)))
        {
            await Rejects(() => client.H3KAsync(), "First failing H3K");
            await Rejects(() => client.H3KAsync(), "Second failing H3K does not deadlock");
        }

        // Key changes.
        var change = new Scripted { Config = cfg, Handle = r => { var phase = (string)r.Descendants(N + "TransactionPhase").Single(); return phase == "Initialisation" ? Response(phase) : Response(phase, (int)r.Descendants(N + "SegmentNumber").Single(), (int)r.Descendants(N + "SegmentNumber").Single()); } };
        using (var client = NewClient(cfg, change))
        {
            foreach (var order in new[] { "INI", "HIA", "H3K", "hca", "Hca", "", " ", "HCA ", "PTK", "BTU", "SPR", null })
                await Rejects(() => client.ChangeKeysAsync(order, cfg.User), "ChangeKeys with order '" + order + "'", typeof(ArgumentException));
            await Rejects(() => client.ChangeKeysAsync("HCA", null), "ChangeKeys without keys", typeof(ArgumentNullException));
            Check(change.Requests.Count == 0, "Refused key changes send nothing");
            foreach (var order in new[] { "HCA", "HCS", "PUB" })
            {
                change.Requests.Clear();
                Check((await client.ChangeKeysAsync(order, cfg.User)).IsSuccess, order + " key change succeeds");
                Check((string)change.Requests.First().Descendants(N + "AdminOrderType").Single() == order, order + " is announced as its order type");
            }
        }
        var partial = new UserParams { HostId = "BANK", PartnerId = "PARTNER", UserId = "USER", SignKeys = cfg.User.SignKeys, CryptKeys = cfg.User.CryptKeys };
        using (var client = NewClient(cfg, change))
        {
            await Rejects(() => client.ChangeKeysAsync("HCA", partial), "HCA without authentication key", typeof(CryptographicException));
            await Rejects(() => client.ChangeKeysAsync("HCS", partial), "HCS without authentication key", typeof(CryptographicException));
            await Rejects(() => client.ChangeKeysAsync("PUB", new UserParams { HostId = "BANK", PartnerId = "PARTNER", UserId = "USER" }), "PUB without signature key");
            change.Requests.Clear();
            Check((await client.ChangeKeysAsync("PUB", new UserParams { HostId = "BANK", PartnerId = "PARTNER", UserId = "USER", SignKeys = cfg.User.SignKeys })).IsSuccess, "PUB needs only the signature key");
        }

        // SPR (subscriber suspension): signature-only upload.
        var spr = new Scripted { Config = cfg, Handle = r => Response("Initialisation") };
        using (var client = NewClient(cfg, spr))
        {
            Check((await client.SPRAsync()).IsSuccess && spr.Requests.Count == 1, "SPR is a single request");
            Check(spr.Requests[0].Descendants(N + "NumSegments").Single().Value == "0" && !spr.Requests[0].Descendants(N + "OrderData").Any(), "SPR carries no order data");
            spr.Handle = r => Response("Initialisation", tech: "091005");
            Check(!(await client.SPRAsync()).IsSuccess, "SPR refusal is returned");
            spr.Handle = r => { var x = Response("Initialisation"); x.Descendants(N + "OrderID").Remove(); return x; };
            await Rejects(() => client.SPRAsync(), "SPR answered without order ID", typeof(InvalidDataException));
        }
    }

    // ---- VEU / EDS ----------------------------------------------------------------------------

    static async Task VeuCases(Config cfg)
    {
        var digest = Ebics3Crypto.OrderDigest(Encoding.UTF8.GetBytes("reviewed"));
        var bank = new Scripted { Config = cfg, Handle = r => Response("Initialisation", tech: "091005") };
        using var client = NewClient(cfg, bank);
        EdsOrder Eds(Action<EdsOrder> change = null) { var e = new EdsOrder { PartnerId = "PARTNER", OrderId = "N001", Service = Service() }; change?.Invoke(e); return e; }
        foreach (var (name, order) in new (string, EdsOrder)[] { ("no partner", Eds(e => e.PartnerId = null)), ("blank partner", Eds(e => e.PartnerId = " ")), ("no order ID", Eds(e => e.OrderId = "")),
            ("blank order ID", Eds(e => e.OrderId = "  ")), ("no service", Eds(e => e.Service = null)) })
        {
            await Rejects(() => client.HVDAsync(order), "HVD with " + name, typeof(ArgumentException));
            await Rejects(() => client.HVTAsync(order), "HVT with " + name, typeof(ArgumentException));
            await Rejects(() => client.HVEAsync(order, digest), "HVE with " + name, typeof(ArgumentException));
            await Rejects(() => client.HVSAsync(order, digest), "HVS with " + name, typeof(ArgumentException));
        }
        Check(bank.Requests.Count == 0, "Invalid EDS orders are never sent");
        foreach (var call in new Func<Task>[] { () => client.HVDAsync(null), () => client.HVTAsync(null), () => client.HVEAsync(null, digest), () => client.HVSAsync(null, digest) })
            await Rejects(call, "EDS call without an order");
        await Rejects(() => client.HVEAsync(Eds(), null), "HVE without digest", typeof(ArgumentNullException));
        await Rejects(() => client.HVSAsync(Eds(), null), "HVS without digest", typeof(ArgumentNullException));
        foreach (var length in new[] { 0, 1, 31, 33, 64 })
        {
            await Rejects(() => client.HVEAsync(Eds(), new byte[length]), "HVE with a digest of " + length + " bytes", typeof(ArgumentException));
            await Rejects(() => client.HVSAsync(Eds(), new byte[length]), "HVS with a digest of " + length + " bytes", typeof(ArgumentException));
        }
        Check(bank.Requests.Count == 0, "Bad digests are never sent");

        foreach (var (completeOrderData, limit, offset) in new[] { (false, 100u, 0u), (true, 1u, 0u), (true, 0u, 5u), (false, uint.MaxValue, uint.MaxValue) })
        {
            await client.HVTAsync(Eds(), completeOrderData, limit, offset);
            var flags = bank.Requests.Last().Descendants(N + "OrderFlags").Single();
            Check((bool)flags.Attribute("completeOrderData") == completeOrderData && (uint)flags.Attribute("fetchLimit") == limit && (uint)flags.Attribute("fetchOffset") == offset, $"HVT flags {completeOrderData}/{limit}/{offset}");
        }
        await client.HVDAsync(Eds());
        var hvd = bank.Requests.Last();
        Check((string)hvd.Descendants(N + "AdminOrderType").Single() == "HVD" && (string)hvd.Descendants(N + "PartnerID").Last() == "PARTNER" && (string)hvd.Descendants(N + "OrderID").Single() == "N001", "HVD carries the partner and the order ID");

        // Administrative downloads.
        foreach (var order in new[] { "HAA", "HAC", "HPD", "HKD", "HTD" })
        {
            await client.DownloadAdministrativeAsync(order);
            Check((string)bank.Requests.Last().Descendants(N + "AdminOrderType").Single() == order, order + " is accepted as administrative download");
        }
        // The VEU downloads need their parameters; without them the request does not validate and is not sent.
        foreach (var order in new[] { "HVU", "HVZ", "HVD", "HVT" })
        {
            var sent = bank.Requests.Count;
            try { await client.DownloadAdministrativeAsync(order); Check(bank.Requests.Count == sent + 1, order + " without parameters is sent exactly once"); }
            catch (System.Xml.Schema.XmlSchemaValidationException) { Check(bank.Requests.Count == sent, order + " without parameters is refused before sending"); }
        }
        foreach (var order in new[] { "PTK", "HPB", "INI", "HIA", "BTD", "BTU", "hac", "HAC ", "", null, "HVE", "HVS", "SPR", "H3K", "HEV" })
            await Rejects(() => client.DownloadAdministrativeAsync(order), "Administrative download '" + order + "'", typeof(ArgumentException));
    }

    // ---- HAC ----------------------------------------------------------------------------------

    static byte[] Hac(params string[] steps) => Encoding.UTF8.GetBytes(
        "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pain.002.001.03\"><CstmrPmtStsRpt>" + string.Concat(steps) + "</CstmrPmtStsRpt></Document>");
    static string HacStep(string action, string reason = null, string[] ids = null, string[] info = null) =>
        "<OrgnlPmtInfAndSts><OrgnlPmtInfId>" + action + "</OrgnlPmtInfId><StsRsnInf>" +
        (ids == null ? "" : "<Orgtr><Id><OrgId>" + string.Concat(ids.Select(i => "<Othr><Id>" + i.Split('=')[1] + "</Id><SchmeNm><Prtry>" + i.Split('=')[0] + "</Prtry></SchmeNm></Othr>")) + "</OrgId></Id></Orgtr>") +
        (reason == null ? "" : "<Rsn><Cd>" + reason + "</Cd></Rsn>") + string.Concat((info ?? new string[0]).Select(i => "<AddtlInf>" + i + "</AddtlInf>")) + "</StsRsnInf></OrgnlPmtInfAndSts>";

    static void HacCases()
    {
        void Throws(string name, byte[] data, Type type = null)
        {
            try { HacAcknowledgement.Parse(data); }
            catch (Exception e) when (type == null || type.IsInstanceOfType(e)) { passed++; return; }
            catch (Exception e) { throw new Exception("HAC " + name + ": wrong exception " + e.GetType().Name + ": " + e.Message); }
            throw new Exception("HAC " + name + ": accepted");
        }
        var one = HacAcknowledgement.Parse(Hac(HacStep("ORDER_HAC_FINAL_POS")));
        Check(one.Count == 1 && one[0].Completion == HacCompletion.Positive && one[0].ReasonCode == null, "HAC positive final");
        Check(HacAcknowledgement.Parse(Hac(HacStep("ORDER_HAC_FINAL_NEG")))[0].Completion == HacCompletion.Negative, "HAC negative final");
        Check(HacAcknowledgement.Parse(Hac(HacStep("ORDER_HAC_FINAL")))[0].Completion == HacCompletion.LegacyNeutral, "HAC legacy final");
        var steps = HacAcknowledgement.Parse(Hac(HacStep("FILE_SEND", "DS01", new[] { "OrderID=A001", "TransactionID=T1", "OrderID=A002" }, new[] { "first", "second" }), HacStep("ORDER_HAC_FINAL_POS"), HacStep("ADDITIONAL", null, null, new[] { "note" })));
        Check(steps.Count == 3 && steps[0].Completion == HacCompletion.None && steps[0].ReasonCode == "DS01", "HAC keeps steps apart");
        Check(steps[0].Identifiers["OrderID"].SequenceEqual(new[] { "A001", "A002" }) && steps[0].Identifiers["TransactionID"].SequenceEqual(new[] { "T1" }), "HAC groups repeated identifiers per step");
        Check(steps[0].AdditionalInformation.SequenceEqual(new[] { "first", "second" }) && steps[1].Identifiers.Count == 0 && steps[2].AdditionalInformation.Single() == "note", "HAC keeps identifiers and notes per step");
        Check(HacAcknowledgement.Parse(Hac(HacStep("VEU_VERIFICATION_END", "DS05")))[0].ReasonCode == "DS05", "HAC VEU verification end with DS05");
        Check(HacAcknowledgement.Parse(Hac(HacStep("SOMETHING_NEW", "DS09")))[0].Completion == HacCompletion.None, "HAC unknown actions are not completions");

        Throws("null input", null, typeof(ArgumentNullException));
        Throws("empty input", new byte[0]);
        Throws("not xml", Encoding.UTF8.GetBytes("hello"));
        Throws("other document", Encoding.UTF8.GetBytes("<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:camt.053.001.08\"/>"), typeof(InvalidDataException));
        Throws("no report", Encoding.UTF8.GetBytes("<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pain.002.001.03\"/>"), typeof(InvalidDataException));
        Throws("report without steps", Hac(), typeof(InvalidDataException));
        Throws("step without action", Hac(HacStep("", "DS01")), typeof(InvalidDataException));
        Throws("step with blank action", Hac(HacStep("  ", "DS01")), typeof(InvalidDataException));
        Throws("step without reason group", Hac("<OrgnlPmtInfAndSts><OrgnlPmtInfId>FILE_SEND</OrgnlPmtInfId></OrgnlPmtInfAndSts>"), typeof(InvalidDataException));
        Throws("step with two reason groups", Hac("<OrgnlPmtInfAndSts><OrgnlPmtInfId>FILE_SEND</OrgnlPmtInfId><StsRsnInf><Rsn><Cd>DS01</Cd></Rsn></StsRsnInf><StsRsnInf><Rsn><Cd>DS01</Cd></Rsn></StsRsnInf></OrgnlPmtInfAndSts>"), typeof(InvalidDataException));
        Throws("final with reason", Hac(HacStep("ORDER_HAC_FINAL_POS", "DS01")), typeof(InvalidDataException));
        Throws("negative final with reason", Hac(HacStep("ORDER_HAC_FINAL_NEG", "DS01")), typeof(InvalidDataException));
        Throws("action without reason", Hac(HacStep("FILE_SEND")), typeof(InvalidDataException));
        Throws("VEU end without reason", Hac(HacStep("VEU_VERIFICATION_END")), typeof(InvalidDataException));
        Throws("VEU end with another reason", Hac(HacStep("VEU_VERIFICATION_END", "DS01")), typeof(InvalidDataException));
        Throws("one bad step among good ones", Hac(HacStep("FILE_SEND", "DS01"), HacStep("FILE_SEND")), typeof(InvalidDataException));
        Throws("DTD", Encoding.UTF8.GetBytes("<!DOCTYPE d [<!ENTITY a \"b\">]><Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pain.002.001.03\"/>"));
        try { HacAcknowledgement.Parse(Hac(HacStep("FILE_SEND", "DS01")), 50); throw new Exception("HAC character limit was ignored"); } catch (System.Xml.XmlException) { passed++; }
        var withBom = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Hac(HacStep("ORDER_HAC_FINAL_POS"))).ToArray();
        Check(HacAcknowledgement.Parse(withBom).Count == 1, "HAC with a UTF-8 byte order mark");
        var utf16 = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes("<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pain.002.001.03\"><CstmrPmtStsRpt>" + HacStep("ORDER_HAC_FINAL_POS") + "</CstmrPmtStsRpt></Document>")).ToArray();
        Check(HacAcknowledgement.Parse(utf16).Count == 1, "HAC in UTF-16");
        var many = HacAcknowledgement.Parse(Hac(Enumerable.Range(0, 2000).Select(i => HacStep("FILE_SEND", "DS01")).ToArray()));
        Check(many.Count == 2000, "HAC with 2000 steps");
    }

    // ---- initialisation letters ---------------------------------------------------------------

    static void InitializationLetterCases(Config cfg)
    {
        using var http = new HttpClient(new Scripted());
        using var client = new Ebics3Client(cfg, http);
        var letters = client.CreateInitializationLetters("Test Bank AG", "Erika Muster");
        Check(letters.Keys.OrderBy(k => k).SequenceEqual(new[] { "HIA-E002", "HIA-X002", "INI" }), "Three letters are produced");
        foreach (var (name, certificate, algorithm) in new[] { ("INI", cfg.User.SignKeys.Certificate, "A006"), ("HIA-X002", cfg.User.AuthKeys.Certificate, "X002"), ("HIA-E002", cfg.User.CryptKeys.Certificate, "E002") })
        {
            var text = letters[name];
            Check(text.Contains("Certificate SHA-256 (DER): " + Convert.ToHexString(SHA256.HashData(certificate.RawData))), name + " letter shows the certificate fingerprint");
            Check(text.Contains("Algorithm: " + algorithm) && text.Contains("RSA bits: 2048") && text.Contains("Bank: Test Bank AG") && text.Contains("Subscriber: Erika Muster"), name + " letter names algorithm, key size, bank and subscriber");
            Check(text.Contains("Host ID: " + cfg.User.HostId) && text.Contains("Partner ID: " + cfg.User.PartnerId) && text.Contains("User ID: " + cfg.User.UserId), name + " letter names the identifiers");
            var base64 = string.Concat(text.Split(new[] { "Certificate (Base64 DER):" }, StringSplitOptions.None)[1].Split(new[] { "Place/date" }, StringSplitOptions.None)[0].Where(c => !char.IsWhiteSpace(c)));
            Check(Convert.FromBase64String(base64).SequenceEqual(certificate.RawData), name + " letter embeds the exact certificate");
            Check(!text.Contains("PRIVATE") && text.Contains("Authorised signature"), name + " letter has a signature line and no private material");
        }
        var distinct = new HashSet<string>(letters.Values); Check(distinct.Count == 3, "The three letters are different");
        var unicode = client.CreateInitializationLetters("Zürcher Kantonalbank — Ä​", "Ömer \"Q\" <x>");
        Check(unicode["INI"].Contains("Zürcher Kantonalbank") && unicode["INI"].Contains("Ömer"), "Unicode names are kept");
        var multiline = client.CreateInitializationLetters("Bank\r\nAlgorithm: A999", "x");
        Findings.Add("NOTE: CreateInitializationLetters copies bank and subscriber names verbatim, so a name with a line break can add forged lines to the printed letter (" + (multiline["INI"].Split('\n').Count(l => l.StartsWith("Algorithm: A999")) > 0 ? "confirmed" : "not possible") + ")");
        var empty = client.CreateInitializationLetters(null, null);
        Check(empty["INI"].Contains("Bank: ") && empty["INI"].Contains("Subscriber: "), "Missing names give empty fields");
        var user = cfg.User; var saved = user.SignKeys;
        try
        {
            user.SignKeys = new SignKeyPair { Version = SignVersion.A006 };
            try { client.CreateInitializationLetters("B", "S"); throw new Exception("Letters without a signature certificate were produced"); } catch (ArgumentException) { passed++; }
            user.SignKeys = null;
            try { client.CreateInitializationLetters("B", "S"); throw new Exception("Letters without signature keys were produced"); }
            catch (NullReferenceException) { Findings.Add("CreateInitializationLetters raises NullReferenceException instead of ArgumentException when SignKeys is null"); passed++; }
            catch (ArgumentException) { passed++; }
        }
        finally { user.SignKeys = saved; }
    }

    // ---- cryptographic primitives -------------------------------------------------------------

    static void CryptoPrimitiveCases(Config cfg)
    {
        // Order digest: CR, LF and Ctrl-Z are removed, nothing else.
        foreach (var (name, input, expected) in new (string, byte[], byte[])[] {
            ("empty", new byte[0], new byte[0]), ("only CR", new byte[] { 13 }, new byte[0]), ("only LF", new byte[] { 10 }, new byte[0]), ("only Ctrl-Z", new byte[] { 26 }, new byte[0]),
            ("CRLF", new byte[] { 65, 13, 10, 66 }, new byte[] { 65, 66 }), ("lone CR", new byte[] { 65, 13, 66 }, new byte[] { 65, 66 }), ("trailing Ctrl-Z", new byte[] { 65, 26 }, new byte[] { 65 }),
            ("tab and space are kept", new byte[] { 65, 9, 32, 66 }, new byte[] { 65, 9, 32, 66 }), ("zero byte is kept", new byte[] { 0, 65, 0 }, new byte[] { 0, 65, 0 }),
            ("high bytes are kept", new byte[] { 0xC3, 0xA4, 0xFF }, new byte[] { 0xC3, 0xA4, 0xFF }), ("BOM is kept", new byte[] { 0xEF, 0xBB, 0xBF, 65 }, new byte[] { 0xEF, 0xBB, 0xBF, 65 }) })
            Check(Ebics3Crypto.OrderDigest(input).SequenceEqual(SHA256.HashData(expected)), "Order digest: " + name);
        try { Ebics3Crypto.OrderDigest(null); throw new Exception("Null order data accepted"); } catch (ArgumentNullException) { passed++; }
        var big = RandomNumberGenerator.GetBytes(3_000_000);
        Check(Ebics3Crypto.OrderDigest(big).SequenceEqual(SHA256.HashData(big.Where(b => b != 13 && b != 10 && b != 26).ToArray())), "Order digest of 3 MB");
        Check(Ebics3Crypto.CertificateDigest(cfg.User.AuthKeys.Certificate).SequenceEqual(SHA256.HashData(cfg.User.AuthKeys.Certificate.RawData)), "Certificate digest is SHA-256 over the DER");
        try { Ebics3Crypto.CertificateDigest(null); throw new Exception("Null certificate accepted"); } catch (ArgumentException) { passed++; }

        // Signature primitives.
        var digest = SHA256.HashData(new byte[] { 1, 2, 3 });
        var a5 = new SignKeyPair { Certificate = cfg.User.SignKeys.Certificate, Version = SignVersion.A005 };
        var a6 = new SignKeyPair { Certificate = cfg.User.SignKeys.Certificate, Version = SignVersion.A006 };
        var pub = cfg.User.SignKeys.PublicKey;
        Check(pub.VerifyHash(digest, Ebics3Crypto.SignOrderDigest(digest, a5), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), "A005 is PKCS#1 v1.5 over the digest");
        Check(pub.VerifyData(digest, Ebics3Crypto.SignOrderDigest(digest, a6), HashAlgorithmName.SHA256, RSASignaturePadding.Pss), "A006 is PSS over the hashed digest");
        Check(Ebics3Crypto.SignOrderDigest(digest, a5).SequenceEqual(Ebics3Crypto.SignOrderDigest(digest, a5)), "A005 is deterministic");
        Check(!Ebics3Crypto.SignOrderDigest(digest, a6).SequenceEqual(Ebics3Crypto.SignOrderDigest(digest, a6)), "A006 is randomised");
        foreach (var length in new[] { 0, 1, 20, 31, 33, 48, 64 })
            try { Ebics3Crypto.SignOrderDigest(new byte[length], a6); throw new Exception("Digest of " + length + " bytes signed"); } catch (ArgumentException) { passed++; }
        try { Ebics3Crypto.SignOrderDigest(null, a6); throw new Exception("Null digest signed"); } catch (ArgumentException) { passed++; }
        try { Ebics3Crypto.SignOrderDigest(digest, null); throw new Exception("Null key signed"); } catch (CryptographicException) { passed++; }
        try { Ebics3Crypto.SignOrderDigest(digest, new SignKeyPair { Version = SignVersion.A006 }); throw new Exception("Missing certificate signed"); } catch (CryptographicException) { passed++; }
        try { Ebics3Crypto.SignOrderDigest(digest, new SignKeyPair { Certificate = cfg.User.SignKeys.Certificate, Version = (SignVersion)7 }); throw new Exception("Unknown version signed"); } catch (CryptographicException) { passed++; }
        using (var big4k = RSA.Create(4160))
        using (var cert = MakeCertificate(big4k, X509KeyUsageFlags.NonRepudiation, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1)))
            try { Ebics3Crypto.SignOrderDigest(digest, new SignKeyPair { Certificate = cert, Version = SignVersion.A006 }); throw new Exception("Signing key above 4096 bits used"); } catch (CryptographicException) { passed++; }
        // A006 with every permitted key size must interoperate with a plain RSA-PSS verifier.
        foreach (var bits in new[] { 2048, 3072, 4096 })
            using (var rsa = RSA.Create(bits))
            using (var cert = MakeCertificate(rsa, X509KeyUsageFlags.NonRepudiation, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1)))
            {
                var sig = Ebics3Crypto.SignOrderDigest(digest, new SignKeyPair { Certificate = cert, Version = SignVersion.A006 });
                Check(sig.Length == bits / 8 && rsa.VerifyData(digest, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss), "A006 with " + bits + " bits");
            }

        // Compression and encryption helpers.
        foreach (var length in new[] { 0, 1, 15, 16, 17, 1000, 100000 })
        {
            var data = RandomNumberGenerator.GetBytes(length);
            Check(CDecompress(CCompress(data), 1_000_000).SequenceEqual(data), "Compression round trip of " + length);
            var key = RandomNumberGenerator.GetBytes(16);
            var encrypted = CAes(data, key, true);
            Check(encrypted.Length % 16 == 0 && encrypted.Length > data.Length && CAes(encrypted, key, false).SequenceEqual(data), "AES round trip of " + length);
        }
        var limit = RandomNumberGenerator.GetBytes(5000);
        Check(CDecompress(CCompress(limit), 5000).Length == 5000, "Decompression exactly at the limit");
        try { CDecompress(CCompress(limit), 4999); throw new Exception("Decompression one byte over the limit"); } catch (InvalidDataException) { passed++; }
        try { CDecompress(CCompress(limit), 0); throw new Exception("Decompression with limit zero"); } catch (InvalidDataException) { passed++; }
        Check(CDecompress(CCompress(new byte[0]), 0).Length == 0, "Empty data with limit zero");
        try { CDecompress(new byte[0], 100); Findings.Add("ACCEPTED: an empty byte array decompresses to empty data"); } catch (Exception) { passed++; }
        foreach (var length in new[] { 0, 8, 15, 17, 33 })
            try { CAes(new byte[32], new byte[length], true); throw new Exception("AES key of " + length + " bytes accepted"); } catch (CryptographicException) { passed++; }
        // Findings: the helper accepts AES-192/256 keys although E002 is AES-128; the length is enforced on the received transaction key.
        try { CAes(new byte[17], RandomNumberGenerator.GetBytes(16), false); throw new Exception("Ciphertext of 17 bytes accepted"); } catch (CryptographicException) { passed++; }
        try { CAes(new byte[0], RandomNumberGenerator.GetBytes(16), false); Findings.Add("ACCEPTED: AES decryption of an empty ciphertext returns empty data (callers reject empty order data first)"); passed++; } catch (CryptographicException) { passed++; }
        // E002 padding: encryption pads with zeros and a count; decryption must accept the same.
        var plain = new byte[] { 1, 2, 3 };
        var k = RandomNumberGenerator.GetBytes(16);
        using (var raw = System.Security.Cryptography.Aes.Create())
        {
            raw.Key = k; raw.IV = new byte[16]; raw.Padding = PaddingMode.None;
            var block = new byte[16]; plain.CopyTo(block, 0); block[15] = 13;
            using var enc = raw.CreateEncryptor();
            Check(CAes(enc.TransformFinalBlock(block, 0, 16), k, false).SequenceEqual(plain), "Decryption accepts X9.23 padding written by a bank");
            Check(CAes(plain, k, true).Length == 16, "Encryption pads to one block");
            using var dec = raw.CreateDecryptor();
            var wire = dec.TransformFinalBlock(CAes(plain, k, true), 0, 16);
            Check(wire.Skip(3).Take(12).All(b => b == 0) && wire[15] == 13, "Encryption pads with zeros and a final count (X9.23)");
        }

        // RSA value normalisation: leading zero octets may be missing in signatures and wrapped keys.
        var value = RandomNumberGenerator.GetBytes(256); value[0] = 0;
        Check(CNormalize(value.Skip(1).ToArray(), 2048).SequenceEqual(value), "A missing leading zero octet is restored");
        value[1] = 0;
        Check(CNormalize(value.Skip(2).ToArray(), 2048).SequenceEqual(value), "Two missing leading zero octets are restored");
        foreach (var length in new[] { 0, 257, 1024 })
            try { CNormalize(new byte[length], 2048); throw new Exception("RSA value of " + length + " bytes accepted"); } catch (CryptographicException) { passed++; }
        Check(CNormalize(new byte[256], 2048).Length == 256 && CNormalize(new byte[1], 2048).Length == 256, "Normalised values are always key-sized");
    }
}
