# EBICS H005 test coverage

What the executable harness (`libfintx.EBICS.Tests`) checks, what it does not, and which behaviours
it found that look like defects. "Complete" is only meaningful against a stated list, so the list is here.

Run: `dotnet build src/libfintx.EBICS.Tests -p:TargetFrameworks=net10.0 && dotnet src/libfintx.EBICS.Tests/bin/Debug/net10.0/libfintx.EBICS.Tests.dll`
(set `EBICS_TRACE=1` to print the exception each rejected case produced). The run ends with
`FINDING:` lines; they do not fail the run, they list known gaps.

## Layers

| Layer | Independent of our reading of the spec? | Where |
|---|---|---|
| Cross-implementation (ebics-java-client 2.2.1) | Yes | `JavaClientGoldenTests.cs`, `Fixtures/java-client-2.2.1-*.xml` |
| Independent signature fixtures (lxml/OpenSSL) | Yes | `Fixtures/generate_signature_fixture.py`, `Program.cs` |
| Scripted in-process bank (hostile and faulty answers) | No | `EdgeCaseTests.cs`, `AdministrationEdgeCaseTests.cs` |
| Schema validation of every message the client builds and receives | Official XSDs | enforced inside the client; exercised by all of the above |
| Live bank test platform | Yes | **not run** (no credentials, nothing here talks to a bank) |

## Covered

| Area | Cases |
|---|---|
| Construction | null config, H004 config, non-HTTPS / relative / empty / null address, use after dispose, caller-owned `HttpClient` stays usable |
| Configuration | missing user or any single key set (INI needs the signature key, HIA the authentication and encryption keys), invalid identifiers (empty, too long, spaces, markup), security medium values |
| Certificates | role vs key usage (all 12 combinations), expired, not yet valid, no key usage, 1024-bit, ECDSA, signature key above 4096 bits, factory certificates for every role and size |
| Response signature | wrong or missing key, missing / duplicated / emptied signature, every `SignedInfo` field changed (URI, canonicalisation, algorithms, transforms, digest, value), tampering with each signed element, removing `authenticate`, injecting authenticated elements, duplicated header |
| Download (BTD, HAC and other admin downloads) | success with 0 B, 1 B, 300 B, 200 kB; 1 to 50 segments; every segment and phase mismatch; malformed return codes; failure codes with no receipt; bad `NumSegments`; bad base64 framing; transaction key of wrong length, wrong padding, wrong recipient, wrong digest and version; corrupt ciphertext, bad zlib, `beforeReceipt` failures (negative receipt sent); size limits; refused receipt; wrong-phase and wrong-transaction receipts |
| Upload (BTU) | every payload size around the segment boundary for segment sizes 4, 64, 1024, 1 MiB; invalid `SegmentSize`; refusal at each phase; missing or changing order ID; acknowledgement for the wrong segment or transaction; signer rules (default, two signers, duplicate, null, other partner, blank) |
| Transport | HTTP 4xx/5xx/redirect, no content, connection failure, non-XML and empty bodies, wrong namespace, DTD / entity expansion, timeout, cancellation before and during a call, parallel calls are serialised, the client recovers after a failure, a cancelled waiter does not leak the gate |
| BTF request builders | missing service or data, blank names, date range rules, optional elements and attributes, signature flags, file name, schema pattern violations |
| HEV | versions, error code, request shape, wrong responses |
| HPB | pin length and mismatch, swapped pins, chain order, host mismatch, versions, missing parts, bad certificates (expired, not yet valid, wrong usage, 1024-bit), corrupt payload, request shape, nonce uniqueness and format, timestamp |
| H3K, key changes, SPR | request shape and signature, accepted and refused order names, missing keys, refusal, gate released after failure |
| VEU / EDS | invalid orders, digest length, HVT flags, accepted and refused administrative downloads |
| HAC reader | every action type, per-step identifiers, each structural rule, DTD, character limit, BOM, UTF-16, 2000 steps |
| Initialisation letters | contents, fingerprints, embedded certificate, unicode |
| Primitives | order digest normalisation, A005 and A006 for all key sizes, digest length checks, compression and decryption limits, E002 padding, RSA value normalisation |
| Existing | segmented transfer, receipts, persistence, TLS defaults, 3.0.2 revisions (see `Program.cs`, `RevisionTests.cs`) |

## Not covered

* A real bank, or a bank test platform. Nothing here shows the client interoperates with a specific bank.
* TLS handshakes with real certificates (only the handler configuration is inspected).
* `ebics-java-client` comparison beyond INI, HIA and HPB structure. Signatures and encrypted payloads differ per run, so BTD and BTU are checked against the specification text, not against Java.
* The H004 path (`EbicsClient` legacy commands), FinTS, and the key and certificate persistence helpers beyond what `Program.cs` already checks.
* RSA keys above 4096 bits for encryption and authentication (generation takes minutes).
* Runtime targets other than net10.0 (the library builds for net6.0 and net8.0 too).
* Bank-specific policy: required signature classes, order types a bank refuses, rate limits.

## Findings (behaviour the harness records but does not fail on)

1. An empty `HostID`, and a `HostID` ending in a line break, pass schema validation and are sent (INI, HEV).
2. `Ebics3Crypto.Verify` raises `NullReferenceException` or `FormatException` rather than `CryptographicException` when `DigestValue` or `SignatureValue` is missing or not base64. The response is still refused.
3. A truncated zlib stream is not detected: the download is acknowledged with a positive receipt and the payload is cut short.
4. The `Version` attribute of a response is not compared with `H005`.
5. `CreateInitializationLetters` copies the bank and subscriber names verbatim (a line break can add lines to a printed letter) and throws `NullReferenceException` when `SignKeys` is null.
6. Decrypting an empty ciphertext and decompressing an empty array return empty data (callers reject empty order data first).
