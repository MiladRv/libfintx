# ebics-java-client reference requests

`java-client-2.2.1-ini.xml`, `-hia.xml` and `-hpb.xml` are the INI, HIA and HPB requests that
[ebics-java-client](https://github.com/ebics-java/ebics-java-client) 2.2.1 (tag `2.2.1`, EBICS 3.0)
sends. They were captured without any bank: the client was pointed at a local HTTP server that
stores each request body and answers with HTTP 500. The files hold public data only (certificates
and signatures); the throwaway keys that produced them were not committed.

To regenerate:

```sh
git clone --depth 1 --branch 2.2.1 https://github.com/ebics-java/ebics-java-client
cd ebics-java-client && ./mvnw -B -DskipTests package
export EBICS_PASSWORD=changeit EBICS_USER_ID=USER1 EBICS_PARTNER_ID=PARTNER1 \
       EBICS_HOST_ID=HOST1 EBICS_BANK_URL=http://127.0.0.1:8090/ebics   # your capture server
./mvnw -q exec:java -Dexec.mainClass=org.kopi.ebics.client.ParameterizedEbicsClientLauncher -Dexec.args="--create --ini"
./mvnw -q exec:java -Dexec.mainClass=org.kopi.ebics.client.ParameterizedEbicsClientLauncher -Dexec.args="--hia"
./mvnw -q exec:java -Dexec.mainClass=org.kopi.ebics.client.ParameterizedEbicsClientLauncher -Dexec.args="--hpb"
```

The Java client is used as an external tool only; none of its code is copied into this repository.
The test (`JavaClientGoldenTests.cs`) compares structure, not bytes, because nonces, timestamps,
keys and signatures differ on every run.
