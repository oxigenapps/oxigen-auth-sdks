# Oxigen Auth for Java

No third-party dependencies. Java 17 or later.

Maven:

```xml
<dependency>
  <groupId>ca.oxigen</groupId>
  <artifactId>oxigen-auth</artifactId>
  <version>0.1.0</version>
</dependency>
```

Gradle: `implementation("ca.oxigen:oxigen-auth:0.1.0")`

```java
import ca.oxigen.auth.Oxigen;

Oxigen oxigen = Oxigen.builder()
    .issuer("https://login.example.com")
    .clientId(System.getenv("AUTH_CLIENT_ID"))
    .clientSecret(System.getenv("AUTH_CLIENT_SECRET"))
    .audience("https://api.example.com")
    .build();
Map<String, Object> claims = oxigen.verifyAccessToken(token, null, List.of("orders:read"));
```

Sign-in (authorization code with PKCE), access token validation (RS256 and ES256), refresh, revocation, client credentials, logout URLs and the users management API. Full guide: the Oxigen developer documentation, chapter "Server SDKs".

Licensed under Apache-2.0.
