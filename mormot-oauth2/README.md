# mormot.ext.oauth2

Pure mORMot 2 OAuth 2.1: an authorization server, a resource server guard and a client, with no external dependency.

## Units
- `mormot.ext.oauth2`: shared building blocks. RFC 6749 errors and token responses, PKCE S256 (RFC 7636), redirect URI rules (exact, `/*` prefix, RFC 8252 any-port loopback), scopes, secure random tokens, well-known paths.
- `mormot.ext.oauth2.server`: authorization server and resource server.
  - Endpoints: RFC 8414 metadata, `authorize`, `token`, RFC 7009 `revoke`, RFC 7662 `introspect` (optional, for the confidential clients listed in `IntrospectionClients`, restricted to their resources by `OnIntrospectAudience`), RFC 7591 `register` (optional).
  - The code flow requires PKCE S256 and supports RFC 8707 `resource`. Every redirect carries RFC 9207 `iss`.
  - Refresh tokens rotate, and reusing one revokes the whole grant.
  - Access tokens are JWTs signed by any mORMot `TJwtAbstract`.
  - A thread-safe in-memory store is included; plug your own behind `IOAuth2Store`.
- `mormot.ext.oauth2.client`: provider-agnostic client.
  - RFC 8414 discovery, falling back to OpenID Connect discovery.
  - Code flow with PKCE, checking `state` and RFC 9207 `iss`.
  - Refresh, `client_credentials`, revocation, RFC 7662 introspection and RFC 7591 registration.
  - A thread-safe token holder that refreshes ahead of expiry.
  - An RFC 8252 loopback receiver for CLI and desktop apps.

## Server quick start
```pascal
uses
  mormot.core.base, mormot.net.server,
  mormot.ext.oauth2, mormot.ext.oauth2.server;

var
  settings: TOAuth2ServerSettings;
  oauth: TOAuth2Server;
  api: TOAuth2ResourceServer;
begin
  settings := OAuth2ServerSettings('https://auth.example.com');
  AddRawUtf8(settings.Resources, 'https://api.example.com');
  AddRawUtf8(settings.ScopesSupported, 'read');
  oauth := TOAuth2Server.Create(settings, OAuth2JwtHS256(MySigningSecret));
  oauth.AddClient('my-spa', '', oamNone, [ogtAuthorizationCode, ogtRefreshToken],
    ['https://app.example.com/callback'], ['read']);
  oauth.OnAuthorize := MyLoginAndConsent; // your login + consent page
  api := oauth.NewResourceServer('https://api.example.com', ['read']);
  oauth.OnGrantRevoked := api.GrantRevoked;
  // in the OnRequest of your THttpServer / THttpAsyncServer:
  //   result := oauth.Request(Ctxt);          // HTTP_NOTFOUND if not an OAuth route
  //   if api.VerifyRequest(Ctxt, ['read'], token) = oeNone then ... // protected route
end;
```
`MyLoginAndConsent` receives the validated pending request. It renders a page, then calls `ApproveAuthorization(Pending.Id, Subject, Scope)` or `DenyAuthorization(Pending.Id)`, and redirects the browser to the URL they return.

## Client quick start
```pascal
uses
  mormot.core.base,
  mormot.ext.oauth2, mormot.ext.oauth2.client;

var
  config: TOAuth2ClientConfig;
  client: TOAuth2Client;
  receiver: TOAuth2LoopbackReceiver;
  auth: TOAuth2Authorization;
  query: RawUtf8;
  token: TOAuth2TokenResponse;
begin
  config.Issuer := 'https://auth.example.com';
  config.ClientId := 'my-cli';
  config.Scope := 'read';
  receiver := TOAuth2LoopbackReceiver.Create('18090');
  client := TOAuth2Client.Create(config);
  try
    client.Discover;
    auth := client.BeginAuthorization('', receiver.RedirectUri);
    // open auth.Url in the browser, then:
    if receiver.WaitFor(5 * 60000, query) then
      token := client.CompleteAuthorization(auth, query);
  finally
    client.Free;
    receiver.Free;
  end;
end;
```

## Demos
- `demos/server/oauth2.server.demo [port]`: authorization server and a protected `/api/me` on `http://127.0.0.1:8080`. Dynamic registration is on for loopback clients, and there is one demo user (`demo` / `demo`). Demo only.
- `demos/client/oauth2.client.demo <issuer> [client_id [client_secret]] [-scope "a b"]`: discovery, dynamic registration when no `client_id` is given, the code flow through the loopback receiver on port 18090, then one refresh.

The two demos work together: start the server, then run `oauth2.client.demo http://127.0.0.1:8080`.

## Tests
`test/oauth2.tests.dpr` covers the core, client and server units. It also runs an end-to-end test of the client against the server over HTTP. Every test server listens on `127.0.0.1` only.

## Not included
DPoP, `private_key_jwt`, an ORM store and OpenID Connect `id_token`.

## Tested compilers (2026-12-20)
- Delphi 13.2 Florence (Win64)
- Free Pascal 3.2.3 (Win64) and 3.2.4 (Linux x86_64)
- mORMot 2 master `a28ce5515`
