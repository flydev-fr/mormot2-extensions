# mormot.ext.oauth2

Pure mORMot 2 OAuth 2.1: an authorization server, a resource server guard and a client, with no external dependency. Two more units are for AI applications such as ChatGPT, Claude and MCP clients.

## Units
- `mormot.ext.oauth2`: shared building blocks. RFC 6749 errors and token responses, PKCE S256 (RFC 7636), redirect URI rules (exact, `/*` prefix, RFC 8252 any-port loopback), scopes, secure random tokens, well-known paths.
- `mormot.ext.oauth2.server`: authorization server and resource server.
  - Endpoints: RFC 8414 metadata, `authorize`, `token`, RFC 7009 `revoke`, RFC 7662 `introspect` (optional, for the confidential clients listed in `IntrospectionClients`, restricted to their resources by `OnIntrospectAudience`), RFC 7591 `register` (optional).
  - The code flow requires PKCE S256 and supports RFC 8707 `resource`. Every redirect carries RFC 9207 `iss`.
  - Refresh tokens rotate, and reusing one revokes the whole grant, even in parallel. A code replayed, even in parallel, revokes its grant too.
  - `DeleteClient` revokes all the grants of the client and drops its pending authorizations and unused codes.
  - Access tokens are RFC 9068 JWTs (`typ` `at+jwt`) signed by any mORMot `TJwtAbstract`. The resource server and introspection refuse any other `typ`, and require every RFC 9068 claim, `iat` and `jti` included.
  - A thread-safe in-memory store is included; plug your own behind `IOAuth2Store`.
  - `SubjectGrants` and `RevokeSubjectGrant` list and revoke the grants of one user, e.g. for a "connected applications" page.
  - Several servers, each with its own issuer, may share one store, with the same users and clients. Requests, codes and tokens are only valid on the server which issued them. `DeleteClient`, `SubjectGrants` and `RevokeSubjectGrant` apply to all of them.
- `mormot.ext.oauth2.client`: provider-agnostic client.
  - RFC 8414 discovery, falling back to OpenID Connect discovery.
  - Code flow with PKCE, checking `state` and RFC 9207 `iss`.
  - Refresh, `client_credentials`, revocation, RFC 7662 introspection and RFC 7591 registration.
  - A thread-safe token holder that refreshes ahead of expiry.
  - An RFC 8252 loopback receiver for CLI and desktop apps.
- `mormot.ext.oauth2.clients`: the clients of a server open to AI applications.
  - `OAuth2AiRedirectUris` returns the redirect URIs of ChatGPT, Claude, VS Code, Cursor and local tools.
  - `TOAuth2ClientDocuments` accepts a `client_id` which is the https URL of its own metadata ([Client ID Metadata Documents](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/)).
- `mormot.ext.oauth2.mcp`: checks the bearer tokens of the `TMcpServer` of [mormot2-ai](https://github.com/landrix/mormot2-ai). It is the only unit which needs this library.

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
Your consent page must HTML-escape `Pending.ClientName`, which the client chose, and should show `OAuth2RedirectHost(Pending.RedirectUri)` beside it, since another client may copy that name.

## Persistent store
`mormot.ext.oauth2.server.orm` keeps clients, grants and tokens across restarts. `TOAuth2OrmStore` implements `IOAuth2Store` over any `IRestOrm`: SQLite3, external SQL or MongoDB.
```pascal
uses
  mormot.db.raw.sqlite3.static, // or any other SQLite3 engine
  mormot.ext.oauth2.server, mormot.ext.oauth2.server.orm;

var
  store: IOAuth2Store;
...
  // its own TRestServerDB on a SQLite3 file
  store := TOAuth2OrmStore.CreateSqlite3('oauth2.db3');
  // or your own ORM, whose model includes OAuth2OrmClasses
  // store := TOAuth2OrmStore.Create(MyRestServer.Orm);
  oauth := TOAuth2Server.Create(settings, OAuth2JwtHS256(MySigningSecret), store);
```
- Only hashes of codes, refresh tokens and client secrets are stored.
- A code, a pending request or a refresh token is used once, even when several processes share the database. Each use inserts a claim row under a unique index, so exactly one caller wins.
- When several processes share an external SQL database, set `OnEngineAddComputeID` of its `TRestStorageExternal` instances, e.g. to a database sequence: by default, mORMot computes the new IDs in each process.
- A refresh token rotation runs in one transaction, and stores the new token before it marks the old one as used.

## AI applications and MCP
Without any registration, an MCP client identifies itself with the URL of a metadata document. The server fetches it, with a single line to enable it (`ClientResolver` below):
```pascal
uses
  mormot.ext.oauth2.server, mormot.ext.oauth2.clients, mormot.ext.oauth2.mcp;
...
  // for the clients which still register dynamically
  settings.DynamicRegistration := true;
  settings.RedirectAllowlist := OAuth2AiRedirectUris;
  oauth := TOAuth2Server.Create(settings, OAuth2JwtHS256(MySigningSecret), store);
  // [] for any public host, or only some of them
  oauth.ClientResolver := TOAuth2ClientDocuments.Create(
    ['claude.ai', 'chatgpt.com', 'vscode.dev']);
  // protect the TMcpServer, before it starts
  api := oauth.NewResourceServer('https://example.com/mcp', ['tools']);
  oauth.OnGrantRevoked := api.GrantRevoked;
  TOAuth2McpVerifier.Create(api).Protect(mcp, ['tools']);
```
- A document is only fetched by the `authorize` endpoint, over HTTPS, from public addresses, without following any redirection. Its size, its total time and the number of fetches are limited. On Linux, this needs OpenSSL.
- A document is cached as its `Cache-Control` tells, between 5 minutes and one day. When it is unavailable, the stored copy is used for 7 days (`ClientDocumentStaleSeconds`).
- A client with a document is stored like a dynamically registered one, and purged when it is unused for `DynamicClientIdleSeconds`.
- An invalid document stops new authorizations and keeps the existing grants. A document whose `client_id` is no longer its URL revokes them.
- `Pending.ClientIsDocument` tells your consent page that `Pending.ClientId` is such a URL: show its host. When `RedirectAllowlist` is set, it also applies to documents.
- Behind a reverse proxy, let the HTTP server know the actual remote IP, since the fetches are limited per IP.
- When the authorization server runs in another process, use `TOAuth2McpVerifier.CreateIntrospection`. A revocation is then seen after `aCacheSeconds` (10 by default). If the server can't be asked, the request is refused.
- `TOAuth2McpVerifier.OnVerified` is called for each request, to check the user and set its name and roles.
- The redirect URIs belong to their vendors, which may change them.

## Upgrade from the first version
- `IOAuth2Store` has two new methods, `SaveDocument` and `SubjectGrants`, to add to your own store.
- The missing columns of `TOAuth2OrmStore` are created in an existing database. Its clients are kept, but its refresh tokens have no issuer and are refused: users authorize the application once more.
- `client_id` may now have 512 characters. An existing external SQL database keeps its 256 wide columns: widen the `ClientId` columns of its tables by hand. SQLite3 needs nothing.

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
- `demos/gmail/oauth2.gmail.demo <client_secret.json> [count | -logout]`: a connector to the Gmail API. It signs in with Google, keeps the refresh token encrypted for the next runs, and lists the last messages of the inbox. `-logout` revokes the token.

The first two demos work together: start the server, then run `oauth2.client.demo http://127.0.0.1:8080`.

To run the Gmail demo:
1. In the [Google Cloud console](https://console.cloud.google.com/), create a project and enable the Gmail API.
2. In "Google Auth platform", fill in the branding, then add your address to the test users.
3. In "Clients", create a client of type "Desktop app" and download its JSON file. Keep this file out of your repository.
4. Run `oauth2.gmail.demo <that file>`, and open the displayed URL in your browser.

While an external application is in "Testing", Google expires its refresh tokens after 7 days: the demo then asks to sign in again. A published application needs a verification by Google for the Gmail scopes.

`TGmailConnector`, in this demo, is a base for another provider: change the settings, the scope and the API calls. On Linux, add `mormot.lib.openssl11` to the `uses` of your program, for the TLS connections.

## Tests
`test/oauth2.tests.dpr` covers the core, client and server units. It also runs an end-to-end test of the client against the server over HTTP. `test/oauth2.mcp.tests.dpr` covers the MCP unit: add the `src` folder of mormot2-ai to its search path. Every test server listens on `127.0.0.1` only.

## Not included
DPoP, `private_key_jwt` (also for the clients with a metadata document) and OpenID Connect `id_token`.

## Tested compilers (2026-12-26)
- Delphi 13.2 Florence (Win32, Win64)
- Free Pascal 3.2.3 (Win64) and 3.2.4 (Linux x86_64)
- mORMot 2 master `a28ce5515`, mormot2-ai `0b0eab0`
