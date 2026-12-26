unit test.oauth2.server;

// - tests of mormot.ext.oauth2.server

{$I mormot.defines.inc}

interface

uses
  sysutils,
  mormot.core.base,
  mormot.core.os,
  mormot.core.unicode,
  mormot.core.text,
  mormot.core.buffers,
  mormot.core.json,
  mormot.core.variants,
  mormot.core.test,
  mormot.crypt.jwt,
  mormot.net.http,
  mormot.net.server,
  mormot.net.client,
  mormot.ext.oauth2,
  mormot.ext.oauth2.server;

const
  /// basic-app:basic-secret
  BASIC_APP = 'Authorization: Basic YmFzaWMtYXBwOmJhc2ljLXNlY3JldA==';

type
  TTestOAuth2Server = class(TSynTestCase)
  protected
    fServer: TOAuth2Server;
    fResource: TOAuth2ResourceServer;
    fNow: TUnixTime;
    fPending: TOAuth2PendingAuthorization;
    function Clock: TUnixTime;
    procedure OnAuthorize(Sender: TOAuth2Server;
      const Pending: TOAuth2PendingAuthorization;
      const Request: TOAuth2ServerRequest;
      var Response: TOAuth2ServerResponse);
    function OnHttp(Ctxt: THttpServerRequestAbstract): cardinal;
    procedure NewServer(aGrace: integer = 0; aDynamic: boolean = true;
      aAccessSeconds: integer = 3600; aIntrospection: boolean = true);
    function Call(const Method, Url: RawUtf8; const Body: RawUtf8 = '';
      const ContentType: RawUtf8 = '';
      const Headers: RawUtf8 = ''): TOAuth2ServerResponse;
    function PostForm(const Url, Form: RawUtf8;
      const Headers: RawUtf8 = ''): TOAuth2ServerResponse;
    function Authorize(const ClientId, Redirect, Verifier: RawUtf8;
      const Extra: RawUtf8 = ''): TOAuth2ServerResponse;
    function NewCode(const ClientId, Redirect, Verifier: RawUtf8;
      const Scope: RawUtf8 = ''): RawUtf8;
    function Exchange(const ClientId, Code, Redirect, Verifier: RawUtf8;
      out Token: TOAuth2TokenResponse; const Headers: RawUtf8 = '';
      const Extra: RawUtf8 = ''): integer;
    function NewTokens(const ClientId: RawUtf8;
      out Token: TOAuth2TokenResponse; const Scope: RawUtf8 = '';
      const Headers: RawUtf8 = ''): boolean;
    function Refresh(const ClientId, RefreshToken: RawUtf8;
      out Token: TOAuth2TokenResponse; const Headers: RawUtf8 = '';
      const Extra: RawUtf8 = ''): integer;
    function Bearer(const AccessToken: RawUtf8;
      const Scopes: array of RawUtf8): TOAuth2Error;
    function Introspect(const Token: RawUtf8; const Hint: RawUtf8 = '';
      const Headers: RawUtf8 = BASIC_APP;
      const Extra: RawUtf8 = ''): TOAuth2ServerResponse;
    function Active(const Token: RawUtf8; const Hint: RawUtf8 = '';
      const Headers: RawUtf8 = BASIC_APP; const Extra: RawUtf8 = ''): boolean;
    function IntrospectAudience(const CallerId, Audience: RawUtf8): boolean;
  public
    destructor Destroy; override;
  published
    procedure Metadata;
    procedure AuthorizeValidation;
    procedure ApproveAndDeny;
    procedure CodeExchange;
    procedure RefreshRotation;
    procedure ClientAuthentication;
    procedure ClientCredentials;
    procedure Revocation;
    procedure Introspection;
    procedure DynamicRegistration;
    procedure BearerVerification;
    procedure PurgeExpired;
    procedure HttpRoundTrip;
  end;

implementation

const
  ISSUER = 'https://as.example.com';
  MCP = 'https://api.example.com/mcp';
  OTHER = 'https://other.example.com';
  APP_CB = 'https://app.example.com/cb';
  LOOP_CB = 'http://localhost/callback';
  VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  FORM_TYPE = 'application/x-www-form-urlencoded';

function QueryParam(const Url, Name: RawUtf8): RawUtf8;
begin
  result := OAuth2FormValue(copy(Url, PosExChar('?', Url) + 1, maxInt), Name);
end;

function Location(const Response: TOAuth2ServerResponse): RawUtf8;
begin
  result := '';
  FindNameValue(Response.Headers, 'LOCATION:', result);
end;

function JsonU(const Json, Name: RawUtf8): RawUtf8;
var
  v: variant;
begin
  v := _JsonFast(Json);
  result := _Safe(v)^.U[Name];
end;


{ TTestOAuth2Server }

destructor TTestOAuth2Server.Destroy;
begin
  fResource.Free;
  fServer.Free;
  inherited Destroy;
end;

function TTestOAuth2Server.Clock: TUnixTime;
begin
  result := fNow;
end;

procedure TTestOAuth2Server.OnAuthorize(Sender: TOAuth2Server;
  const Pending: TOAuth2PendingAuthorization;
  const Request: TOAuth2ServerRequest; var Response: TOAuth2ServerResponse);
begin
  fPending := Pending;
  Response.Status := HTTP_SUCCESS;
  Response.ContentType := 'text/html';
  Response.Body := 'login page';
end;

function TTestOAuth2Server.OnHttp(Ctxt: THttpServerRequestAbstract): cardinal;
var
  token: TOAuth2AccessToken;
begin
  result := fServer.Request(Ctxt);
  if result <> HTTP_NOTFOUND then
    exit;
  result := fResource.Request(Ctxt);
  if (result <> HTTP_NOTFOUND) or
     (Ctxt.Url <> '/api/me') then
    exit;
  result := fResource.VerifyRequest(Ctxt, ['read'], token);
  if result <> HTTP_SUCCESS then
    exit;
  Ctxt.OutContent := JsonEncode(['sub', token.Subject,
    'client_id', token.ClientId]);
  Ctxt.OutContentType := JSON_CONTENT_TYPE;
end;

procedure TTestOAuth2Server.NewServer(aGrace: integer; aDynamic: boolean;
  aAccessSeconds: integer; aIntrospection: boolean);
var
  s: TOAuth2ServerSettings;
begin
  FreeAndNil(fResource);
  FreeAndNil(fServer);
  fNow := UnixTimeUtc;
  s := OAuth2ServerSettings(ISSUER + '/');
  s.Resources := TRawUtf8DynArrayFrom([MCP, OTHER]);
  s.ScopesSupported := TRawUtf8DynArrayFrom(['read', 'write', 'admin']);
  s.DefaultScopes := TRawUtf8DynArrayFrom(['read']);
  s.DynamicRegistration := aDynamic;
  s.RedirectAllowlist := TRawUtf8DynArrayFrom([LOOP_CB,
    'https://chat.example.com/oauth/*']);
  s.ClientCredentials := true;
  s.RefreshReuseGraceSeconds := aGrace;
  s.AccessTokenSeconds := aAccessSeconds;
  if aAccessSeconds > 3600 then
    s.RefreshTokenSeconds := 3600;
  if aIntrospection then
    s.IntrospectionClients := TRawUtf8DynArrayFrom(['basic-app', 'public-app',
      'post-app']);
  fServer := TOAuth2Server.Create(s,
    OAuth2JwtHS256('a test secret of at least 32 bytes long'));
  fServer.Clock := Clock;
  fServer.OnAuthorize := OnAuthorize;
  fServer.AddClient('public-app', '', oamNone,
    [ogtAuthorizationCode, ogtRefreshToken], [LOOP_CB, APP_CB], [],
    'Public App');
  fServer.AddClient('basic-app', 'basic-secret', oamSecretBasic,
    [ogtAuthorizationCode, ogtRefreshToken, ogtClientCredentials], [APP_CB],
    ['read', 'write'], 'Basic App');
  fServer.AddClient('post-app', 'post-secret', oamSecretPost,
    [ogtAuthorizationCode], [APP_CB], [], 'Post App');
  fResource := fServer.NewResourceServer(MCP, ['read', 'write']);
  fServer.OnGrantRevoked := fResource.GrantRevoked;
end;

function TTestOAuth2Server.Call(const Method, Url, Body, ContentType,
  Headers: RawUtf8): TOAuth2ServerResponse;
begin
  Check(fServer.Process(OAuth2ServerRequest(Method, Url, Body, ContentType,
    Headers), result), Utf8ToString(Url));
end;

function TTestOAuth2Server.PostForm(const Url, Form: RawUtf8;
  const Headers: RawUtf8): TOAuth2ServerResponse;
begin
  result := Call('POST', Url, Form, FORM_TYPE, Headers);
end;

function TTestOAuth2Server.Authorize(const ClientId, Redirect,
  Verifier, Extra: RawUtf8): TOAuth2ServerResponse;
begin
  fPending.Id := '';
  result := Call('GET', '/oauth/authorize?' + OAuth2Form(['response_type',
    'code', 'client_id', ClientId, 'redirect_uri', Redirect, 'code_challenge',
    OAuth2PkceChallenge(Verifier), 'code_challenge_method', 'S256', 'state',
    'xyz']) + Extra);
end;

function TTestOAuth2Server.NewCode(const ClientId, Redirect, Verifier,
  Scope: RawUtf8): RawUtf8;
var
  r: TOAuth2ServerResponse;
  url: RawUtf8;
begin
  result := '';
  if Scope = '' then
    r := Authorize(ClientId, Redirect, Verifier)
  else
    r := Authorize(ClientId, Redirect, Verifier, '&scope=' + UrlEncode(Scope));
  if not CheckEqual(r.Status, HTTP_SUCCESS, 'authorize') then
    exit;
  url := fServer.ApproveAuthorization(fPending.Id, 'alice',
    OAuth2ScopeJoin(fPending.Scopes));
  Check(url <> '', 'approve');
  result := QueryParam(url, 'code');
end;

function TTestOAuth2Server.Exchange(const ClientId, Code, Redirect,
  Verifier: RawUtf8; out Token: TOAuth2TokenResponse;
  const Headers, Extra: RawUtf8): integer;
var
  r: TOAuth2ServerResponse;
  desc: RawUtf8;
begin
  r := PostForm('/oauth/token', OAuth2Form(['grant_type', 'authorization_code',
    'client_id', ClientId, 'code', Code, 'redirect_uri', Redirect,
    'code_verifier', Verifier]) + Extra, Headers);
  result := r.Status;
  if result = HTTP_SUCCESS then
  begin
    Check(OAuth2ParseTokenJson(r.Body, Token, desc) = oeNone);
    Check(PosEx('Cache-Control: no-store', r.Headers) > 0);
  end
  else
    Token.AccessToken := JsonU(r.Body, 'error');
end;

function TTestOAuth2Server.NewTokens(const ClientId: RawUtf8;
  out Token: TOAuth2TokenResponse; const Scope, Headers: RawUtf8): boolean;
var
  code: RawUtf8;
begin
  code := NewCode(ClientId, APP_CB, VERIFIER, Scope);
  result := CheckEqual(Exchange(ClientId, code, APP_CB, VERIFIER, Token,
    Headers), HTTP_SUCCESS, 'exchange');
end;

function TTestOAuth2Server.Refresh(const ClientId, RefreshToken: RawUtf8;
  out Token: TOAuth2TokenResponse; const Headers, Extra: RawUtf8): integer;
var
  r: TOAuth2ServerResponse;
  desc: RawUtf8;
begin
  r := PostForm('/oauth/token', OAuth2Form(['grant_type', 'refresh_token',
    'client_id', ClientId, 'refresh_token', RefreshToken]) + Extra, Headers);
  result := r.Status;
  if result = HTTP_SUCCESS then
    Check(OAuth2ParseTokenJson(r.Body, Token, desc) = oeNone)
  else
    Token.AccessToken := JsonU(r.Body, 'error');
end;

function TTestOAuth2Server.Bearer(const AccessToken: RawUtf8;
  const Scopes: array of RawUtf8): TOAuth2Error;
var
  t: TOAuth2AccessToken;
begin
  result := fResource.Verify('Bearer ' + AccessToken, Scopes, t);
end;

function TTestOAuth2Server.Introspect(const Token, Hint, Headers,
  Extra: RawUtf8): TOAuth2ServerResponse;
begin
  result := PostForm('/oauth/introspect', OAuth2Form(['token', Token,
    'token_type_hint', Hint]) + Extra, Headers);
end;

function TTestOAuth2Server.Active(const Token, Hint, Headers,
  Extra: RawUtf8): boolean;
var
  r: TOAuth2ServerResponse;
begin
  r := Introspect(Token, Hint, Headers, Extra);
  CheckEqual(r.Status, HTTP_SUCCESS);
  Check(PosEx('Cache-Control: no-store', r.Headers) > 0, 'no-store');
  result := r.Body <> '{"active":false}';
  if result then
    Check(IdemPChar(pointer(r.Body), '{"ACTIVE":TRUE'), 'active');
end;

function TTestOAuth2Server.IntrospectAudience(const CallerId,
  Audience: RawUtf8): boolean;
begin
  // basic-app serves MCP only, the other introspection clients see all
  result := (CallerId <> 'basic-app') or
            (Audience = MCP);
end;

procedure TTestOAuth2Server.Metadata;
var
  s: TOAuth2ServerSettings;
  srv: TOAuth2Server;
  r: TOAuth2ServerResponse;
  v: variant;
  doc: PDocVariantData;
begin
  NewServer;
  CheckEqual(fServer.Issuer, ISSUER);
  r := Call('GET', OAUTH2_WELL_KNOWN_AS);
  CheckEqual(r.Status, HTTP_SUCCESS);
  v := _JsonFast(r.Body);
  doc := _Safe(v);
  CheckEqual(doc^.U['issuer'], ISSUER);
  CheckEqual(doc^.U['authorization_endpoint'], ISSUER + '/oauth/authorize');
  CheckEqual(doc^.U['token_endpoint'], ISSUER + '/oauth/token');
  CheckEqual(doc^.U['revocation_endpoint'], ISSUER + '/oauth/revoke');
  CheckEqual(doc^.U['registration_endpoint'], ISSUER + '/oauth/register');
  CheckEqual(doc^.A['code_challenge_methods_supported']^.ToJson, '["S256"]');
  CheckEqual(doc^.A['response_types_supported']^.ToJson, '["code"]');
  CheckEqual(doc^.A['grant_types_supported']^.ToJson,
    '["authorization_code","refresh_token","client_credentials"]');
  CheckEqual(doc^.A['scopes_supported']^.ToJson, '["read","write","admin"]');
  Check(doc^.B['authorization_response_iss_parameter_supported']);
  // RFC 8414 3.1 path-inserted form of the /mcp resource
  r := Call('GET', OAUTH2_WELL_KNOWN_AS + '/mcp');
  CheckEqual(r.Status, HTTP_SUCCESS);
  CheckEqual(r.Body, fServer.Metadata);
  r := Call('POST', OAUTH2_WELL_KNOWN_AS, '{}', JSON_CONTENT_TYPE);
  CheckEqual(r.Status, HTTP_NOTALLOWED);
  Check(not fServer.Process(OAuth2ServerRequest('GET', '/nope'), r));
  Check(not fServer.Process(OAuth2ServerRequest('GET',
    OAUTH2_WELL_KNOWN_OPENID), r), 'no OpenID provider');
  // RFC 9728 protected resource metadata
  CheckEqual(fResource.MetadataPath, OAUTH2_WELL_KNOWN_RESOURCE + '/mcp');
  CheckEqual(fResource.MetadataUrl,
    'https://api.example.com' + OAUTH2_WELL_KNOWN_RESOURCE + '/mcp');
  CheckEqual(fResource.Metadata, '{"resource":"' + MCP + '",' +
    '"authorization_servers":["' + ISSUER + '"],' +
    '"scopes_supported":["read","write"],"bearer_methods_supported":["header"]}');
  // no registration_endpoint when disabled
  NewServer(0, false);
  Check(PosEx('registration_endpoint', fServer.Metadata) = 0);
  // the server keeps its own copy of the settings arrays
  s := fServer.Settings;
  s.ScopesSupported[0] := 'changed';
  CheckEqual(fServer.Settings.ScopesSupported[0], 'read');
  s := OAuth2ServerSettings(ISSUER);
  s.ScopesSupported := TRawUtf8DynArrayFrom(['read']);
  srv := TOAuth2Server.Create(s, OAuth2JwtHS256);
  try
    s.ScopesSupported[0] := 'changed';
    CheckEqual(srv.Settings.ScopesSupported[0], 'read');
  finally
    srv.Free;
  end;
end;

procedure TTestOAuth2Server.AuthorizeValidation;
var
  r: TOAuth2ServerResponse;
  loc: RawUtf8;
begin
  NewServer;
  // never redirected: unknown client, duplicated client_id, bad redirect URI
  r := Authorize('unknown', APP_CB, VERIFIER);
  CheckEqual(r.Status, HTTP_BADREQUEST);
  CheckEqual(Location(r), '');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_request');
  r := Authorize('public-app', APP_CB, VERIFIER, '&client_id=public-app');
  CheckEqual(r.Status, HTTP_BADREQUEST);
  r := Authorize('public-app', 'https://evil.example.com/cb', VERIFIER);
  CheckEqual(r.Status, HTTP_BADREQUEST);
  CheckEqual(Location(r), '');
  r := Authorize('public-app', APP_CB + 'x', VERIFIER);
  CheckEqual(r.Status, HTTP_BADREQUEST);
  r := Authorize('public-app', '', VERIFIER);
  CheckEqual(r.Status, HTTP_BADREQUEST);
  r := Authorize('public-app', 'http://127.0.0.1:51234/callback', VERIFIER);
  CheckEqual(r.Status, HTTP_BADREQUEST, 'another loopback host');
  r := Authorize('post-app', LOOP_CB, VERIFIER);
  CheckEqual(r.Status, HTTP_BADREQUEST, 'not registered for this client');
  // RFC 8252 7.3: any port of a loopback redirect URI registered without port
  r := Authorize('public-app', 'http://localhost:51234/callback', VERIFIER);
  CheckEqual(r.Status, HTTP_SUCCESS);
  CheckEqual(r.Body, 'login page');
  CheckEqual(fPending.RedirectUri, 'http://localhost:51234/callback');
  CheckEqual(fPending.State, 'xyz');
  CheckEqual(fPending.ClientName, 'Public App');
  CheckEqual(fPending.Resource, MCP, 'default resource');
  CheckEqual(OAuth2ScopeJoin(fPending.Scopes), 'read', 'default scopes');
  CheckEqual(fPending.CodeChallenge, OAuth2PkceChallenge(VERIFIER));
  Check(length(fPending.Id) >= 43);
  // redirected errors, with state and RFC 9207 iss
  r := Call('GET', '/oauth/authorize?' + OAuth2Form(['response_type', 'code',
    'client_id', 'public-app', 'redirect_uri', APP_CB, 'state', 'xyz']));
  CheckEqual(r.Status, HTTP_FOUND);
  loc := Location(r);
  Check(IdemPChar(pointer(loc), 'HTTPS://APP.EXAMPLE.COM/CB?'));
  CheckEqual(QueryParam(loc, 'error'), 'invalid_request', 'no PKCE');
  CheckEqual(QueryParam(loc, 'state'), 'xyz');
  CheckEqual(QueryParam(loc, 'iss'), ISSUER);
  Check(PosEx('Cache-Control: no-store', r.Headers) > 0);
  r := Call('GET', '/oauth/authorize?' + OAuth2Form(['response_type', 'code',
    'client_id', 'public-app', 'redirect_uri', APP_CB, 'code_challenge',
    VERIFIER, 'code_challenge_method', 'plain']));
  CheckEqual(QueryParam(Location(r), 'error'), 'invalid_request', 'plain');
  CheckEqual(QueryParam(Location(r), 'state'), '');
  r := Authorize('public-app', APP_CB, VERIFIER, '&state=again');
  CheckEqual(QueryParam(Location(r), 'error'), 'invalid_request', 'dup state');
  r := Authorize('public-app', APP_CB, VERIFIER, '&code_challenge=x');
  CheckEqual(QueryParam(Location(r), 'error'), 'invalid_request', 'dup pkce');
  r := Authorize('public-app', APP_CB, VERIFIER, '&resource=' +
    UrlEncode('https://evil.example.com'));
  CheckEqual(QueryParam(Location(r), 'error'), 'invalid_target');
  r := Authorize('public-app', APP_CB, VERIFIER, '&resource=' +
    UrlEncode(MCP) + '&resource=' + UrlEncode(OTHER));
  CheckEqual(QueryParam(Location(r), 'error'), 'invalid_target', 'two');
  r := Authorize('public-app', APP_CB, VERIFIER, '&resource=' +
    UrlEncode(OTHER));
  CheckEqual(r.Status, HTTP_SUCCESS);
  CheckEqual(fPending.Resource, OTHER);
  r := Authorize('public-app', APP_CB, VERIFIER, '&scope=delete');
  CheckEqual(QueryParam(Location(r), 'error'), 'invalid_scope');
  r := Authorize('basic-app', APP_CB, VERIFIER, '&scope=read+admin');
  CheckEqual(QueryParam(Location(r), 'error'), 'invalid_scope', 'client');
  r := Authorize('public-app', APP_CB, VERIFIER, '&scope=read+write');
  CheckEqual(r.Status, HTTP_SUCCESS);
  CheckEqual(OAuth2ScopeJoin(fPending.Scopes), 'read write');
  r := Call('GET', '/oauth/authorize?' + OAuth2Form(['response_type', 'token',
    'client_id', 'public-app', 'redirect_uri', APP_CB]));
  CheckEqual(QueryParam(Location(r), 'error'), 'unsupported_response_type');
  // POST form, other methods
  r := Call('POST', '/oauth/authorize', OAuth2Form(['response_type', 'code',
    'client_id', 'post-app', 'redirect_uri', APP_CB, 'code_challenge',
    OAuth2PkceChallenge(VERIFIER), 'code_challenge_method', 'S256']), FORM_TYPE);
  CheckEqual(r.Status, HTTP_SUCCESS);
  CheckEqual(fPending.ClientId, 'post-app');
  r := Call('PUT', '/oauth/authorize');
  CheckEqual(r.Status, HTTP_NOTALLOWED);
  // no OnAuthorize: an error for the client
  fServer.OnAuthorize := nil;
  r := Authorize('public-app', APP_CB, VERIFIER);
  CheckEqual(QueryParam(Location(r), 'error'), 'server_error');
end;

procedure TTestOAuth2Server.ApproveAndDeny;
var
  r: TOAuth2ServerResponse;
  p: TOAuth2PendingAuthorization;
  id, url: RawUtf8;
begin
  NewServer;
  r := Authorize('public-app', APP_CB, VERIFIER, '&scope=read+write');
  CheckEqual(r.Status, HTTP_SUCCESS);
  id := fPending.Id;
  Check(fServer.GetPendingAuthorization(id, p));
  CheckEqual(p.ClientId, 'public-app');
  CheckEqual(fServer.ApproveAuthorization(id, 'alice', 'admin'), '',
    'not requested');
  CheckEqual(fServer.ApproveAuthorization(id, 'alice', ''), '', 'no scope');
  CheckEqual(fServer.ApproveAuthorization(id, '', 'read'), '', 'no subject');
  CheckEqual(fServer.ApproveAuthorization('nope', 'alice', 'read'), '');
  url := fServer.ApproveAuthorization(id, 'alice', 'read');
  Check(IdemPChar(pointer(url), 'HTTPS://APP.EXAMPLE.COM/CB?CODE='));
  Check(length(QueryParam(url, 'code')) >= 43);
  CheckEqual(QueryParam(url, 'state'), 'xyz');
  CheckEqual(QueryParam(url, 'iss'), ISSUER);
  CheckEqual(fServer.ApproveAuthorization(id, 'alice', 'read'), '', 'once');
  Check(not fServer.GetPendingAuthorization(id, p));
  CheckEqual(fServer.DenyAuthorization(id), '', 'already answered');
  // deny
  Authorize('public-app', APP_CB, VERIFIER);
  id := fPending.Id;
  url := fServer.DenyAuthorization(id);
  CheckEqual(QueryParam(url, 'error'), 'access_denied');
  CheckEqual(QueryParam(url, 'state'), 'xyz');
  CheckEqual(QueryParam(url, 'iss'), ISSUER);
  CheckEqual(fServer.DenyAuthorization(id), '');
  CheckEqual(fServer.ApproveAuthorization(id, 'alice', 'read'), '');
  // expired
  Authorize('public-app', APP_CB, VERIFIER);
  inc(fNow, 601);
  Check(not fServer.GetPendingAuthorization(fPending.Id, p));
  CheckEqual(fServer.ApproveAuthorization(fPending.Id, 'alice', 'read'), '');
end;

procedure TTestOAuth2Server.CodeExchange;
var
  code, loopcb: RawUtf8;
  t, t2: TOAuth2TokenResponse;
  access: TOAuth2AccessToken;
  r: TOAuth2ServerResponse;
begin
  NewServer;
  code := NewCode('public-app', APP_CB, VERIFIER);
  CheckEqual(Exchange('public-app', code, APP_CB, OAuth2PkceVerifier, t),
    HTTP_BADREQUEST, 'wrong verifier');
  CheckEqual(t.AccessToken, 'invalid_grant');
  CheckEqual(Exchange('public-app', code, APP_CB, 'short', t),
    HTTP_BADREQUEST, 'invalid verifier');
  CheckEqual(Exchange('public-app', code, LOOP_CB, VERIFIER, t),
    HTTP_BADREQUEST, 'other redirect uri');
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t, '',
    '&resource=' + UrlEncode(OTHER)), HTTP_BADREQUEST, 'other resource');
  CheckEqual(t.AccessToken, 'invalid_target');
  CheckEqual(Exchange('public-app', code, APP_CB, '', t),
    HTTP_BADREQUEST, 'no verifier');
  CheckEqual(t.AccessToken, 'invalid_request');
  // success: the code was not burnt by the failed attempts
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t, '',
    '&resource=' + UrlEncode(MCP)), HTTP_SUCCESS);
  CheckEqual(t.TokenType, 'Bearer');
  CheckEqual(t.ExpiresIn, 3600);
  CheckEqual(t.Scope, 'read');
  Check(t.RefreshToken <> '');
  CheckEqual(ord(fResource.Verify('Bearer ' + t.AccessToken, ['read'],
    access)), ord(oeNone));
  CheckEqual(access.Issuer, ISSUER);
  CheckEqual(access.Subject, 'alice');
  CheckEqual(access.ClientId, 'public-app');
  CheckEqual(access.Audience, MCP);
  Check(access.GrantId <> '');
  Check(access.Jti <> '');
  CheckEqual(access.ExpiresAt - access.IssuedAt, 3600);
  Check(fServer.GrantActive(access.GrantId));
  // a replayed code revokes what it gave
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t2),
    HTTP_BADREQUEST, 'replay');
  CheckEqual(t2.AccessToken, 'invalid_grant');
  Check(not fServer.GrantActive(access.GrantId));
  CheckEqual(ord(Bearer(t.AccessToken, [])), ord(oeInvalidToken));
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_BADREQUEST);
  // a code is bound to its client
  code := NewCode('post-app', APP_CB, VERIFIER);
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t),
    HTTP_BADREQUEST, 'other client');
  CheckEqual(Exchange('post-app', code, APP_CB, VERIFIER, t, '',
    '&client_secret=post-secret'), HTTP_SUCCESS);
  CheckEqual(t.RefreshToken, '', 'not registered for refresh_token');
  // a code is short-lived
  code := NewCode('public-app', APP_CB, VERIFIER);
  inc(fNow, 61);
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t),
    HTTP_BADREQUEST, 'expired');
  fNow := UnixTimeUtc;
  // RFC 8252 loopback redirect: the exact URI of the request
  loopcb := 'http://localhost:4242/callback';
  code := NewCode('public-app', loopcb, VERIFIER);
  CheckEqual(Exchange('public-app', code, 'http://localhost:4243/callback',
    VERIFIER, t), HTTP_BADREQUEST);
  CheckEqual(Exchange('public-app', code, loopcb, VERIFIER, t), HTTP_SUCCESS);
  // transport errors
  r := Call('GET', '/oauth/token');
  CheckEqual(r.Status, HTTP_NOTALLOWED);
  r := Call('POST', '/oauth/token', '{}', JSON_CONTENT_TYPE);
  CheckEqual(r.Status, HTTP_BADREQUEST);
  r := PostForm('/oauth/token', 'grant_type=authorization_code' +
    '&grant_type=refresh_token&client_id=public-app');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_request');
  r := PostForm('/oauth/token', 'grant_type=password&client_id=public-app');
  CheckEqual(JsonU(r.Body, 'error'), 'unsupported_grant_type');
  r := PostForm('/oauth/token', 'client_id=public-app');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_request');
end;

procedure TTestOAuth2Server.RefreshRotation;
var
  rt, rt2, next: TOAuth2RefreshToken;
  t, t1, t2, t3: TOAuth2TokenResponse;
  access: TOAuth2AccessToken;
begin
  NewServer;
  Check(NewTokens('public-app', t1));
  CheckEqual(Refresh('public-app', t1.RefreshToken, t2), HTTP_SUCCESS);
  Check(t2.RefreshToken <> t1.RefreshToken, 'rotated');
  Check(t2.AccessToken <> t1.AccessToken);
  CheckEqual(t2.Scope, 'read');
  CheckEqual(ord(Bearer(t2.AccessToken, ['read'])), ord(oeNone));
  CheckEqual(Refresh('post-app', t2.RefreshToken, t,
    '', '&client_secret=post-secret'), HTTP_BADREQUEST, 'other client');
  // reuse of a rotated token: the whole grant is revoked
  CheckEqual(Refresh('public-app', t1.RefreshToken, t), HTTP_BADREQUEST);
  CheckEqual(t.AccessToken, 'invalid_grant');
  CheckEqual(Refresh('public-app', t2.RefreshToken, t), HTTP_BADREQUEST);
  CheckEqual(ord(Bearer(t2.AccessToken, [])), ord(oeInvalidToken));
  CheckEqual(ord(Bearer(t1.AccessToken, [])), ord(oeInvalidToken));
  // narrowing of the scope, within the grant
  Check(NewTokens('basic-app', t1, 'read write', BASIC_APP));
  CheckEqual(t1.Scope, 'read write');
  CheckEqual(Refresh('', t1.RefreshToken, t, BASIC_APP, '&scope=admin'),
    HTTP_BADREQUEST);
  CheckEqual(t.AccessToken, 'invalid_scope');
  CheckEqual(Refresh('', t1.RefreshToken, t, BASIC_APP, '&resource=' +
    UrlEncode(OTHER)), HTTP_BADREQUEST);
  CheckEqual(t.AccessToken, 'invalid_target');
  CheckEqual(Refresh('', t1.RefreshToken, t2, BASIC_APP, '&scope=write'),
    HTTP_SUCCESS);
  CheckEqual(t2.Scope, 'write');
  CheckEqual(ord(fResource.Verify('Bearer ' + t2.AccessToken, [], access)),
    ord(oeNone));
  CheckEqual(OAuth2ScopeJoin(access.Scopes), 'write');
  CheckEqual(Refresh('', t2.RefreshToken, t3, BASIC_APP), HTTP_SUCCESS);
  CheckEqual(t3.Scope, 'read write', 'the grant keeps its scopes');
  // expiry of a refresh token
  inc(fNow, 31 * SecsPerDay);
  CheckEqual(Refresh('', t3.RefreshToken, t, BASIC_APP), HTTP_BADREQUEST);
  // the store rotates a refresh token atomically: a used token is never
  // visible without its successor
  NewServer(30);
  Check(NewTokens('public-app', t1));
  Check(fServer.Store.GetRefreshToken(OAuth2TokenHash(t1.RefreshToken), rt));
  CheckEqual(fServer.Store.LatestGeneration(rt.GrantId), 1);
  next.Hash := OAuth2TokenHash(t1.RefreshToken); // existing successor hash
  next.GrantId := rt.GrantId;
  next.Generation := 2;
  next.ExpiresAt := fNow + 60;
  next.UsedAt := 0;
  Check(not fServer.Store.RotateRefreshToken(next.Hash, fNow, next));
  Check(fServer.Store.GetRefreshToken(next.Hash, rt));
  CheckEqual(rt.UsedAt, 0, 'nothing changed');
  next.Hash := OAuth2TokenHash('successor');
  Check(fServer.Store.RotateRefreshToken(rt.Hash, fNow, next));
  Check(fServer.Store.GetRefreshToken(next.Hash, rt2), 'successor stored');
  CheckEqual(fServer.Store.LatestGeneration(rt.GrantId), 2);
  next.Hash := OAuth2TokenHash('another');
  Check(not fServer.Store.RotateRefreshToken(rt.Hash, fNow, next), 'once');
  Check(not fServer.Store.GetRefreshToken(next.Hash, rt2), 'not stored');
  // grace delay: a parallel refresh does not revoke the grant
  NewServer(30);
  Check(NewTokens('public-app', t1));
  CheckEqual(Refresh('public-app', t1.RefreshToken, t2), HTTP_SUCCESS);
  CheckEqual(Refresh('public-app', t1.RefreshToken, t), HTTP_BADREQUEST);
  CheckEqual(Refresh('public-app', t2.RefreshToken, t3), HTTP_SUCCESS,
    'grant still active');
  // but not an older generation
  CheckEqual(Refresh('public-app', t1.RefreshToken, t), HTTP_BADREQUEST);
  CheckEqual(Refresh('public-app', t3.RefreshToken, t), HTTP_BADREQUEST,
    'revoked');
  // the grant outlives the access tokens, even longer than refresh tokens
  NewServer(0, true, 7200);
  Check(NewTokens('public-app', t1));
  CheckEqual(t1.ExpiresIn, 7200);
  CheckEqual(ord(fResource.Verify('Bearer ' + t1.AccessToken, [], access)),
    ord(oeNone));
  inc(fNow, 3000);
  CheckEqual(Refresh('public-app', t1.RefreshToken, t2), HTTP_SUCCESS);
  CheckEqual(t2.ExpiresIn, 7200);
  inc(fNow, 7000); // refresh token expired, new access token still valid
  Check(fServer.GrantActive(access.GrantId), 'grant covers the access token');
  CheckEqual(Refresh('public-app', t2.RefreshToken, t), HTTP_BADREQUEST);
  inc(fNow, 300);
  Check(not fServer.GrantActive(access.GrantId), 'grant expired');
end;

procedure TTestOAuth2Server.ClientAuthentication;
var
  t: TOAuth2TokenResponse;
  r: TOAuth2ServerResponse;
  code: RawUtf8;
begin
  NewServer;
  // client_secret_basic
  code := NewCode('basic-app', APP_CB, VERIFIER);
  r := PostForm('/oauth/token', OAuth2Form(['grant_type', 'authorization_code',
    'code', code, 'redirect_uri', APP_CB, 'code_verifier', VERIFIER]),
    'Authorization: Basic YmFzaWMtYXBwOndyb25n'); // basic-app:wrong
  CheckEqual(r.Status, HTTP_UNAUTHORIZED);
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_client');
  Check(PosEx('WWW-Authenticate: Basic', r.Headers) > 0);
  CheckEqual(Exchange('basic-app', code, APP_CB, VERIFIER, t, '',
    '&client_secret=basic-secret'), HTTP_UNAUTHORIZED, 'post for basic');
  CheckEqual(Exchange('basic-app', code, APP_CB, VERIFIER, t, BASIC_APP,
    '&client_secret=basic-secret'), HTTP_UNAUTHORIZED, 'two methods');
  CheckEqual(Exchange('post-app', code, APP_CB, VERIFIER, t, BASIC_APP),
    HTTP_UNAUTHORIZED, 'two client_id');
  CheckEqual(Exchange('basic-app', code, APP_CB, VERIFIER, t,
    'Authorization: Bearer abc'), HTTP_UNAUTHORIZED, 'bearer');
  CheckEqual(Exchange('', code, APP_CB, VERIFIER, t, BASIC_APP), HTTP_SUCCESS);
  // client_secret_post
  code := NewCode('post-app', APP_CB, VERIFIER);
  CheckEqual(Exchange('post-app', code, APP_CB, VERIFIER, t, '',
    '&client_secret=wrong'), HTTP_UNAUTHORIZED);
  CheckEqual(Exchange('post-app', code, APP_CB, VERIFIER, t),
    HTTP_UNAUTHORIZED, 'no secret');
  CheckEqual(Exchange('post-app', code, APP_CB, VERIFIER, t,
    'Authorization: Basic cG9zdC1hcHA6cG9zdC1zZWNyZXQ='), // post-app:post-secret
    HTTP_UNAUTHORIZED, 'basic for post');
  CheckEqual(Exchange('post-app', code, APP_CB, VERIFIER, t, '',
    '&client_secret=post-secret'), HTTP_SUCCESS);
  // none
  code := NewCode('public-app', APP_CB, VERIFIER);
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t, '',
    '&client_secret=x'), HTTP_UNAUTHORIZED, 'secret for a public client');
  CheckEqual(Exchange('unknown', code, APP_CB, VERIFIER, t),
    HTTP_UNAUTHORIZED);
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t), HTTP_SUCCESS);
end;

procedure TTestOAuth2Server.ClientCredentials;
var
  r: TOAuth2ServerResponse;
  t: TOAuth2TokenResponse;
  access: TOAuth2AccessToken;
  desc: RawUtf8;
begin
  NewServer;
  r := PostForm('/oauth/token', 'grant_type=client_credentials', BASIC_APP);
  CheckEqual(r.Status, HTTP_SUCCESS);
  Check(OAuth2ParseTokenJson(r.Body, t, desc) = oeNone);
  CheckEqual(t.RefreshToken, '');
  CheckEqual(t.Scope, 'read');
  CheckEqual(ord(fResource.Verify('Bearer ' + t.AccessToken, ['read'],
    access)), ord(oeNone));
  CheckEqual(access.Subject, 'basic-app');
  CheckEqual(access.ClientId, 'basic-app');
  r := PostForm('/oauth/token', 'grant_type=client_credentials&scope=write',
    BASIC_APP);
  CheckEqual(r.Status, HTTP_SUCCESS);
  r := PostForm('/oauth/token', 'grant_type=client_credentials&scope=admin',
    BASIC_APP);
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_scope');
  r := PostForm('/oauth/token', 'grant_type=client_credentials&resource=' +
    UrlEncode('https://evil.example.com'), BASIC_APP);
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_target');
  r := PostForm('/oauth/token',
    'grant_type=client_credentials&client_id=public-app');
  CheckEqual(JsonU(r.Body, 'error'), 'unauthorized_client');
end;

procedure TTestOAuth2Server.Revocation;
var
  t, t2, other: TOAuth2TokenResponse;
  r: TOAuth2ServerResponse;
begin
  NewServer;
  // a refresh token revokes its grant
  Check(NewTokens('public-app', t));
  r := PostForm('/oauth/revoke', OAuth2Form(['token', t.RefreshToken,
    'token_type_hint', 'refresh_token', 'client_id', 'public-app']));
  CheckEqual(r.Status, HTTP_SUCCESS);
  CheckEqual(r.Body, '');
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_BADREQUEST);
  CheckEqual(ord(Bearer(t.AccessToken, [])), ord(oeInvalidToken));
  // an access token too
  Check(NewTokens('public-app', t));
  r := PostForm('/oauth/revoke', OAuth2Form(['token', t.AccessToken,
    'client_id', 'public-app']));
  CheckEqual(r.Status, HTTP_SUCCESS);
  CheckEqual(ord(Bearer(t.AccessToken, [])), ord(oeInvalidToken));
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_BADREQUEST);
  // unknown token, or a token of another client: 200, nothing revoked
  r := PostForm('/oauth/revoke', 'token=unknown&client_id=public-app');
  CheckEqual(r.Status, HTTP_SUCCESS);
  Check(NewTokens('public-app', t));
  Check(NewTokens('basic-app', other, '', BASIC_APP));
  r := PostForm('/oauth/revoke', 'token=' + t.RefreshToken, BASIC_APP);
  CheckEqual(r.Status, HTTP_SUCCESS);
  CheckEqual(ord(Bearer(t.AccessToken, [])), ord(oeNone));
  // client authentication is required
  r := PostForm('/oauth/revoke', 'token=' + other.RefreshToken +
    '&client_id=basic-app');
  CheckEqual(r.Status, HTTP_UNAUTHORIZED);
  CheckEqual(ord(Bearer(other.AccessToken, [])), ord(oeNone));
  r := PostForm('/oauth/revoke', 'client_id=public-app');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_request');
  r := Call('GET', '/oauth/revoke');
  CheckEqual(r.Status, HTTP_NOTALLOWED);
end;

procedure TTestOAuth2Server.Introspection;
var
  t, t2, cc: TOAuth2TokenResponse;
  r: TOAuth2ServerResponse;
  v: variant;
  doc: PDocVariantData;
  access: TOAuth2AccessToken;
  forged, desc: RawUtf8;
  jwt: TJwtAbstract;
  i: PtrInt;
  rt: TOAuth2RefreshToken;
  g: TOAuth2Grant;
begin
  // disabled when no client may introspect: 404 and absent from the metadata
  NewServer(0, true, 3600, {introspection=}false);
  CheckEqual(fServer.IntrospectPath, '/oauth/introspect');
  Check(not fServer.Process(OAuth2ServerRequest('POST', '/oauth/introspect',
    'token=x', FORM_TYPE, BASIC_APP), r), 'disabled');
  Check(PosEx('introspection', fServer.Metadata) = 0, 'no metadata');
  // RFC 8414 metadata members
  NewServer;
  v := _JsonFast(fServer.Metadata);
  doc := _Safe(v);
  CheckEqual(doc^.U['introspection_endpoint'], ISSUER + '/oauth/introspect');
  CheckEqual(doc^.A['introspection_endpoint_auth_methods_supported']^.ToJson,
    '["client_secret_basic","client_secret_post"]');
  Check(NewTokens('public-app', t));
  // the caller must authenticate, as a confidential client of the allowlist
  r := Introspect(t.AccessToken, '', '');
  CheckEqual(r.Status, HTTP_UNAUTHORIZED, 'no authentication');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_client');
  r := Introspect(t.AccessToken, '', 'Authorization: Basic YmFzaWMtYXBwOndyb25n');
  CheckEqual(r.Status, HTTP_UNAUTHORIZED, 'wrong secret');
  Check(PosEx('WWW-Authenticate: Basic', r.Headers) > 0);
  Check(PosEx('active', r.Body) = 0);
  r := Introspect(t.AccessToken, '', '', '&client_id=public-app');
  CheckEqual(r.Status, HTTP_UNAUTHORIZED, 'listed public client');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_client');
  fServer.AddClient('other-api', 'other-secret', oamSecretPost,
    [ogtClientCredentials], [], []);
  r := Introspect(t.AccessToken, '', '',
    '&client_id=other-api&client_secret=other-secret');
  CheckEqual(r.Status, HTTP_FORBIDDEN, 'not in the allowlist');
  CheckEqual(JsonU(r.Body, 'error'), 'unauthorized_client');
  Check(PosEx('active', r.Body) = 0);
  // malformed requests
  r := Call('GET', '/oauth/introspect?token=' + t.AccessToken, '', '', BASIC_APP);
  CheckEqual(r.Status, HTTP_NOTALLOWED);
  r := Call('POST', '/oauth/introspect', 'token=' + t.AccessToken,
    JSON_CONTENT_TYPE, BASIC_APP);
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_request', 'not a form');
  r := Introspect(t.AccessToken, '', BASIC_APP, '&token=other');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_request', 'repeated token');
  r := Introspect(t.AccessToken, 'access_token', BASIC_APP,
    '&token_type_hint=refresh_token');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_request', 'repeated hint');
  r := Introspect('', '');
  CheckEqual(r.Status, HTTP_BADREQUEST, 'no token');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_request');
  // an active access token
  r := Introspect(t.AccessToken);
  CheckEqual(r.Status, HTTP_SUCCESS);
  Check(PosEx('Cache-Control: no-store', r.Headers) > 0);
  CheckEqual(r.ContentType, 'application/json; charset=utf-8');
  CheckEqual(ord(fResource.Verify('Bearer ' + t.AccessToken, [], access)),
    ord(oeNone));
  v := _JsonFast(r.Body);
  doc := _Safe(v);
  Check(doc^.B['active']);
  CheckEqual(doc^.U['scope'], 'read');
  CheckEqual(doc^.U['client_id'], 'public-app');
  CheckEqual(doc^.U['sub'], 'alice');
  CheckEqual(doc^.U['aud'], MCP);
  CheckEqual(doc^.U['iss'], ISSUER);
  CheckEqual(doc^.I['exp'], fNow + 3600);
  CheckEqual(doc^.I['iat'], fNow);
  CheckEqual(doc^.U['token_type'], 'Bearer');
  CheckEqual(doc^.U['jti'], access.Jti);
  Check(access.Jti <> '');
  // an active refresh token
  r := Introspect(t.RefreshToken, 'refresh_token');
  CheckEqual(r.Status, HTTP_SUCCESS);
  v := _JsonFast(r.Body);
  doc := _Safe(v);
  Check(doc^.B['active']);
  CheckEqual(doc^.U['scope'], 'read');
  CheckEqual(doc^.U['client_id'], 'public-app');
  CheckEqual(doc^.U['sub'], 'alice');
  CheckEqual(doc^.U['aud'], MCP);
  CheckEqual(doc^.U['iss'], ISSUER);
  CheckEqual(doc^.I['exp'], fNow + 30 * SecsPerDay);
  Check(doc^.GetValueIndex('token_type') < 0, 'not an access token type');
  Check(doc^.GetValueIndex('iat') < 0);
  Check(doc^.GetValueIndex('jti') < 0);
  // the hint is only a hint: a wrong or unknown one changes nothing
  Check(Active(t.AccessToken, 'refresh_token'), 'access with refresh hint');
  Check(Active(t.RefreshToken, 'access_token'), 'refresh with access hint');
  Check(Active(t.RefreshToken), 'refresh without hint');
  Check(Active(t.AccessToken, 'unknown'), 'unknown hint');
  // client_secret_post, and a client_credentials token
  r := PostForm('/oauth/token', 'grant_type=client_credentials', BASIC_APP);
  Check(OAuth2ParseTokenJson(r.Body, cc, desc) = oeNone);
  r := Introspect(cc.AccessToken, '', '',
    '&client_id=basic-app&client_secret=basic-secret');
  CheckEqual(r.Status, HTTP_UNAUTHORIZED, 'post for a basic client');
  Check(Active(cc.AccessToken, '', '',
    '&client_id=post-app&client_secret=post-secret'), 'client_secret_post');
  r := Introspect(cc.AccessToken, '', '',
    '&client_id=post-app&client_secret=wrong');
  CheckEqual(r.Status, HTTP_UNAUTHORIZED, 'wrong post secret');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_client');
  CheckEqual(JsonU(Introspect(cc.AccessToken).Body, 'sub'), 'basic-app');
  // introspection never consumes a refresh token
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_SUCCESS);
  Check(not Active(t.RefreshToken), 'used refresh token');
  Check(not Active(t.RefreshToken, 'refresh_token'), 'used, with hint');
  Check(Active(t2.RefreshToken), 'its successor');
  Check(Active(t.AccessToken), 'the grant is still active');
  Check(Active(t2.AccessToken));
  // garbage, forged and tampered tokens: only {"active":false}
  for i := 0 to 3 do
  begin
    case i of
      0:
        forged := 'garbage';
      1:
        forged := 'a.b.c';
      2:
        begin
          forged := t2.AccessToken;
          forged[length(forged) - 2] :=
            AnsiChar(ord(forged[length(forged) - 2]) xor 1);
        end;
    else
      begin
        jwt := OAuth2JwtHS256('another secret of at least 32 bytes long');
        try
          jwt.Options := jwt.Options + [joAllowUnexpectedClaims];
          forged := jwt.Compute(['iss', ISSUER, 'sub', 'alice', 'aud', MCP,
            'client_id', 'public-app', 'scope', 'read', 'iat', fNow,
            'exp', fNow + 3600, 'jti', 'x', OAUTH2_GRANT_CLAIM,
            access.GrantId]);
        finally
          jwt.Free;
        end;
      end;
    end;
    r := Introspect(forged);
    CheckEqual(r.Status, HTTP_SUCCESS);
    CheckEqual(r.Body, '{"active":false}');
    r := Introspect(forged, 'refresh_token');
    CheckEqual(r.Body, '{"active":false}');
  end;
  // expiry: the access token first, then the refresh token
  inc(fNow, 3599);
  Check(Active(t2.AccessToken), 'just before exp');
  inc(fNow);
  Check(not Active(t2.AccessToken), 'at exp');
  inc(fNow);
  Check(not Active(t2.AccessToken), 'expired access token');
  Check(Active(t2.RefreshToken), 'refresh token still valid');
  inc(fNow, 30 * SecsPerDay);
  Check(not Active(t2.RefreshToken), 'expired refresh token');
  fNow := UnixTimeUtc;
  // revocation of the grant: all its tokens are inactive
  Check(NewTokens('public-app', t));
  Check(Active(t.AccessToken));
  Check(Active(t.RefreshToken));
  r := PostForm('/oauth/revoke', OAuth2Form(['token', t.AccessToken,
    'client_id', 'public-app']));
  CheckEqual(r.Status, HTTP_SUCCESS);
  r := Introspect(t.AccessToken);
  CheckEqual(r.Body, '{"active":false}', 'revoked access token');
  r := Introspect(t.RefreshToken, 'refresh_token');
  CheckEqual(r.Body, '{"active":false}', 'revoked refresh token');
  CheckEqual(Introspect('x').Body, r.Body, 'same answer for any reason');
  // a reused refresh token revokes the grant: nothing is active any more
  Check(NewTokens('public-app', t));
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_SUCCESS);
  CheckEqual(Refresh('public-app', t.RefreshToken, cc), HTTP_BADREQUEST);
  Check(not Active(t2.RefreshToken), 'reuse revoked the successor');
  Check(not Active(t2.AccessToken), 'reuse revoked the access token');
  // the exact expiry of a refresh token, on a grant still active
  Check(NewTokens('public-app', t));
  Check(fServer.Store.GetRefreshToken(OAuth2TokenHash(t.RefreshToken), rt));
  rt.Hash := OAuth2TokenHash('short-lived');
  rt.ExpiresAt := fNow + 10;
  Check(fServer.Store.AddRefreshToken(rt));
  inc(fNow, 9);
  Check(Active('short-lived'), 'just before its expiry');
  inc(fNow);
  Check(not Active('short-lived'), 'at its expiry');
  Check(Active(t.RefreshToken), 'the grant is still active');
  // a refresh token is never active beyond its grant
  g.Id := 'short-grant';
  g.Issuer := ISSUER;
  g.ClientId := 'public-app';
  g.Subject := 'bob';
  g.Resource := MCP;
  g.Scopes := TRawUtf8DynArrayFrom(['read']);
  g.CreatedAt := fNow;
  g.ExpiresAt := fNow + 5;
  g.Revoked := false;
  Check(fServer.Store.AddGrant(g));
  rt.Hash := OAuth2TokenHash('long-lived');
  rt.GrantId := g.Id;
  rt.ExpiresAt := fNow + 100;
  Check(fServer.Store.AddRefreshToken(rt));
  r := Introspect('long-lived');
  CheckEqual(JsonU(r.Body, 'sub'), 'bob');
  v := _JsonFast(r.Body);
  CheckEqual(_Safe(v)^.I['exp'], fNow + 5, 'grant expiry');
  inc(fNow, 5);
  Check(not Active('long-lived'), 'grant expired');
  fNow := UnixTimeUtc;
  // RFC 7662 4: a caller only sees the tokens of the resources it serves
  fServer.OnIntrospectAudience := IntrospectAudience;
  Check(NewTokens('public-app', t));
  Check(Active(t.AccessToken), 'MCP for basic-app');
  Check(Active(t.RefreshToken), 'MCP refresh for basic-app');
  Authorize('public-app', APP_CB, VERIFIER, '&resource=' + UrlEncode(OTHER));
  forged := QueryParam(fServer.ApproveAuthorization(fPending.Id, 'bob',
    'read'), 'code');
  CheckEqual(Exchange('public-app', forged, APP_CB, VERIFIER, t2),
    HTTP_SUCCESS);
  r := Introspect(t2.AccessToken);
  CheckEqual(r.Body, '{"active":false}', 'OTHER access for basic-app');
  r := Introspect(t2.RefreshToken, 'refresh_token');
  CheckEqual(r.Body, '{"active":false}', 'OTHER refresh for basic-app');
  r := Introspect(t2.AccessToken, '', '',
    '&client_id=post-app&client_secret=post-secret');
  CheckEqual(JsonU(r.Body, 'aud'), OTHER, 'OTHER for post-app');
  Check(Active(t2.RefreshToken, '', '',
    '&client_id=post-app&client_secret=post-secret'));
end;

procedure TTestOAuth2Server.DynamicRegistration;
var
  r: TOAuth2ServerResponse;
  v: variant;
  doc: PDocVariantData;
  id, code, loopcb: RawUtf8;
  t: TOAuth2TokenResponse;
  c: TOAuth2ClientInfo;
begin
  NewServer;
  loopcb := 'http://localhost:8123/callback';
  r := Call('POST', '/oauth/register', '{"redirect_uris":["' + loopcb + '"],' +
    '"token_endpoint_auth_method":"none","client_name":"My MCP client",' +
    '"grant_types":["authorization_code","refresh_token"],' +
    '"response_types":["code"],"scope":"read write"}', JSON_CONTENT_TYPE);
  CheckEqual(r.Status, HTTP_CREATED);
  v := _JsonFast(r.Body);
  doc := _Safe(v);
  id := doc^.U['client_id'];
  Check(length(id) >= 32);
  Check(doc^.GetValueIndex('client_secret') < 0, 'public client');
  CheckEqual(doc^.U['token_endpoint_auth_method'], 'none');
  CheckEqual(doc^.U['client_name'], 'My MCP client');
  CheckEqual(doc^.U['scope'], 'read write');
  CheckEqual(doc^.A['redirect_uris']^.ToJson, '["' + loopcb + '"]');
  Check(fServer.Store.GetClient(id, c));
  Check(c.IsDynamic);
  // the full flow with this client
  code := NewCode(id, loopcb, VERIFIER, 'write');
  CheckEqual(Exchange(id, code, loopcb, VERIFIER, t), HTTP_SUCCESS);
  CheckEqual(t.Scope, 'write');
  Check(t.RefreshToken <> '');
  // a confidential client by default (client_secret_basic)
  r := Call('POST', '/oauth/register', '{"redirect_uris":' +
    '["https://chat.example.com/oauth/abc-1"]}', JSON_CONTENT_TYPE);
  CheckEqual(r.Status, HTTP_CREATED);
  CheckEqual(JsonU(r.Body, 'token_endpoint_auth_method'), 'client_secret_basic');
  Check(length(JsonU(r.Body, 'client_secret')) >= 43);
  // refused
  r := Call('POST', '/oauth/register', '{"redirect_uris":' +
    '["https://evil.example.com/cb"]}', JSON_CONTENT_TYPE);
  CheckEqual(r.Status, HTTP_BADREQUEST);
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_redirect_uri');
  r := Call('POST', '/oauth/register', '{"redirect_uris":' +
    '["https://chat.example.com/oauth/a/b"]}', JSON_CONTENT_TYPE);
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_redirect_uri');
  r := Call('POST', '/oauth/register', '{}', JSON_CONTENT_TYPE);
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_redirect_uri');
  r := Call('POST', '/oauth/register', '{"redirect_uris":["' + loopcb + '"],' +
    '"grant_types":["client_credentials"]}', JSON_CONTENT_TYPE);
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_client_metadata');
  r := Call('POST', '/oauth/register', '{"redirect_uris":["' + loopcb + '"],' +
    '"token_endpoint_auth_method":"private_key_jwt"}', JSON_CONTENT_TYPE);
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_client_metadata');
  r := Call('POST', '/oauth/register', '{"redirect_uris":["' + loopcb + '"],' +
    '"scope":"delete"}', JSON_CONTENT_TYPE);
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_client_metadata');
  r := Call('POST', '/oauth/register', '{"redirect_uris":["' + loopcb + '"],' +
    '"response_types":["token"]}', JSON_CONTENT_TYPE);
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_client_metadata');
  r := Call('POST', '/oauth/register', 'not json', JSON_CONTENT_TYPE);
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_client_metadata');
  r := Call('POST', '/oauth/register', '{"redirect_uris":["' + loopcb + '"]}',
    'text/plain');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_client_metadata');
  // a dynamic client follows the current allowlist
  c.ClientId := 'dyn';
  c.IsDynamic := true;
  c.RedirectUris := TRawUtf8DynArrayFrom(['https://app.example.com/cb']);
  Check(fServer.Store.AddClient(c));
  r := Authorize('dyn', APP_CB, VERIFIER);
  CheckEqual(r.Status, HTTP_BADREQUEST, 'not in the allowlist');
  // disabled
  NewServer(0, false);
  Check(not fServer.Process(OAuth2ServerRequest('POST', '/oauth/register',
    '{"redirect_uris":["' + loopcb + '"]}', JSON_CONTENT_TYPE), r));
end;

procedure TTestOAuth2Server.BearerVerification;
const
  BAD_RESOURCES: array[0..7] of RawUtf8 = (
    'http://localhost.example.com/mcp', 'http://127.0.0.10/mcp',
    'http://127.0.0.1.example.com/mcp', 'http://[::1].example.com/mcp',
    'http://localhost:99999/mcp', 'http://localhost:80x/mcp',
    'http://user@localhost/mcp', 'http://example.com/mcp');
  GOOD_RESOURCES: array[0..4] of RawUtf8 = (
    'http://localhost/mcp', 'http://127.0.0.1:8080/mcp',
    'http://[::1]:8080/mcp', 'http://LocalHost:1/mcp',
    'https://api.example.com:8443/mcp');
var
  i: PtrInt;
  t, t2: TOAuth2TokenResponse;
  access: TOAuth2AccessToken;
  forged: RawUtf8;
  jwt: TJwtAbstract;
  rs: TOAuth2ResourceServer;
  code: RawUtf8;
begin
  NewServer;
  Check(NewTokens('public-app', t));
  CheckEqual(ord(Bearer(t.AccessToken, [])), ord(oeNone));
  CheckEqual(ord(Bearer(t.AccessToken, ['read'])), ord(oeNone));
  CheckEqual(ord(Bearer(t.AccessToken, ['write'])), ord(oeInsufficientScope));
  CheckEqual(ord(fResource.Verify('', [], access)), ord(oeInvalidRequest));
  CheckEqual(ord(fResource.Verify('Basic abc', [], access)),
    ord(oeInvalidRequest));
  CheckEqual(ord(fResource.Verify('bearer ' + t.AccessToken, [], access)),
    ord(oeNone), 'case-insensitive scheme');
  // bad signature: same claims, another key
  jwt := OAuth2JwtHS256('another secret of at least 32 bytes long');
  try
    jwt.Options := jwt.Options + [joAllowUnexpectedClaims];
    forged := jwt.Compute(['iss', ISSUER, 'sub', 'alice', 'aud', MCP,
      'client_id', 'public-app', 'scope', 'read', 'iat', fNow,
      'exp', fNow + 3600, 'jti', 'x', OAUTH2_GRANT_CLAIM, 'g']);
  finally
    jwt.Free;
  end;
  CheckEqual(ord(Bearer(forged, [])), ord(oeInvalidToken), 'signature');
  forged := t.AccessToken;
  forged[length(forged) - 2] := AnsiChar(ord(forged[length(forged) - 2]) xor 1);
  CheckEqual(ord(Bearer(forged, [])), ord(oeInvalidToken), 'tampered');
  // wrong audience: a token for another resource
  code := NewCode('public-app', APP_CB, VERIFIER);
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t2, '',
    '&resource=' + UrlEncode(OTHER)), HTTP_BADREQUEST, 'differs from request');
  Authorize('public-app', APP_CB, VERIFIER, '&resource=' + UrlEncode(OTHER));
  code := QueryParam(fServer.ApproveAuthorization(fPending.Id, 'bob', 'read'),
    'code');
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t2), HTTP_SUCCESS);
  CheckEqual(ord(Bearer(t2.AccessToken, [])), ord(oeInvalidToken), 'aud');
  // wrong issuer
  rs := TOAuth2ResourceServer.Create('https://evil.example.com', MCP,
    fServer.Jwt, []);
  try
    CheckEqual(ord(rs.Verify('Bearer ' + t.AccessToken, [], access)),
      ord(oeInvalidToken), 'iss');
  finally
    rs.Free;
  end;
  // expired
  inc(fNow, 3601);
  CheckEqual(ord(Bearer(t.AccessToken, [])), ord(oeInvalidToken), 'exp');
  dec(fNow, 3601);
  // revoked grant: at once when notified, else after the cache delay
  rs := fServer.NewResourceServer(MCP, []);
  try
    CheckEqual(ord(rs.Verify('Bearer ' + t.AccessToken, [], access)),
      ord(oeNone));
    Check(fServer.RevokeGrant(access.GrantId));
    Check(not fServer.RevokeGrant(access.GrantId), 'already revoked');
    CheckEqual(ord(Bearer(t.AccessToken, [])), ord(oeInvalidToken), 'revoked');
    CheckEqual(ord(rs.Verify('Bearer ' + t.AccessToken, [], access)),
      ord(oeNone), 'cached');
    rs.GrantRevoked(access.GrantId);
    CheckEqual(ord(rs.Verify('Bearer ' + t.AccessToken, [], access)),
      ord(oeInvalidToken));
  finally
    rs.Free;
  end;
  // without notification: a cached answer is trusted only for its delay,
  // even if the token keeps being presented
  Check(NewTokens('public-app', t));
  rs := fServer.NewResourceServer(MCP, []);
  try
    CheckEqual(ord(rs.Verify('Bearer ' + t.AccessToken, [], access)),
      ord(oeNone));
    Check(fServer.RevokeGrant(access.GrantId));
    for i := 1 to 9 do
    begin
      inc(fNow);
      CheckEqual(ord(rs.Verify('Bearer ' + t.AccessToken, [], access)),
        ord(oeNone), 'cached');
    end;
    inc(fNow, 2);
    CheckEqual(ord(rs.Verify('Bearer ' + t.AccessToken, [], access)),
      ord(oeInvalidToken), 'cache delay elapsed');
    CheckEqual(ord(rs.Verify('Bearer ' + t.AccessToken, [], access)),
      ord(oeInvalidToken), 'revocation cached');
  finally
    rs.Free;
  end;
  fNow := UnixTimeUtc;
  // only the whole loopback host is accepted on http
  for i := 0 to high(BAD_RESOURCES) do
  begin
    rs := nil;
    try
      rs := TOAuth2ResourceServer.Create(ISSUER, BAD_RESOURCES[i],
        fServer.Jwt, []);
      CheckUtf8(false, BAD_RESOURCES[i]);
    except
      on E: EOAuth2Server do
        Check(rs = nil);
    end;
    rs.Free;
  end;
  for i := 0 to high(GOOD_RESOURCES) do
  begin
    rs := TOAuth2ResourceServer.Create(ISSUER, GOOD_RESOURCES[i],
      fServer.Jwt, []);
    CheckEqual(rs.Resource, GOOD_RESOURCES[i]);
    rs.Free;
  end;
  // RFC 6750 / RFC 9728 challenges
  CheckEqual(fResource.WwwAuthenticate(oeInvalidRequest, []),
    'Bearer resource_metadata="https://api.example.com/.well-known/' +
    'oauth-protected-resource/mcp"');
  CheckEqual(fResource.WwwAuthenticate(oeInvalidToken, ['read']),
    'Bearer resource_metadata="https://api.example.com/.well-known/' +
    'oauth-protected-resource/mcp", error="invalid_token", ' +
    'error_description="The access token is invalid, expired or revoked", ' +
    'scope="read"');
  CheckEqual(fResource.WwwAuthenticate(oeInsufficientScope, ['read', 'write']),
    'Bearer resource_metadata="https://api.example.com/.well-known/' +
    'oauth-protected-resource/mcp", error="insufficient_scope", ' +
    'error_description="The access token lacks a required scope", ' +
    'scope="read write"');
end;

procedure TTestOAuth2Server.PurgeExpired;
var
  t, t2: TOAuth2TokenResponse;
  access: TOAuth2AccessToken;
  code: RawUtf8;
  r: TOAuth2ServerResponse;
  p: TOAuth2PendingAuthorization;
  c: TOAuth2Code;
  cl: TOAuth2ClientInfo;
  url, id: RawUtf8;
begin
  NewServer;
  Authorize('public-app', APP_CB, VERIFIER);
  url := fServer.ApproveAuthorization(fPending.Id, 'alice', 'read');
  Authorize('public-app', APP_CB, VERIFIER);
  r := Call('POST', '/oauth/register', '{"redirect_uris":["' + LOOP_CB +
    '"],"token_endpoint_auth_method":"none"}', JSON_CONTENT_TYPE);
  id := JsonU(r.Body, 'client_id');
  Check(fServer.Store.GetPending(fPending.Id, p));
  Check(fServer.Store.GetCode(OAuth2TokenHash(QueryParam(url, 'code')), c));
  inc(fNow, 700);
  fServer.Purge;
  Check(not fServer.Store.GetPending(fPending.Id, p));
  Check(not fServer.Store.GetCode(OAuth2TokenHash(QueryParam(url, 'code')), c));
  Check(fServer.Store.GetClient(id, cl), 'recent client');
  inc(fNow, 31 * SecsPerDay);
  fServer.Purge;
  Check(not fServer.Store.GetClient(id, cl), 'unused dynamic client');
  Check(fServer.Store.GetClient('public-app', cl), 'static client');
  // a used code is kept as long as its grant, extended by refreshes
  NewServer;
  code := NewCode('public-app', APP_CB, VERIFIER);
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t), HTTP_SUCCESS);
  CheckEqual(ord(fResource.Verify('Bearer ' + t.AccessToken, [], access)),
    ord(oeNone));
  inc(fNow, 29 * SecsPerDay);
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_SUCCESS);
  inc(fNow, 2 * SecsPerDay); // beyond the initial grant expiry
  fServer.Purge;
  Check(fServer.GrantActive(access.GrantId), 'extended grant');
  Check(fServer.Store.GetCode(OAuth2TokenHash(code), c), 'used code kept');
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t), HTTP_BADREQUEST);
  Check(not fServer.GrantActive(access.GrantId), 'replay revoked the grant');
  inc(fNow, 31 * SecsPerDay);
  fServer.Purge;
  Check(not fServer.Store.GetCode(OAuth2TokenHash(code), c), 'grant expired');
end;

procedure TTestOAuth2Server.HttpRoundTrip;
var
  http: THttpServer;
  client: THttpClientSocket;
  port: RawUtf8;
  t: TOAuth2TokenResponse;
  desc, auth: RawUtf8;
begin
  NewServer;
  // a fixed port on the loopback only: no firewall prompt
  port := '18083';
  http := THttpServer.Create('127.0.0.1:' + port, nil, nil, 'oauth2test', 2);
  try
    http.OnRequest := OnHttp;
    http.WaitStarted(10);
    client := THttpClientSocket.Open('127.0.0.1', port);
    try
      CheckEqual(client.Get(OAUTH2_WELL_KNOWN_AS), HTTP_SUCCESS);
      CheckEqual(JsonU(client.Content, 'issuer'), ISSUER);
      CheckEqual(client.Get(OAUTH2_WELL_KNOWN_RESOURCE + '/mcp'), HTTP_SUCCESS);
      CheckEqual(JsonU(client.Content, 'resource'), MCP);
      CheckEqual(client.Post('/oauth/token', 'grant_type=client_credentials',
        FORM_TYPE, 0, BASIC_APP), HTTP_SUCCESS);
      Check(OAuth2ParseTokenJson(client.Content, t, desc) = oeNone);
      Check(PosEx('no-store', client.Headers) > 0);
      CheckEqual(client.Post('/oauth/token', 'grant_type=client_credentials',
        FORM_TYPE), HTTP_UNAUTHORIZED);
      CheckEqual(JsonU(client.Content, 'error'), 'invalid_client');
      CheckEqual(client.Get('/api/me', 0,
        'Authorization: Bearer ' + t.AccessToken), HTTP_SUCCESS);
      CheckEqual(JsonU(client.Content, 'sub'), 'basic-app');
      CheckEqual(client.Get('/api/me'), HTTP_UNAUTHORIZED);
      auth := client.HeaderGetValue('WWW-AUTHENTICATE');
      CheckUtf8(IdemPChar(pointer(auth), 'BEARER RESOURCE_METADATA="'), auth);
      CheckEqual(client.Get('/nope'), HTTP_NOTFOUND);
    finally
      client.Free;
    end;
  finally
    http.Free;
  end;
end;

end.
