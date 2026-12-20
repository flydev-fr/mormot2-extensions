// - demo of mormot.ext.oauth2.server: an OAuth 2.1 authorization server and
// a protected /api/me route, on http://127.0.0.1:<port> (default 8080)
// - listens on the loopback address only
// - DEMO ONLY: a single fixed user (demo / demo), an in-memory store and a
// random signing key - never deploy it as is
program oauth2.server.demo;

{$I mormot.defines.inc}

{$ifdef OSWINDOWS}
  {$apptype console}
{$endif OSWINDOWS}

uses
  {$I mormot.uses.inc}
  sysutils,
  mormot.core.base,
  mormot.core.os,
  mormot.core.unicode,
  mormot.core.text,
  mormot.core.fmt,
  mormot.core.buffers,
  mormot.core.json,
  mormot.net.http,
  mormot.net.server,
  mormot.ext.oauth2,
  mormot.ext.oauth2.server;

const
  // DEMO ONLY: a real application authenticates its users its own way
  DEMO_USER = 'demo';
  DEMO_PASSWORD = 'demo';
  HTML_HEADERS = 'Cache-Control: no-store'#13#10 +
    'X-Frame-Options: DENY'#13#10 +
    'Content-Security-Policy: frame-ancestors ''none''';

type
  TDemo = class
  protected
    fServer: TOAuth2Server;
    fResource: TOAuth2ResourceServer;
    fBase: RawUtf8;
    procedure OnAuthorize(Sender: TOAuth2Server;
      const Pending: TOAuth2PendingAuthorization;
      const Request: TOAuth2ServerRequest;
      var Response: TOAuth2ServerResponse);
    function Html(Ctxt: THttpServerRequestAbstract;
      const Body: RawUtf8): cardinal;
    function LoginPage(Ctxt: THttpServerRequestAbstract;
      const Id, Error: RawUtf8): cardinal;
    function Login(Ctxt: THttpServerRequestAbstract): cardinal;
    function Me(Ctxt: THttpServerRequestAbstract): cardinal;
  public
    constructor Create(const aPort: RawUtf8);
    destructor Destroy; override;
    function OnRequest(Ctxt: THttpServerRequestAbstract): cardinal;
  end;

constructor TDemo.Create(const aPort: RawUtf8);
var
  s: TOAuth2ServerSettings;
begin
  inherited Create;
  fBase := 'http://127.0.0.1:' + aPort;
  s := OAuth2ServerSettings(fBase);
  s.Resources := TRawUtf8DynArrayFrom([fBase + '/api']);
  s.ScopesSupported := TRawUtf8DynArrayFrom(['profile', 'read', 'write']);
  s.DefaultScopes := TRawUtf8DynArrayFrom(['profile']);
  // RFC 7591: any native app on a loopback redirect URI may register
  s.DynamicRegistration := true;
  s.RedirectAllowlist := TRawUtf8DynArrayFrom(['http://localhost/callback',
    'http://127.0.0.1/callback', 'http://localhost/', 'http://127.0.0.1/']);
  fServer := TOAuth2Server.Create(s, OAuth2JwtHS256({random key=}''));
  fServer.OnAuthorize := OnAuthorize;
  // a static public client, e.g. for a manual test
  fServer.AddClient('demo-client', '', oamNone,
    [ogtAuthorizationCode, ogtRefreshToken], ['http://localhost/callback'],
    [], 'Demo client');
  fResource := fServer.NewResourceServer(fBase + '/api',
    ['profile', 'read', 'write']);
  fServer.OnGrantRevoked := fResource.GrantRevoked;
end;

destructor TDemo.Destroy;
begin
  fResource.Free;
  fServer.Free;
  inherited Destroy;
end;

procedure TDemo.OnAuthorize(Sender: TOAuth2Server;
  const Pending: TOAuth2PendingAuthorization;
  const Request: TOAuth2ServerRequest; var Response: TOAuth2ServerResponse);
begin
  // our login and consent page, which will answer the pending authorization
  OAuth2Redirect(Response, '/login?id=' + UrlEncode(Pending.Id));
end;

function TDemo.Html(Ctxt: THttpServerRequestAbstract;
  const Body: RawUtf8): cardinal;
begin
  Ctxt.OutContent := '<!doctype html><html><head><meta charset="utf-8">' +
    '<title>mORMot OAuth2 demo</title></head><body style="font-family:' +
    'sans-serif;max-width:40em;margin:2em auto">' + Body + '</body></html>';
  Ctxt.OutContentType := HTML_CONTENT_TYPE;
  Ctxt.OutCustomHeaders := HTML_HEADERS;
  result := HTTP_SUCCESS;
end;

function TDemo.LoginPage(Ctxt: THttpServerRequestAbstract;
  const Id, Error: RawUtf8): cardinal;
var
  p: TOAuth2PendingAuthorization;
  err: RawUtf8;
begin
  if not fServer.GetPendingAuthorization(Id, p) then
  begin
    result := Html(Ctxt, '<h1>Expired</h1><p>This authorization request ' +
      'is unknown or expired: start again from your application.</p>');
    exit;
  end;
  err := '';
  if Error <> '' then
    err := '<p style="color:#b00">' + HtmlEscape(Error) + '</p>';
  // every value is escaped: the client chose its name (RFC 7591), and another
  // client may copy it - the host which receives the answer tells them apart
  result := Html(Ctxt, '<h1>Sign in</h1>' +
    '<p><b>DEMO ONLY</b>: the user is <code>' + DEMO_USER + '</code>, its ' +
    'password <code>' + DEMO_PASSWORD + '</code>.</p>' +
    '<p>The application <b>' + HtmlEscape(p.ClientName) + '</b> (' +
    HtmlEscape(p.ClientId) + ') asks to access ' + HtmlEscape(p.Resource) +
    ' on your behalf.</p>' +
    '<p>You will then be sent back to <b>' +
    HtmlEscape(OAuth2RedirectHost(p.RedirectUri)) + '</b>.</p>' + err +
    '<form method="post" action="/login">' +
    '<input type="hidden" name="id" value="' + HtmlEscape(p.Id) + '">' +
    '<p><label>User <input name="username" autocomplete="username"></label>' +
    '</p><p><label>Password <input name="password" type="password" ' +
    'autocomplete="current-password"></label></p>' +
    '<p><label>Scopes granted <input name="scope" value="' +
    HtmlEscape(OAuth2ScopeJoin(p.Scopes)) + '"></label></p>' +
    '<p><button name="action" value="approve">Approve</button> ' +
    '<button name="action" value="deny">Deny</button></p></form>');
end;

function TDemo.Login(Ctxt: THttpServerRequestAbstract): cardinal;
var
  form, id, url: RawUtf8;
  resp: TOAuth2ServerResponse;
begin
  if not IdemPChar(pointer(Ctxt.InContentType),
     'APPLICATION/X-WWW-FORM-URLENCODED') then
  begin
    result := HTTP_BADREQUEST;
    exit;
  end;
  FastSetString(form, pointer(Ctxt.InContent), length(Ctxt.InContent));
  id := OAuth2FormValue(form, 'id');
  if OAuth2FormValue(form, 'action') = 'deny' then
    url := fServer.DenyAuthorization(id)
  else if OAuth2SameText(OAuth2FormValue(form, 'username'), DEMO_USER) and
          OAuth2SameText(OAuth2FormValue(form, 'password'), DEMO_PASSWORD) then
  begin
    url := fServer.ApproveAuthorization(id, DEMO_USER,
      OAuth2FormValue(form, 'scope'));
    if url = '' then
    begin
      result := LoginPage(Ctxt, id, 'Invalid scopes: keep some of the ' +
        'requested ones');
      exit;
    end;
  end
  else
  begin
    result := LoginPage(Ctxt, id, 'Invalid user or password');
    exit;
  end;
  if url = '' then
  begin
    result := LoginPage(Ctxt, id, '');
    exit;
  end;
  // back to the application, with its code (or its error), state and iss
  OAuth2Redirect(resp, url);
  resp.Status := HTTP_SEEOTHER;
  result := OAuth2ResponseToContext(resp, Ctxt);
end;

function TDemo.Me(Ctxt: THttpServerRequestAbstract): cardinal;
var
  token: TOAuth2AccessToken;
begin
  // RFC 6750 / RFC 9728: 401 with WWW-Authenticate if no valid token
  result := fResource.VerifyRequest(Ctxt, ['profile'], token);
  if result <> HTTP_SUCCESS then
    exit;
  Ctxt.OutContent := JsonEncode(['sub', token.Subject,
    'client_id', token.ClientId, 'scope', OAuth2ScopeJoin(token.Scopes),
    'exp', token.ExpiresAt]);
  Ctxt.OutContentType := JSON_CONTENT_TYPE;
end;

function TDemo.OnRequest(Ctxt: THttpServerRequestAbstract): cardinal;
var
  path, query: RawUtf8;
  p: PtrInt;
begin
  // the OAuth 2.1 endpoints, then the RFC 9728 metadata, then our routes
  result := fServer.Request(Ctxt);
  if result <> HTTP_NOTFOUND then
    exit;
  result := fResource.Request(Ctxt);
  if result <> HTTP_NOTFOUND then
    exit;
  path := Ctxt.Url;
  query := '';
  p := PosExChar('?', path);
  if p > 0 then
  begin
    query := copy(path, p + 1, maxInt); // OAuth2FormValue wants the query only
    SetLength(path, p - 1);
  end;
  if (path = '/login') and
     (Ctxt.Method = 'GET') then
    result := LoginPage(Ctxt, OAuth2FormValue(query, 'id'), '')
  else if (path = '/login') and
          (Ctxt.Method = 'POST') then
    result := Login(Ctxt)
  else if path = '/api/me' then
    result := Me(Ctxt)
  else if path = '/' then
    result := Html(Ctxt, '<h1>mORMot OAuth 2.1 demo server</h1><ul>' +
      '<li><a href="' + OAUTH2_WELL_KNOWN_AS + '">authorization server ' +
      'metadata</a></li><li><a href="' + fResource.MetadataPath +
      '">protected resource metadata</a></li><li><a href="/api/me">' +
      '/api/me</a> (bearer token required)</li></ul>')
  else
    result := HTTP_NOTFOUND;
end;

var
  port: RawUtf8;
  demo: TDemo;
  http: THttpServer;
begin
  port := '8080';
  if ParamCount > 0 then
    port := StringToUtf8(ParamStr(1));
  demo := TDemo.Create(port);
  try
    // the loopback address only: no firewall prompt, no remote access
    http := THttpServer.Create('127.0.0.1:' + port, nil, nil, 'oauth2demo', 4);
    try
      http.OnRequest := demo.OnRequest;
      http.WaitStarted;
      ConsoleWrite('mORMot OAuth 2.1 demo server on http://127.0.0.1:%',
        [port]);
      ConsoleWrite('DEMO ONLY: user "%", password "%"',
        [DEMO_USER, DEMO_PASSWORD], ccLightRed);
      ConsoleWrite('Press [Enter] to quit');
      ConsoleWaitForEnterKey;
    finally
      http.Free;
    end;
  finally
    demo.Free;
  end;
end.
