unit test.oauth2.clients;

// - tests of mormot.ext.oauth2.clients, and of the Client ID Metadata Documents
// in mormot.ext.oauth2.server
// - no Internet access: the HTTPS server is local, on a fixed loopback port

{$I mormot.defines.inc}

interface

uses
  sysutils,
  classes,
  mormot.core.base,
  mormot.core.os,
  mormot.core.unicode,
  mormot.core.text,
  mormot.core.test,
  mormot.net.sock,
  mormot.net.http,
  mormot.net.server,
  mormot.ext.oauth2,
  mormot.ext.oauth2.server,
  mormot.ext.oauth2.clients,
  test.oauth2.orm; // for its store in memory

type
  /// a resolver with a given answer, which counts its calls
  TOAuth2FakeResolver = class(TInterfacedObject, IOAuth2ClientResolver)
  public
    Outcome: TOAuth2ClientDocumentResult;
    Json, LastIP: RawUtf8;
    Seconds, Calls: integer;
    // stored during the next Resolve(), as by a concurrent request
    MeanwhileStore: IOAuth2Store;
    MeanwhileDelete: boolean;
    Meanwhile: TOAuth2ClientInfo;
    function Resolve(const ClientId, RemoteIP: RawUtf8;
      out Client: TOAuth2ClientInfo; out CacheSeconds: integer;
      out Reason: RawUtf8): TOAuth2ClientDocumentResult;
  end;

  /// a HTTPS client with a given response
  TOAuth2FakeHttps = class(TOAuth2SafeHttps)
  public
    Response: TOAuth2HttpsResponse;
    Calls: integer;
    LastHost, LastTarget: RawUtf8;
    function Get(const Host, Target: RawUtf8): TOAuth2HttpsResponse; override;
  end;

  /// the actual HTTPS client, for a local server
  TOAuth2LocalHttps = class(TOAuth2SafeHttps)
  protected
    function AllowedIP(const Ip: RawUtf8): boolean; override;
    function Resolve(const Host: RawUtf8; Deadline: Int64;
      out Ips: TRawUtf8DynArray): boolean; override;
  public
    Addresses: TRawUtf8DynArray;
    AllowLoopback: boolean;
    constructor CreateLocal(const aPort: RawUtf8; aIgnoreCertificate: boolean);
  end;

  TTestOAuth2Clients = class(TSynTestCase)
  protected
    fNow: TUnixTime;
    fPending: TOAuth2PendingAuthorization;
    fHttpHost, fHttpAgent: RawUtf8;
    fHttpCalls: integer;
    function Clock: TUnixTime;
    procedure OnAuthorize(Sender: TOAuth2Server;
      const Pending: TOAuth2PendingAuthorization;
      const Request: TOAuth2ServerRequest;
      var Response: TOAuth2ServerResponse);
    function OnHttps(Ctxt: THttpServerRequestAbstract): cardinal;
    function NewServer(const Issuer: RawUtf8;
      const Store: IOAuth2Store): TOAuth2Server;
    function Authorize(Server: TOAuth2Server; const ClientId: RawUtf8;
      const Redirect: RawUtf8 = ''): integer;
    function Approve(Server: TOAuth2Server; const Subject: RawUtf8;
      out Code: RawUtf8): boolean;
    function Token(Server: TOAuth2Server; const Form: array of RawUtf8;
      out Tokens: TOAuth2TokenResponse): integer;
    function Login(Server: TOAuth2Server; const ClientId, Subject: RawUtf8;
      out Tokens: TOAuth2TokenResponse): boolean;
    function Refresh(Server: TOAuth2Server; const ClientId: RawUtf8;
      var Tokens: TOAuth2TokenResponse): integer;
    // the server tests, for any store
    procedure CheckDocuments(const Store: IOAuth2Store);
    procedure CheckIssuers(const Store: IOAuth2Store);
    procedure CheckSubjectGrants(const Store: IOAuth2Store);
  published
    procedure RedirectUris;
    procedure PublicAddresses;
    procedure DocumentUrl;
    procedure DocumentParsing;
    procedure RateLimiter;
    procedure Resolver;
    procedure LocalHttps;
    procedure Deadline;
    procedure DocumentsInMemory;
    procedure DocumentsInOrm;
    procedure IssuersSharingStore;
    procedure ConnectedApplications;
  end;

implementation

const
  HTTPS_PORT = '18086'; // fixed loopback ports: no firewall prompt
  DRIP_PORT = '18087';
  DOC = 'https://client.example/oauth/client.json';
  DOC_CB = 'https://client.example/callback';
  RESOURCE = 'https://api.example.com/mcp';
  ISSUER_A = 'https://a.example.com';
  ISSUER_B = 'https://b.example.com';
  VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  T0 = 1700000000;

function Many(C: AnsiChar; Count: integer): RawUtf8;
begin
  FastSetString(result, Count);
  FillCharFast(pointer(result)^, Count, ord(C));
end;

function Document(const Extra: RawUtf8 = '';
  const Redirects: RawUtf8 = '"' + DOC_CB + '"'): RawUtf8;
begin
  result := '{"client_id":"' + DOC + '","client_name":"Client",' +
    '"redirect_uris":[' + Redirects + ']' + Extra + '}';
end;


{ TOAuth2FakeResolver }

function TOAuth2FakeResolver.Resolve(const ClientId, RemoteIP: RawUtf8;
  out Client: TOAuth2ClientInfo; out CacheSeconds: integer;
  out Reason: RawUtf8): TOAuth2ClientDocumentResult;
begin
  inc(Calls);
  LastIP := RemoteIP;
  if MeanwhileStore <> nil then
    if MeanwhileDelete then
      MeanwhileStore.DeleteClient(ClientId)
    else
      MeanwhileStore.SaveDocument(Meanwhile);
  MeanwhileStore := nil;
  CacheSeconds := Seconds;
  Reason := 'an internal reason';
  result := Outcome;
  if result = ocdValid then
    result := OAuth2ClientDocumentParse(ClientId, Json, Client, Reason);
end;


{ TOAuth2FakeHttps }

function TOAuth2FakeHttps.Get(const Host, Target: RawUtf8): TOAuth2HttpsResponse;
begin
  inc(Calls);
  LastHost := Host;
  LastTarget := Target;
  result := Response;
end;


{ TOAuth2LocalHttps }

constructor TOAuth2LocalHttps.CreateLocal(const aPort: RawUtf8;
  aIgnoreCertificate: boolean);
begin
  Create;
  fPort := aPort;
  fTls.IgnoreCertificateErrors := aIgnoreCertificate;
  Addresses := TRawUtf8DynArrayFrom(['127.0.0.1']);
  AllowLoopback := true;
end;

function TOAuth2LocalHttps.AllowedIP(const Ip: RawUtf8): boolean;
begin
  result := (AllowLoopback and (Ip = '127.0.0.1')) or
            inherited AllowedIP(Ip);
end;

function TOAuth2LocalHttps.Resolve(const Host: RawUtf8; Deadline: Int64;
  out Ips: TRawUtf8DynArray): boolean;
begin
  Ips := copy(Addresses);
  result := Ips <> nil;
end;


{ TOAuth2DripThread }

type
  // accept a connection, then send an endless TLS record, byte after byte: no
  // receive timeout is ever reached
  TOAuth2DripThread = class(TThread)
  protected
    fListen: TCrtSocket;
    procedure Execute; override;
  public
    constructor Create;
    destructor Destroy; override;
  end;

constructor TOAuth2DripThread.Create;
begin
  fListen := TCrtSocket.Bind('127.0.0.1:' + DRIP_PORT);
  inherited Create({suspended=}false);
end;

destructor TOAuth2DripThread.Destroy;
begin
  Terminate;
  inherited Destroy; // WaitFor
  fListen.Free;
end;

procedure TOAuth2DripThread.Execute;
const
  RECORD_HEADER: array[0..4] of byte = (22, 3, 3, 64, 0); // 16 KB to come
var
  sock: TNetSocket;
  addr: TNetAddr;
  len: integer;
  b: byte;
begin
  repeat
    if Terminated then
      exit; // never connected
  until neRead in fListen.Sock.WaitFor(50, [neRead]);
  if fListen.Sock.Accept(sock, addr, {async=}false) <> nrOk then
    exit;
  len := SizeOf(RECORD_HEADER);
  sock.Send(@RECORD_HEADER, len);
  b := 0;
  while not Terminated do
  begin
    SleepHiRes(20);
    len := 1;
    if sock.Send(@b, len) <> nrOk then
      break;
  end;
  sock.ShutdownAndClose({rdwr=}true);
end;


{ TTestOAuth2Clients }

function TTestOAuth2Clients.Clock: TUnixTime;
begin
  result := fNow;
end;

procedure TTestOAuth2Clients.OnAuthorize(Sender: TOAuth2Server;
  const Pending: TOAuth2PendingAuthorization;
  const Request: TOAuth2ServerRequest; var Response: TOAuth2ServerResponse);
begin
  fPending := Pending;
  Response.Status := HTTP_SUCCESS;
  Response.ContentType := 'text/html';
  Response.Body := 'login page';
end;

function TTestOAuth2Clients.NewServer(const Issuer: RawUtf8;
  const Store: IOAuth2Store): TOAuth2Server;
var
  s: TOAuth2ServerSettings;
begin
  s := OAuth2ServerSettings(Issuer);
  s.Resources := TRawUtf8DynArrayFrom([RESOURCE]);
  s.ScopesSupported := TRawUtf8DynArrayFrom(['read', 'write']);
  s.DefaultScopes := TRawUtf8DynArrayFrom(['read']);
  result := TOAuth2Server.Create(s,
    OAuth2JwtHS256('a test secret of at least 32 bytes long'), Store);
  result.Clock := Clock;
  result.OnAuthorize := OnAuthorize;
end;

function TTestOAuth2Clients.Authorize(Server: TOAuth2Server;
  const ClientId, Redirect: RawUtf8): integer;
var
  r: TOAuth2ServerResponse;
  cb: RawUtf8;
begin
  cb := Redirect;
  if cb = '' then
    cb := DOC_CB;
  Finalize(fPending);
  FillCharFast(fPending, SizeOf(fPending), 0);
  Check(Server.Process(OAuth2ServerRequest('GET', '/oauth/authorize?' +
    OAuth2Form(['response_type', 'code', 'client_id', ClientId,
    'redirect_uri', cb, 'code_challenge', OAuth2PkceChallenge(VERIFIER),
    'code_challenge_method', 'S256', 'state', 'xyz']), '', '', ''), r));
  Check(PosEx('internal reason', r.Body) = 0, 'the reason is only logged');
  Check(not FindNameValue(r.Headers, 'LOCATION:', cb) or
        (cb = ''), 'never redirected');
  result := r.Status;
end;

function TTestOAuth2Clients.Approve(Server: TOAuth2Server;
  const Subject: RawUtf8; out Code: RawUtf8): boolean;
var
  url: RawUtf8;
begin
  url := Server.ApproveAuthorization(fPending.Id, Subject, 'read');
  Code := OAuth2FormValue(copy(url, PosExChar('?', url) + 1, maxInt), 'code');
  result := Code <> '';
end;

function TTestOAuth2Clients.Token(Server: TOAuth2Server;
  const Form: array of RawUtf8; out Tokens: TOAuth2TokenResponse): integer;
var
  r: TOAuth2ServerResponse;
  desc: RawUtf8;
begin
  Check(Server.Process(OAuth2ServerRequest('POST', '/oauth/token',
    OAuth2Form(Form), 'application/x-www-form-urlencoded', ''), r));
  result := r.Status;
  if result = HTTP_SUCCESS then
    Check(OAuth2ParseTokenJson(r.Body, Tokens, desc) = oeNone);
end;

function TTestOAuth2Clients.Login(Server: TOAuth2Server;
  const ClientId, Subject: RawUtf8; out Tokens: TOAuth2TokenResponse): boolean;
var
  code: RawUtf8;
begin
  result := CheckEqual(Authorize(Server, ClientId), HTTP_SUCCESS, 'authorize') and
    Check(Approve(Server, Subject, code), 'approve') and
    CheckEqual(Token(Server, ['grant_type', 'authorization_code', 'client_id',
      ClientId, 'code', code, 'redirect_uri', DOC_CB, 'code_verifier',
      VERIFIER], Tokens), HTTP_SUCCESS, 'exchange');
end;

function TTestOAuth2Clients.Refresh(Server: TOAuth2Server;
  const ClientId: RawUtf8; var Tokens: TOAuth2TokenResponse): integer;
var
  new: TOAuth2TokenResponse;
begin
  result := Token(Server, ['grant_type', 'refresh_token', 'client_id', ClientId,
    'refresh_token', Tokens.RefreshToken], new);
  if result = HTTP_SUCCESS then
    Tokens := new;
end;

procedure TTestOAuth2Clients.RedirectUris;
var
  s: TOAuth2ServerSettings;
  server: TOAuth2Server;
  r: TOAuth2ServerResponse;

  function Registered(const Redirect: RawUtf8): boolean;
  begin
    Check(server.Process(OAuth2ServerRequest('POST', '/oauth/register',
      '{"redirect_uris":["' + Redirect + '"],' +
      '"token_endpoint_auth_method":"none"}', JSON_CONTENT_TYPE, ''), r));
    result := r.Status = HTTP_CREATED;
  end;

begin
  s := OAuth2ServerSettings(ISSUER_A);
  s.Resources := TRawUtf8DynArrayFrom([RESOURCE]);
  s.DynamicRegistration := true;
  s.RedirectAllowlist := OAuth2AiRedirectUris;
  server := TOAuth2Server.Create(s, OAuth2JwtHS256('a test secret'));
  try
    Check(Registered('https://claude.ai/api/mcp/auth_callback'));
    Check(Registered('https://chatgpt.com/connector_platform_oauth_redirect'));
    Check(Registered('https://chatgpt.com/connector/oauth/abc123'));
    Check(Registered('https://vscode.dev/redirect'));
    Check(Registered('http://127.0.0.1:33418/'), 'VS Code, any port');
    Check(Registered('http://localhost:50123/callback'), 'Claude Code');
    Check(Registered('http://127.0.0.1:50123/callback'));
    Check(Registered('https://www.cursor.com/agents/mcp/oauth/callback'));
    Check(not Registered('https://claude.ai/other'));
    Check(not Registered('https://claude.ai.evil.example/api/mcp/auth_callback'));
    Check(not Registered('https://chatgpt.com/connector/oauth/../../evil'));
    Check(not Registered('https://evil.example/callback'));
    Check(not Registered('http://localhost:50123/other'));
  finally
    server.Free;
  end;
end;

procedure TTestOAuth2Clients.PublicAddresses;

  procedure Test(const Ips: array of RawUtf8; Expected: boolean);
  var
    i: PtrInt;
  begin
    for i := 0 to high(Ips) do
      Check(OAuth2IsPublicIP(Ips[i]) = Expected, Utf8ToString(Ips[i]));
  end;

begin
  Test(['1.1.1.1', '8.8.8.8', '9.255.255.255', '11.0.0.1', '100.63.255.255',
    '100.128.0.1', '126.0.0.1', '128.0.0.1', '169.253.1.1', '169.255.1.1',
    '172.15.255.255', '172.32.0.1', '192.0.1.1', '192.167.1.1', '192.169.1.1',
    '198.17.1.1', '198.20.0.1', '203.0.112.1', '223.255.255.255',
    '2606:4700:4700::1111', '2001:4860:4860::8888', '2a00:1450::1'], true);
  Test(['', '0.0.0.0', '0.1.2.3', '10.0.0.1', '10.255.255.255', '100.64.0.1',
    '100.127.255.255', '127.0.0.1', '127.255.255.255', '169.254.169.254',
    '172.16.0.1', '172.31.255.255', '192.0.0.1', '192.0.2.1', '192.88.99.1',
    '192.168.1.1', '198.18.0.1', '198.19.255.255', '198.51.100.1',
    '203.0.113.1', '224.0.0.1', '239.1.1.1', '240.0.0.1', '255.255.255.255',
    '::', '::1', '::ffff:127.0.0.1', '::ffff:8.8.8.8', '::127.0.0.1',
    '64:ff9b::7f00:1', '100::1', '2001::1', '2001:db8::1', '2002:7f00:1::',
    'fc00::1', 'fd12:3456::1', 'fe80::1', 'fec0::1', 'ff02::1', '3fff::1',
    '4000::1',
    // not addresses, or not in their canonical form
    'localhost', 'example.com', '1.2.3', '1.2.3.4.5', '256.1.1.1', '2130706433',
    '0x7f.0.0.1', '1.1.1.1 ', '1.1.1.1/8', '1.1.1.1:80', '1.1.1.1,10.0.0.1',
    '[2606:4700::1]', '2606:4700::1%eth0'], false);
end;

procedure TTestOAuth2Clients.DocumentUrl;

  procedure Test(const Urls: array of RawUtf8; Expected: boolean);
  var
    i: PtrInt;
  begin
    for i := 0 to high(Urls) do
      Check((OAuth2ClientDocumentUrlError(Urls[i]) = '') = Expected,
        Utf8ToString(Urls[i]));
  end;

begin
  Test([DOC, 'https://a.b.example.com/x', 'https://chatgpt.com/oauth/client.json',
    'https://example.com/a/', 'https://example.xn--p1ai/x',
    'https://1.example.com/x', 'https://example.com/a%20b'], true);
  Test(['', 'client', 'http://example.com/x', 'HTTPS://example.com/x',
    'https://example.com', 'https://example.com/', 'https://Example.com/x',
    'https://example.com:443/x', 'https://example.com:8443/x',
    'https://user@example.com/x', 'https://user:pw@example.com/x',
    'https://example.com/x?y=1', 'https://example.com/x#y',
    'https://example.com/../x', 'https://example.com/a/./x',
    'https://example.com/%2e%2E/x', 'https://example.com/a b',
    'https://example.com/a'#13#10'b', 'https://example.com/a\b',
    'https://localhost/x', 'https://intranet/x', 'https://example.com./x',
    'https://.example.com/x', 'https://a..example.com/x',
    'https://-a.example.com/x', 'https://127.0.0.1/x', 'https://2130706433/x',
    'https://0x7f.0.0.1/x', 'https://1.2.3/x', 'https://[::1]/x',
    'https:///x', 'https://example.com/' + Many('a', 512)], false);
end;

procedure TTestOAuth2Clients.DocumentParsing;
var
  c: TOAuth2ClientInfo;
  reason: RawUtf8;

  procedure Test(const Json: RawUtf8; Expected: TOAuth2ClientDocumentResult);
  begin
    Finalize(c);
    FillCharFast(c, SizeOf(c), 0);
    reason := '';
    Check(OAuth2ClientDocumentParse(DOC, Json, c, reason) = Expected,
      Utf8ToString(Json));
    Check((reason = '') = (Expected = ocdValid), 'reason');
  end;

begin
  Test(Document, ocdValid);
  CheckEqual(c.ClientId, DOC);
  CheckEqual(c.Name, 'Client');
  CheckEqual(c.SecretHash, '');
  Check(c.AuthMethod = oamNone);
  Check(c.GrantTypes = [ogtAuthorizationCode, ogtRefreshToken]);
  Check(c.IsDynamic);
  CheckEqual(length(c.RedirectUris), 1);
  CheckEqual(c.RedirectUris[0], DOC_CB);
  // members which are not used, or null
  Test(Document(',"scope":"admin","logo_uri":"https://x/y","x":{"y":[1]},' +
    '"token_endpoint_auth_method":null'), ocdValid);
  Check(c.Scopes = nil, 'scope is not used');
  // the client_id
  Test('{"client_id":"https://client.example/other","redirect_uris":["' +
    DOC_CB + '"]}', ocdMismatch);
  Test('{"client_id":"https://CLIENT.example/oauth/client.json",' +
    '"redirect_uris":["' + DOC_CB + '"]}', ocdMismatch);
  Test('{"redirect_uris":["' + DOC_CB + '"]}', ocdInvalid);
  Test('{"client_id":1,"redirect_uris":["' + DOC_CB + '"]}', ocdInvalid);
  Test('', ocdInvalid);
  Test('[]', ocdInvalid);
  Test('null', ocdInvalid);
  Test('"text"', ocdInvalid);
  Test('<html></html>', ocdInvalid);
  Test(copy(Document, 1, 60), ocdInvalid);
  Test(Document + ' x', ocdInvalid);
  Test('{"client_id":"x"}{}', ocdInvalid);
  Test('{client_id:"x"}', ocdInvalid);
  Test(' ' + Document + #13#10, ocdValid);
  Test('{"Client_ID":"' + DOC + '","redirect_uris":["' + DOC_CB + '"]}',
    ocdInvalid);
  Check(OAuth2ClientDocumentParse('https://127.0.0.1/x', Document, c, reason) =
    ocdInvalid, 'invalid URL');
  // the authentication
  Test(Document(',"token_endpoint_auth_method":"none"'), ocdValid);
  Test(Document(',"token_endpoint_auth_methods_supported":["private_key_jwt",' +
    '"none"]'), ocdValid);
  Test(Document(',"token_endpoint_auth_method":"private_key_jwt",' +
    '"token_endpoint_auth_methods_supported":["private_key_jwt","none"]'),
    ocdValid);
  Test(Document(',"client_secret":"x"'), ocdInvalid);
  Test(Document(',"client_secret":null'), ocdInvalid);
  Test(Document(',"client_secret_expires_at":0'), ocdInvalid);
  Test(Document(',"token_endpoint_auth_method":"client_secret_basic"'),
    ocdInvalid);
  Test(Document(',"token_endpoint_auth_method":"private_key_jwt"'), ocdInvalid);
  Test(Document(',"token_endpoint_auth_method":"none",' +
    '"token_endpoint_auth_methods_supported":["private_key_jwt"]'), ocdInvalid);
  Test(Document(',"token_endpoint_auth_methods_supported":["none",' +
    '"client_secret_post"]'), ocdInvalid);
  Test(Document(',"token_endpoint_auth_methods_supported":"none"'), ocdInvalid);
  Test(Document(',"token_endpoint_auth_method":["none"]'), ocdInvalid);
  // the redirect URIs
  Test(Document('', '"cursor://anysphere/cb","' + DOC_CB + '"'), ocdValid);
  CheckEqual(length(c.RedirectUris), 1, 'private scheme ignored');
  Test(Document('', '"http://localhost/cb","http://127.0.0.1/cb"'), ocdValid);
  CheckEqual(length(c.RedirectUris), 2);
  Test(Document('', '"cursor://anysphere/cb"'), ocdInvalid);
  Test(Document('', '"http://client.example/cb"'), ocdInvalid);
  Test(Document('', '"javascript:alert(1)"'), ocdInvalid);
  Test(Document('', ''), ocdInvalid);
  Test(Document('', '1'), ocdInvalid);
  Test('{"client_id":"' + DOC + '"}', ocdInvalid);
  Test('{"client_id":"' + DOC + '","redirect_uris":"' + DOC_CB + '"}',
    ocdInvalid);
  // the grant and response types
  Test(Document(',"grant_types":["authorization_code"]'), ocdValid);
  Check(c.GrantTypes = [ogtAuthorizationCode]);
  Test(Document(',"grant_types":["authorization_code","refresh_token",' +
    '"client_credentials","urn:x"],"response_types":["code"]'), ocdValid);
  Check(c.GrantTypes = [ogtAuthorizationCode, ogtRefreshToken]);
  Test(Document(',"grant_types":["client_credentials"]'), ocdInvalid);
  Test(Document(',"grant_types":[]'), ocdInvalid);
  Test(Document(',"response_types":["token"]'), ocdInvalid);
  // the name
  Test('{"client_id":"' + DOC + '","redirect_uris":["' + DOC_CB + '"]}',
    ocdValid);
  CheckEqual(c.Name, 'client.example', 'the host by default');
  Test('{"client_id":"' + DOC + '","client_name":"a\nb","redirect_uris":["' +
    DOC_CB + '"]}', ocdInvalid);
  Test('{"client_id":"' + DOC + '","client_name":"' + Many('n', 101) +
    '","redirect_uris":["' + DOC_CB + '"]}', ocdInvalid);
end;

procedure TTestOAuth2Clients.RateLimiter;
var
  limiter: TOAuth2RateLimiter;
  i, refused: integer;
begin
  limiter := TOAuth2RateLimiter.Create;
  try
    for i := 1 to 5 do
      Check(limiter.Accept('a', 5, 1000));
    Check(not limiter.Accept('a', 5, 1000));
    Check(not limiter.Accept('a', 5, 59999), 'same minute');
    Check(limiter.Accept('a', 5, 60000), 'next minute');
    for i := 1 to 100 do
      Check(limiter.Accept('b', 0, 1000), 'no limit');
    // other keys: a shared slot is possible, but rare
    refused := 0;
    for i := 1 to 100 do
      if not limiter.Accept(UInt32ToUtf8(i), 1, 1000) then
        inc(refused);
    Check(refused < 5, 'keys are independent');
  finally
    limiter.Free;
  end;
end;

procedure TTestOAuth2Clients.Resolver;
var
  https: TOAuth2FakeHttps;
  docs: TOAuth2ClientDocuments;
  c: TOAuth2ClientInfo;
  seconds, i: integer;
  reason: RawUtf8;

  procedure NewDocs(const Hosts: array of RawUtf8);
  begin
    docs.Free;
    https := TOAuth2FakeHttps.Create;
    https.Response.Status := HTTP_SUCCESS;
    https.Response.Body := Document;
    docs := TOAuth2ClientDocuments.Create(Hosts, https);
  end;

  function Get(const ClientId: RawUtf8 = DOC;
    const IP: RawUtf8 = ''): TOAuth2ClientDocumentResult;
  begin
    result := docs.Resolve(ClientId, IP, c, seconds, reason);
  end;

  procedure Cache(const Headers: RawUtf8; Expected: integer);
  begin
    https.Response.Headers := 'HTTP/1.1 200 OK'#13#10 + Headers + #13#10#13#10;
    Check(Get = ocdValid);
    CheckEqual(seconds, Expected, Headers);
  end;

begin
  docs := nil;
  try
    NewDocs([]);
    docs.MaxPerUrl := 0;
    docs.MaxPerHost := 0;
    Check(Get = ocdValid);
    CheckEqual(https.LastHost, 'client.example');
    CheckEqual(https.LastTarget, '/oauth/client.json');
    CheckEqual(c.ClientId, DOC);
    // how long it is used
    CheckEqual(seconds, 3600, 'default');
    Cache('Cache-Control: max-age=1000', 1000);
    Cache('cache-control: public, Max-Age=2000, immutable', 2000);
    Cache('Cache-Control: max-age=1', 300);
    Cache('Cache-Control: max-age=-1', 300);
    Cache('Cache-Control: max-age=99999999999999', 86400);
    Cache('Cache-Control: max-age=abc', 3600);
    Cache('Cache-Control: max-age=5000, no-store', 300);
    Cache('Cache-Control: no-cache', 300);
    Cache('Cache-Control: s-maxage=1', 3600);
    // the outcomes
    https.Response.Status := HTTP_NOTFOUND;
    Check(Get = ocdUnavailable, '404');
    CheckEqual(seconds, 0);
    https.Response.Status := HTTP_FOUND;
    Check(Get = ocdUnavailable, 'a redirection is not followed');
    https.Response.Status := 0;
    https.Response.Failure := ohfTimeout;
    Check(Get = ocdUnavailable, 'timeout');
    https.Response.Failure := ohfNotPublic;
    Check(Get = ocdInvalid, 'internal address');
    https.Response.Failure := ohfTooLarge;
    Check(Get = ocdInvalid, 'too large');
    // an invalid URL is never fetched
    i := https.Calls;
    Check(Get('https://127.0.0.1/x') = ocdInvalid);
    Check(Get('http://client.example/x') = ocdInvalid);
    CheckEqual(https.Calls, i);
    // the allowed hosts
    NewDocs(['client.example', '.sub.example']);
    Check(Get = ocdValid);
    Check(Get('https://a.sub.example/x') = ocdMismatch, 'fetched');
    CheckEqual(https.Calls, 2);
    Check(Get('https://sub.example/x') = ocdInvalid);
    Check(Get('https://asub.example/x') = ocdInvalid);
    Check(Get('https://a.client.example/x') = ocdInvalid);
    Check(Get('https://other.example/x') = ocdInvalid);
    CheckEqual(https.Calls, 2);
    try
      TOAuth2ClientDocuments.Create(['https://client.example']).Free;
      Check(false, 'not a host');
    except
      on E: EOAuth2Server do
        Check(true);
    end;
    // the limits, even if a new minute starts during the loop
    NewDocs([]);
    for i := 1 to 11 do
      Get;
    Check((https.Calls >= 5) and (https.Calls <= 10), 'per URL');
    NewDocs([]);
    for i := 1 to 21 do
      Get('https://client.example/' + UInt32ToUtf8(i), '1.2.3.4');
    Check((https.Calls >= 10) and (https.Calls <= 20), 'per remote IP');
    Check(Get('https://client.example/other', '1.2.3.5') = ocdMismatch,
      'another remote IP');
    NewDocs([]);
    for i := 1 to 121 do
      Get('https://client.example/' + UInt32ToUtf8(i));
    Check((https.Calls >= 55) and (https.Calls <= 120), 'per host');
    CheckEqual(reason, 'too many fetches');
    Check(Get('https://other.example/x') = ocdMismatch, 'another host');
  finally
    docs.Free;
  end;
end;

function TTestOAuth2Clients.OnHttps(Ctxt: THttpServerRequestAbstract): cardinal;
begin
  inc(fHttpCalls);
  fHttpHost := Ctxt.Host;
  fHttpAgent := Ctxt.UserAgent;
  result := HTTP_SUCCESS;
  Ctxt.OutContentType := JSON_CONTENT_TYPE;
  if Ctxt.Url = '/doc' then
  begin
    Ctxt.OutContent := Document;
    Ctxt.OutCustomHeaders := 'Cache-Control: max-age=700';
  end
  else if Ctxt.Url = '/redirect' then
  begin
    Ctxt.OutCustomHeaders := 'Location: /doc';
    result := HTTP_FOUND;
  end
  else if Ctxt.Url = '/limit' then
    Ctxt.OutContent := Many(' ', 5120)
  else if Ctxt.Url = '/large' then
    Ctxt.OutContent := Many(' ', 5121)
  else if Ctxt.Url = '/headers' then
    Ctxt.OutCustomHeaders := 'X-Large: ' + Many('x', 17000)
  else if Ctxt.Url = '/slow' then
  begin
    SleepHiRes(1500);
    Ctxt.OutContent := Document;
  end
  else
    result := HTTP_NOTFOUND;
end;

procedure TTestOAuth2Clients.LocalHttps;
var
  http: THttpServer;
  https: TOAuth2LocalHttps;
  r: TOAuth2HttpsResponse;
  start: Int64;

  procedure Refused(Expected: TOAuth2HttpsFailure; const Msg: string);
  begin
    r := https.Get('client.example', '/doc');
    CheckEqual(r.Status, 0, StringToUtf8(Msg));
    CheckEqual(ord(r.Failure), ord(Expected), StringToUtf8(Msg));
    CheckEqual(r.Body, '');
  end;

begin
  http := THttpServer.Create('127.0.0.1:' + HTTPS_PORT, nil, nil, 'https', 2,
    0, [hsoEnableTls]);
  try
    http.OnRequest := OnHttps;
    http.WaitStartedHttps(30);
    https := TOAuth2LocalHttps.CreateLocal(HTTPS_PORT, {ignorecert=}true);
    try
      r := https.Get('client.example', '/doc');
      CheckEqual(r.Status, HTTP_SUCCESS, 'fetched');
      Check(r.Failure = ohfNone);
      CheckEqual(r.Body, Document);
      Check(PosEx('max-age=700', r.Headers) > 0, 'headers');
      CheckEqual(fHttpHost, 'client.example:' + HTTPS_PORT, 'Host');
      CheckEqual(fHttpAgent, 'mORMot-OAuth2', 'User-Agent');
      r := https.Get('client.example', '/none');
      CheckEqual(r.Status, HTTP_NOTFOUND);
      CheckEqual(r.Body, '', 'the body of an error is not returned');
      fHttpCalls := 0;
      r := https.Get('client.example', '/redirect');
      CheckEqual(r.Status, HTTP_FOUND);
      CheckEqual(fHttpCalls, 1, 'not followed');
      r := https.Get('client.example', '/limit');
      CheckEqual(length(r.Body), 5120);
      r := https.Get('client.example', '/large');
      CheckEqual(r.Status, 0);
      Check(r.Failure = ohfTooLarge, 'body');
      https.MaxSize := 5121;
      r := https.Get('client.example', '/large');
      CheckEqual(length(r.Body), 5121);
      r := https.Get('client.example', '/headers');
      CheckEqual(r.Status, 0);
      Check(r.Failure = ohfTooLarge, 'headers');
      https.TimeoutMS := 400;
      start := GetTickCount64;
      r := https.Get('client.example', '/slow');
      CheckEqual(r.Status, 0);
      Check(r.Failure = ohfTimeout, 'slow');
      Check(GetTickCount64 - start < 1400, 'total time');
      https.TimeoutMS := 5000;
      // an internal address: never connected, even among public ones
      fHttpCalls := 0;
      https.AllowLoopback := false;
      Refused(ohfNotPublic, 'loopback');
      https.Addresses := TRawUtf8DynArrayFrom(['1.1.1.1', '127.0.0.1']);
      Refused(ohfNotPublic, 'a single internal address');
      https.Addresses := nil;
      Refused(ohfNotResolved, 'unknown host');
      CheckEqual(fHttpCalls, 0);
    finally
      https.Free;
    end;
    // the certificate is self-signed
    https := TOAuth2LocalHttps.CreateLocal(HTTPS_PORT, {ignorecert=}false);
    try
      Refused(ohfCertificate, 'self-signed');
      CheckEqual(fHttpCalls, 0, 'nothing was sent');
    finally
      https.Free;
    end;
  finally
    http.Free;
  end;
  // nothing listens any more
  https := TOAuth2LocalHttps.CreateLocal(HTTPS_PORT, true);
  try
    https.TimeoutMS := 1000;
    r := https.Get('client.example', '/doc');
    CheckEqual(r.Status, 0);
    Check(r.Failure in [ohfConnection, ohfTimeout], 'no server');
  finally
    https.Free;
  end;
end;

procedure TTestOAuth2Clients.Deadline;
var
  drip: TOAuth2DripThread;
  https: TOAuth2LocalHttps;
  r: TOAuth2HttpsResponse;
  start: Int64;
begin
  // one byte each 20 ms: only the watchdog can end this handshake
  drip := TOAuth2DripThread.Create;
  https := TOAuth2LocalHttps.CreateLocal(DRIP_PORT, true);
  try
    https.TimeoutMS := 500;
    start := GetTickCount64;
    r := https.Get('client.example', '/doc');
    start := GetTickCount64 - start;
    CheckEqual(r.Status, 0);
    Check(r.Failure = ohfTimeout, 'deadline');
    Check((start >= 450) and (start < 3000), 'total time');
  finally
    https.Free;
    drip.Free;
  end;
end;

procedure TTestOAuth2Clients.CheckDocuments(const Store: IOAuth2Store);
var
  server: TOAuth2Server;
  fake: TOAuth2FakeResolver;
  resolver: IOAuth2ClientResolver;
  t: TOAuth2TokenResponse;
  c: TOAuth2ClientInfo;
  r: TOAuth2ServerResponse;
  code: RawUtf8;
  outcome: TOAuth2ClientDocumentResult;

  function Advertised: boolean;
  begin
    Check(server.Process(OAuth2ServerRequest('GET',
      '/.well-known/oauth-authorization-server', '', '', ''), r));
    result := PosEx('"client_id_metadata_document_supported":true', r.Body) > 0;
  end;

begin
  fNow := T0;
  fake := TOAuth2FakeResolver.Create;
  resolver := fake;
  fake.Outcome := ocdValid;
  fake.Json := Document;
  fake.Seconds := 600;
  server := NewServer(ISSUER_A, Store);
  try
    // without any resolver, as before
    Check(not Advertised);
    CheckEqual(Authorize(server, DOC), HTTP_BADREQUEST, 'no resolver');
    server.ClientResolver := resolver;
    Check(Advertised);
    // a fetch for the first authorization only
    if not Check(Login(server, DOC, 'alice', t)) then
      exit;
    CheckEqual(fPending.ClientName, 'Client');
    Check(fPending.ClientIsDocument);
    CheckEqual(fake.Calls, 1);
    CheckEqual(Refresh(server, DOC, t), HTTP_SUCCESS);
    CheckEqual(Authorize(server, DOC), HTTP_SUCCESS);
    CheckEqual(fake.Calls, 1, 'cached');
    CheckEqual(Authorize(server, DOC, 'https://evil.example/cb'),
      HTTP_BADREQUEST, 'redirect_uri of the document');
    // no fetch from another endpoint, whatever the client_id
    fNow := T0 + 601;
    CheckEqual(Refresh(server, DOC, t), HTTP_SUCCESS, 'expired document');
    Check(Token(server, ['grant_type', 'refresh_token', 'client_id',
      'https://client.example/unknown', 'refresh_token', 'x'], t) >=
      HTTP_BADREQUEST);
    CheckEqual(fake.Calls, 1, 'token endpoint');
    // expired: fetched again
    fake.Json := StringReplaceAll(Document, 'Client', 'Renamed');
    CheckEqual(Authorize(server, DOC), HTTP_SUCCESS);
    CheckEqual(fake.Calls, 2);
    CheckEqual(fPending.ClientName, 'Renamed');
    // unavailable: the stored document is used, but not for ever
    if not Check(Login(server, DOC, 'alice', t)) then
      exit;
    fNow := fNow + 601;
    fake.Outcome := ocdUnavailable;
    CheckEqual(Authorize(server, DOC), HTTP_SUCCESS, 'stale');
    CheckEqual(fake.Calls, 3);
    CheckEqual(Authorize(server, 'https://client.example/new'),
      HTTP_UNAVAILABLE, 'never fetched');
    fNow := fNow + 7 * SecsPerDay;
    CheckEqual(Authorize(server, DOC), HTTP_UNAVAILABLE, 'too old');
    CheckEqual(Refresh(server, DOC, t), HTTP_SUCCESS, 'its grants are kept');
    // invalid: no authorization, even once unavailable again
    fake.Outcome := ocdInvalid;
    CheckEqual(Authorize(server, DOC), HTTP_BADREQUEST, 'invalid');
    fake.Outcome := ocdUnavailable;
    CheckEqual(Authorize(server, DOC), HTTP_UNAVAILABLE, 'not the old copy');
    CheckEqual(Refresh(server, DOC, t), HTTP_SUCCESS, 'its grants are kept');
    fake.Outcome := ocdInvalid;
    CheckEqual(Authorize(server, 'https://client.example/new'), HTTP_BADREQUEST);
    Check(not Store.GetClient('https://client.example/new', c), 'not stored');
    // valid again
    fake.Outcome := ocdValid;
    CheckEqual(Authorize(server, DOC), HTTP_SUCCESS, 'valid again');
    Check(Approve(server, 'alice', code));
    // a slow answer never replaces the one of a later request
    fNow := fNow + 601;
    Check(Store.GetClient(DOC, fake.Meanwhile));
    fake.Meanwhile.Name := 'Later';
    fake.Meanwhile.DocumentFetchedAt := fNow + 1;
    fake.Meanwhile.DocumentExpiresAt := fNow + 600;
    fake.MeanwhileStore := Store;
    CheckEqual(Authorize(server, DOC), HTTP_SUCCESS);
    CheckEqual(fPending.ClientName, 'Later', 'valid');
    for outcome := ocdUnavailable to ocdMismatch do
    begin
      fNow := fNow + 601;
      fake.Meanwhile.DocumentFetchedAt := fNow + 1;
      fake.Meanwhile.DocumentExpiresAt := fNow + 600;
      fake.MeanwhileStore := Store;
      fake.Outcome := outcome;
      CheckEqual(Authorize(server, DOC), HTTP_SUCCESS, 'later one kept');
    end;
    CheckEqual(Refresh(server, DOC, t), HTTP_SUCCESS, 'nothing revoked');
    // nor uses a copy found invalid by another request
    fNow := fNow + 601;
    fake.Outcome := ocdUnavailable;
    fake.Meanwhile.DocumentFetchedAt := 1;
    fake.Meanwhile.DocumentExpiresAt := 1;
    fake.MeanwhileStore := Store;
    CheckEqual(Authorize(server, DOC), HTTP_UNAVAILABLE, 'found invalid');
    // nor restores a client deleted by another request
    fake.Outcome := ocdValid;
    CheckEqual(Authorize(server, DOC), HTTP_SUCCESS);
    fNow := fNow + 601;
    fake.MeanwhileDelete := true;
    fake.MeanwhileStore := Store;
    CheckEqual(Authorize(server, DOC), HTTP_UNAVAILABLE, 'deleted');
    Check(not Store.GetClient(DOC, c), 'not restored');
    if not Check(Login(server, DOC, 'alice', t)) then
      exit;
    // the document of someone else: its grants and codes are revoked
    fNow := fNow + 601;
    fake.Outcome := ocdMismatch;
    CheckEqual(Authorize(server, DOC), HTTP_BADREQUEST, 'mismatch');
    Check(Refresh(server, DOC, t) >= HTTP_BADREQUEST, 'grants revoked');
    Check(not Store.GetClient(DOC, c));
    // a registered client is never fetched, even if its client_id is an URL
    server.AddClient('https://static.example/app', '', oamNone,
      [ogtAuthorizationCode], [DOC_CB], [], 'Static');
    fake.Calls := 0;
    CheckEqual(Authorize(server, 'https://static.example/app'), HTTP_SUCCESS);
    Check(not fPending.ClientIsDocument);
    CheckEqual(Authorize(server, 'unknown'), HTTP_BADREQUEST);
    CheckEqual(fake.Calls, 0);
  finally
    server.Free;
  end;
end;

procedure TTestOAuth2Clients.DocumentsInMemory;
begin
  CheckDocuments(TOAuth2MemoryStore.Create);
end;

procedure TTestOAuth2Clients.DocumentsInOrm;
begin
  CheckDocuments(TOAuth2FailingOrmStore.CreateInMemory);
end;

procedure TTestOAuth2Clients.CheckIssuers(const Store: IOAuth2Store);
var
  a, b: TOAuth2Server;
  t: TOAuth2TokenResponse;
  r: TOAuth2ServerResponse;
  code, id: RawUtf8;

  procedure Revoke(Server: TOAuth2Server);
  begin
    Check(Server.Process(OAuth2ServerRequest('POST', '/oauth/revoke',
      OAuth2Form(['client_id', 'app', 'token', t.RefreshToken]),
      'application/x-www-form-urlencoded', ''), r));
  end;

begin
  fNow := T0;
  a := NewServer(ISSUER_A, Store);
  b := NewServer(ISSUER_B, Store);
  try
    a.AddClient('app', '', oamNone, [ogtAuthorizationCode, ogtRefreshToken],
      [DOC_CB], [], 'App');
    // a request of one server can't be approved by the other
    CheckEqual(Authorize(a, 'app'), HTTP_SUCCESS);
    id := fPending.Id;
    Check(not b.GetPendingAuthorization(id, fPending));
    CheckEqual(b.ApproveAuthorization(id, 'alice', 'read'), '');
    CheckEqual(b.DenyAuthorization(id), '');
    Check(a.GetPendingAuthorization(id, fPending), 'left as it was');
    // nor its code exchanged - which does not use it up
    Check(Approve(a, 'alice', code));
    CheckEqual(Token(b, ['grant_type', 'authorization_code', 'client_id',
      'app', 'code', code, 'redirect_uri', DOC_CB, 'code_verifier',
      VERIFIER], t), HTTP_BADREQUEST, 'code of the other server');
    CheckEqual(Token(a, ['grant_type', 'authorization_code', 'client_id',
      'app', 'code', code, 'redirect_uri', DOC_CB, 'code_verifier',
      VERIFIER], t), HTTP_SUCCESS);
    // nor its refresh token used or revoked
    id := t.RefreshToken;
    CheckEqual(Refresh(b, 'app', t), HTTP_BADREQUEST, 'refresh');
    Revoke(b);
    CheckEqual(Refresh(a, 'app', t), HTTP_SUCCESS, 'not revoked');
    // a replay on the other server revokes nothing
    code := t.RefreshToken;
    t.RefreshToken := id;
    CheckEqual(Refresh(b, 'app', t), HTTP_BADREQUEST, 'replay');
    t.RefreshToken := code;
    CheckEqual(Refresh(a, 'app', t), HTTP_SUCCESS, 'still not revoked');
    Revoke(a);
    CheckEqual(Refresh(a, 'app', t), HTTP_BADREQUEST, 'revoked');
  finally
    b.Free;
    a.Free;
  end;
end;

procedure TTestOAuth2Clients.IssuersSharingStore;
begin
  CheckIssuers(TOAuth2MemoryStore.Create);
  CheckIssuers(TOAuth2FailingOrmStore.CreateInMemory);
end;

procedure TTestOAuth2Clients.CheckSubjectGrants(const Store: IOAuth2Store);
var
  server: TOAuth2Server;
  t1, t2, t3: TOAuth2TokenResponse;
  grants: TOAuth2GrantDynArray;
begin
  fNow := T0;
  server := NewServer(ISSUER_A, Store);
  try
    server.AddClient('app', '', oamNone, [ogtAuthorizationCode,
      ogtRefreshToken], [DOC_CB], [], 'App');
    Check(server.SubjectGrants('alice') = nil);
    if not (Login(server, 'app', 'alice', t1) and
            Login(server, 'app', 'alice', t2) and
            Login(server, 'app', 'bob', t3)) then
      exit;
    grants := server.SubjectGrants('alice');
    CheckEqual(length(grants), 2);
    CheckEqual(length(server.SubjectGrants('bob')), 1);
    Check(server.SubjectGrants('Alice') = nil);
    Check(server.SubjectGrants('') = nil);
    if length(grants) <> 2 then
      exit;
    CheckEqual(grants[0].ClientId, 'app');
    CheckEqual(OAuth2ScopeJoin(grants[0].Scopes), 'read');
    // a user only revokes its own grants
    Check(not server.RevokeSubjectGrant('bob', grants[0].Id));
    Check(not server.RevokeSubjectGrant('', grants[0].Id));
    Check(not server.RevokeSubjectGrant('alice', 'unknown'));
    CheckEqual(length(server.SubjectGrants('alice')), 2);
    Check(server.RevokeSubjectGrant('alice', grants[0].Id));
    Check(not server.RevokeSubjectGrant('alice', grants[0].Id), 'once');
    CheckEqual(length(server.SubjectGrants('alice')), 1);
    Check((Refresh(server, 'app', t1) = HTTP_SUCCESS) xor
          (Refresh(server, 'app', t2) = HTTP_SUCCESS), 'one of them');
    CheckEqual(Refresh(server, 'app', t3), HTTP_SUCCESS, 'bob is not concerned');
    // an expired grant is not listed
    fNow := fNow + 366 * SecsPerDay;
    Check(server.SubjectGrants('alice') = nil, 'expired');
  finally
    server.Free;
  end;
end;

procedure TTestOAuth2Clients.ConnectedApplications;
begin
  CheckSubjectGrants(TOAuth2MemoryStore.Create);
  CheckSubjectGrants(TOAuth2FailingOrmStore.CreateInMemory);
end;


end.
