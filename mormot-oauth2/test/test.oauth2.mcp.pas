unit test.oauth2.mcp;

// - tests of mormot.ext.oauth2.mcp with the TMcpServer of mormot2-ai
// - in its own test program, since the other tests do not need this library

{$I mormot.defines.inc}

interface

uses
  sysutils,
  mormot.core.base,
  mormot.core.os,
  mormot.core.unicode,
  mormot.core.text,
  mormot.core.test,
  mormot.net.http,
  mormot.net.server,
  mormot.ext.oauth2,
  mormot.ext.oauth2.client,
  mormot.ext.oauth2.server,
  mormot.ext.oauth2.mcp,
  mormot.ai.mcp;

type
  TTestOAuth2Mcp = class(TSynTestCase)
  protected
    fServer: TOAuth2Server;
    fResource: TOAuth2ResourceServer;
    fPending: TOAuth2PendingAuthorization;
    fRefuse: RawUtf8;
    fVerified, fAsked: integer;
    procedure OnAuthorize(Sender: TOAuth2Server;
      const Pending: TOAuth2PendingAuthorization;
      const Request: TOAuth2ServerRequest;
      var Response: TOAuth2ServerResponse);
    function OnVerified(const Token: TOAuth2AccessToken;
      var Context: TMcpAuthContext): boolean;
    function OnHttp(Ctxt: THttpServerRequestAbstract): cardinal;
    procedure NewServer;
    function Login(const Subject, Resource: RawUtf8;
      out Token: TOAuth2TokenResponse): boolean;
    procedure CheckRefused(Mcp: TMcpServer; const Header: RawUtf8;
      Expected: TMcpTokenResult; const Msg: RawUtf8);
  public
    destructor Destroy; override;
  published
    procedure SameProcess;
    procedure ByIntrospection;
  end;

implementation

const
  MCP_PORT = '18088'; // fixed loopback port: no firewall prompt
  ISSUER = 'http://127.0.0.1:' + MCP_PORT;
  MCP = 'https://api.example.com/mcp';
  OTHER = 'https://api.example.com/other';
  APP_CB = 'https://app.example.com/cb';
  VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';


{ TTestOAuth2Mcp }

destructor TTestOAuth2Mcp.Destroy;
begin
  fResource.Free;
  fServer.Free;
  inherited Destroy;
end;

procedure TTestOAuth2Mcp.OnAuthorize(Sender: TOAuth2Server;
  const Pending: TOAuth2PendingAuthorization;
  const Request: TOAuth2ServerRequest; var Response: TOAuth2ServerResponse);
begin
  fPending := Pending;
  Response.Status := HTTP_SUCCESS;
end;

function TTestOAuth2Mcp.OnVerified(const Token: TOAuth2AccessToken;
  var Context: TMcpAuthContext): boolean;
begin
  inc(fVerified);
  Context.UserName := 'name of ' + Token.Subject;
  Context.Roles := TRawUtf8DynArrayFrom(['user']);
  result := Token.Subject <> fRefuse;
end;

function TTestOAuth2Mcp.OnHttp(Ctxt: THttpServerRequestAbstract): cardinal;
begin
  if Ctxt.Url = '/oauth/introspect' then
    inc(fAsked);
  result := fServer.Request(Ctxt);
end;

procedure TTestOAuth2Mcp.NewServer;
var
  s: TOAuth2ServerSettings;
begin
  FreeAndNil(fResource);
  FreeAndNil(fServer);
  fRefuse := '';
  fVerified := 0;
  fAsked := 0;
  s := OAuth2ServerSettings(ISSUER);
  s.Resources := TRawUtf8DynArrayFrom([MCP, OTHER]);
  s.ScopesSupported := TRawUtf8DynArrayFrom(['tools', 'admin']);
  s.IntrospectionClients := TRawUtf8DynArrayFrom(['api']);
  fServer := TOAuth2Server.Create(s,
    OAuth2JwtHS256('a test secret of at least 32 bytes long'));
  fServer.OnAuthorize := OnAuthorize;
  fServer.AddClient('app', '', oamNone, [ogtAuthorizationCode,
    ogtRefreshToken], [APP_CB], [], 'App');
  fServer.AddClient('api', 'api secret', oamSecretBasic,
    [ogtClientCredentials], [], []);
  fResource := fServer.NewResourceServer(MCP, ['tools', 'admin']);
  fServer.OnGrantRevoked := fResource.GrantRevoked;
end;

function TTestOAuth2Mcp.Login(const Subject, Resource: RawUtf8;
  out Token: TOAuth2TokenResponse): boolean;
var
  r: TOAuth2ServerResponse;
  url, desc: RawUtf8;
begin
  Check(fServer.Process(OAuth2ServerRequest('GET', '/oauth/authorize?' +
    OAuth2Form(['response_type', 'code', 'client_id', 'app', 'redirect_uri',
    APP_CB, 'code_challenge', OAuth2PkceChallenge(VERIFIER),
    'code_challenge_method', 'S256', 'scope', 'tools', 'resource', Resource]),
    '', '', ''), r));
  url := fServer.ApproveAuthorization(fPending.Id, Subject, 'tools');
  Check(fServer.Process(OAuth2ServerRequest('POST', '/oauth/token',
    OAuth2Form(['grant_type', 'authorization_code', 'client_id', 'app', 'code',
    OAuth2FormValue(copy(url, PosExChar('?', url) + 1, maxInt), 'code'),
    'redirect_uri', APP_CB, 'code_verifier', VERIFIER]),
    'application/x-www-form-urlencoded', ''), r));
  result := CheckEqual(r.Status, HTTP_SUCCESS, 'login') and
    Check(OAuth2ParseTokenJson(r.Body, Token, desc) = oeNone);
end;

procedure TTestOAuth2Mcp.CheckRefused(Mcp: TMcpServer; const Header: RawUtf8;
  Expected: TMcpTokenResult; const Msg: RawUtf8);
var
  ctx: TMcpAuthContext;
begin
  CheckEqual(ord(Mcp.Authorize(Header, ctx)), ord(Expected), Msg);
  Check(not ctx.IsAuthenticated, 'no context');
  CheckEqual(ctx.UserID, '');
  CheckEqual(ctx.UserName, '');
end;

procedure TTestOAuth2Mcp.SameProcess;
var
  mcp_: TMcpServer;
  verifier: TOAuth2McpVerifier;
  keep: IMcpTokenVerifier;
  ctx: TMcpAuthContext;
  t, u: TOAuth2TokenResponse;
begin
  NewServer;
  mcp_ := TMcpServer.Create;
  try
    verifier := TOAuth2McpVerifier.Create(fResource);
    keep := verifier;
    verifier.OnVerified := OnVerified;
    verifier.Protect(mcp_, ['tools']);
    // what the MCP server publishes
    CheckEqual(mcp_.AuthResource, MCP);
    CheckEqual(length(mcp_.AuthorizationServers), 1);
    CheckEqual(mcp_.AuthorizationServers[0], ISSUER);
    Check(PosEx(ISSUER, mcp_.ProtectedResourceMetadata) > 0, 'metadata');
    Check(PosEx('scope="tools"', mcp_.AuthChallenge(mtrMissing)) > 0);
    if not Login('alice', MCP, t) then
      exit;
    // a valid token
    CheckEqual(ord(mcp_.Authorize('Bearer ' + t.AccessToken, ctx)),
      ord(mtrValid));
    Check(ctx.IsAuthenticated);
    CheckEqual(ctx.UserID, 'alice');
    CheckEqual(ctx.UserName, 'name of alice');
    CheckEqual(length(ctx.Roles), 1);
    CheckEqual(OAuth2ScopeJoin(ctx.Scopes), 'tools');
    CheckEqual(ctx.Issuer, ISSUER);
    Check(ctx.ExpiresUnix > UnixTimeUtc);
    // refused ones
    CheckRefused(mcp_, '', mtrMissing, 'no header');
    CheckRefused(mcp_, 'Bearer garbage', mtrInvalid, 'garbage');
    CheckRefused(mcp_, 'Bearer ' + t.AccessToken + 'x', mtrInvalid, 'signature');
    CheckRefused(mcp_, 'Bearer ' + t.RefreshToken, mtrInvalid, 'refresh token');
    if Login('alice', OTHER, u) then
      CheckRefused(mcp_, 'Bearer ' + u.AccessToken, mtrInvalid, 'audience');
    CheckEqual(ord(verifier.VerifyToken(t.AccessToken, OTHER, ctx)),
      ord(mtrWrongAudience), 'another MCP server');
    Check(not ctx.IsAuthenticated);
    // the application refuses the user, at once
    fRefuse := 'alice';
    CheckRefused(mcp_, 'Bearer ' + t.AccessToken, mtrInvalid, 'refused user');
    fRefuse := '';
    CheckEqual(ord(mcp_.Authorize('Bearer ' + t.AccessToken, ctx)),
      ord(mtrValid));
    // revoked
    Check(fServer.RevokeSubjectGrant('alice',
      fServer.SubjectGrants('alice')[0].Id));
    Check(fServer.SubjectGrants('alice') <> nil, 'the other one');
    Check(fServer.RevokeSubjectGrant('alice',
      fServer.SubjectGrants('alice')[0].Id));
    CheckRefused(mcp_, 'Bearer ' + t.AccessToken, mtrInvalid, 'revoked');
  finally
    mcp_.Free;
  end;
  keep := nil;
  // a wrong configuration
  try
    TOAuth2McpVerifier.Create(nil).Free;
    Check(false, 'no resource server');
  except
    on E: EOAuth2Mcp do
      Check(true);
  end;
  try
    TOAuth2McpVerifier.CreateIntrospection(nil, MCP, ISSUER).Free;
    Check(false, 'no client');
  except
    on E: EOAuth2Mcp do
      Check(true);
  end;
end;

procedure TTestOAuth2Mcp.ByIntrospection;
var
  http: THttpServer;
  config: TOAuth2ClientConfig;
  client: TOAuth2Client;
  cached, direct, wrong: TMcpServer;
  verifier: TOAuth2McpVerifier;
  ctx: TMcpAuthContext;
  t, u: TOAuth2TokenResponse;
  i: integer;
begin
  NewServer;
  http := THttpServer.Create('127.0.0.1:' + MCP_PORT, nil, nil, 'mcp', 2, 0);
  Finalize(config);
  FillCharFast(config, SizeOf(config), 0);
  config.Issuer := ISSUER;
  config.ClientId := 'api';
  config.ClientSecret := 'api secret';
  client := TOAuth2Client.Create(config);
  cached := TMcpServer.Create;
  direct := TMcpServer.Create;
  wrong := TMcpServer.Create;
  try
    http.OnRequest := OnHttp;
    http.WaitStarted(10);
    client.Discover;
    verifier := TOAuth2McpVerifier.CreateIntrospection(client, MCP, ISSUER, 2);
    verifier.OnVerified := OnVerified;
    verifier.Protect(cached, ['tools']);
    TOAuth2McpVerifier.CreateIntrospection(client, MCP, ISSUER, 0).
      Protect(direct, ['tools']);
    TOAuth2McpVerifier.CreateIntrospection(client, MCP, 'https://x.example').
      Protect(wrong, ['tools']);
    if not (Login('alice', MCP, t) and
            Login('alice', OTHER, u)) then
      exit;
    // asked once, then cached
    for i := 1 to 3 do
    begin
      CheckEqual(ord(cached.Authorize('Bearer ' + t.AccessToken, ctx)),
        ord(mtrValid));
      Check(ctx.IsAuthenticated);
      CheckEqual(ctx.UserID, 'alice');
      CheckEqual(ctx.UserName, 'name of alice');
      CheckEqual(OAuth2ScopeJoin(ctx.Scopes), 'tools');
      CheckEqual(ctx.Issuer, ISSUER);
      Check(ctx.ExpiresUnix > UnixTimeUtc);
      CheckEqual(fAsked, 1, 'cached');
    end;
    CheckEqual(fVerified, 3, 'the user is checked for each request');
    fRefuse := 'alice';
    CheckRefused(cached, 'Bearer ' + t.AccessToken, mtrInvalid, 'refused user');
    fRefuse := '';
    // refused ones, never cached
    CheckRefused(cached, 'Bearer garbage', mtrInvalid, 'garbage');
    CheckRefused(cached, 'Bearer garbage', mtrInvalid, 'garbage');
    CheckEqual(fAsked, 3);
    CheckRefused(cached, 'Bearer ' + t.RefreshToken, mtrInvalid,
      'an active refresh token is no access token');
    CheckRefused(cached, 'Bearer ' + u.AccessToken, mtrInvalid, 'audience');
    CheckRefused(cached, '', mtrMissing, 'no header');
    CheckRefused(wrong, 'Bearer ' + t.AccessToken, mtrInvalid, 'issuer');
    // no cache
    fAsked := 0;
    for i := 1 to 2 do
      CheckEqual(ord(direct.Authorize('Bearer ' + t.AccessToken, ctx)),
        ord(mtrValid));
    CheckEqual(fAsked, 2, 'asked each time');
    // revoked: seen at once without the cache, else after its delay
    for i := 1 to 2 do
      Check(fServer.RevokeSubjectGrant('alice',
        fServer.SubjectGrants('alice')[0].Id));
    CheckRefused(direct, 'Bearer ' + t.AccessToken, mtrInvalid, 'revoked');
    SleepHiRes(3100);
    CheckRefused(cached, 'Bearer ' + t.AccessToken, mtrInvalid,
      'revoked, cache expired');
    // the authorization server is down: refused, without any exception
    if not Login('bob', MCP, t) then
      exit;
    CheckEqual(ord(cached.Authorize('Bearer ' + t.AccessToken, ctx)),
      ord(mtrValid));
    FreeAndNil(http);
    CheckRefused(direct, 'Bearer ' + t.AccessToken, mtrInvalid, 'server down');
  finally
    wrong.Free;
    direct.Free;
    cached.Free;
    client.Free;
    http.Free;
  end;
end;


end.
