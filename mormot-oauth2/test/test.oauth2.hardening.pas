unit test.oauth2.hardening;

// - hostile tests of mormot.ext.oauth2.server: what the engine must refuse,
// must not leak, and the states it must never reach

{$I mormot.defines.inc}

interface

uses
  sysutils,
  classes,
  mormot.core.base,
  mormot.core.os,
  mormot.core.unicode,
  mormot.core.text,
  mormot.core.fmt,
  mormot.core.buffers,
  mormot.core.json,
  mormot.core.variants,
  mormot.core.test,
  mormot.crypt.jwt,
  mormot.net.http,
  mormot.net.server,
  mormot.net.client,
  mormot.db.raw.sqlite3,
  mormot.db.raw.sqlite3.static,
  mormot.ext.oauth2,
  mormot.ext.oauth2.server,
  mormot.ext.oauth2.server.orm;

type
  /// a TOAuth2MemoryStore which tells how many entries it holds
  TOAuth2CountingStore = class(TOAuth2MemoryStore)
  public
    function Clients: integer;
    function Pendings: integer;
    function Codes: integer;
    function Grants: integer;
    function Tokens: integer;
  end;

  /// a store where another request wins a race at a chosen step, as a
  // concurrent request or process would - interleavings that threads only
  // reach by chance
  TOAuth2RacingStore = class(TOAuth2CountingStore, IOAuth2Store)
  public
    /// AddGrant() deletes this client first, as a concurrent DeleteClient()
    DeleteOnAddGrant: RawUtf8;
    /// RotateRefreshToken() rotates the token first, as a concurrent refresh
    RotateFirst: boolean;
    /// ConsumeCode() runs this first, e.g. the same exchange which wins
    OnConsume: TThreadMethod;
    function AddGrant(const Grant: TOAuth2Grant): boolean;
    function ConsumeCode(const Hash, GrantId: RawUtf8; KeepUntil: TUnixTime;
      out UsedBy: RawUtf8): boolean;
    function RotateRefreshToken(const Hash: RawUtf8; Now: TUnixTime;
      const Successor: TOAuth2RefreshToken): boolean;
  end;

  /// the work of one thread of a race: returns its outcome
  TOnHardeningWork = function(Index: integer): integer of object;

  TTestOAuth2Hardening = class(TSynTestCase)
  protected
    fServer, fServer2: TOAuth2Server;
    fResource: TOAuth2ResourceServer;
    fNow: TUnixTime;
    fPending: TOAuth2PendingAuthorization;
    fPendingSafe: TLightLock; // OnAuthorize is called from several threads
    fRacePending: array[0..1] of TOAuth2PendingAuthorization;
    fRaceForm, fRaceId: RawUtf8;
    fRaceBodies: TRawUtf8DynArray;
    fRaceWinner: TOAuth2TokenResponse;
    fRevokedCount: integer;
    fRevokeDuringCheck: boolean;
    fDenyOther: boolean;
    fFlowsDone: integer;
    fFlows: integer;
    function Clock: TUnixTime;
    procedure OnAuthorize(Sender: TOAuth2Server;
      const Pending: TOAuth2PendingAuthorization;
      const Request: TOAuth2ServerRequest;
      var Response: TOAuth2ServerResponse);
    function OnHttp(Ctxt: THttpServerRequestAbstract): cardinal;
    function OnIntrospectAudience(const CallerId, Audience: RawUtf8): boolean;
    function RacyGrantActive(const GrantId: RawUtf8): boolean;
    procedure CountGrantRevoked(const GrantId: RawUtf8);
    procedure WinCodeRace;
    function NewServerOn(const Store: IOAuth2Store; aGrace: integer;
      aClients: boolean): TOAuth2Server;
    procedure NewServer(const Store: IOAuth2Store = nil; aGrace: integer = 0);
    function Server(Index: integer): TOAuth2Server;
    function Call(const Method, Url: RawUtf8; const Body: RawUtf8 = '';
      const ContentType: RawUtf8 = '';
      const Headers: RawUtf8 = ''): TOAuth2ServerResponse;
    function PostForm(const Url, Form: RawUtf8;
      const Headers: RawUtf8 = ''): TOAuth2ServerResponse;
    function AuthorizeRaw(const Query: RawUtf8): TOAuth2ServerResponse;
    function Authorize(const ClientId, Redirect, Verifier: RawUtf8;
      const Extra: RawUtf8 = ''): TOAuth2ServerResponse;
    // 400 without any redirection, and nothing pending
    function Refused(const Response: TOAuth2ServerResponse): boolean;
    // 302 to Redirect with this error, and nothing pending
    function RedirectedError(const Response: TOAuth2ServerResponse;
      const Redirect, Error: RawUtf8): boolean;
    function NewCode(const ClientId, Redirect, Verifier: RawUtf8;
      const Extra: RawUtf8 = ''; const Scope: RawUtf8 = 'read'): RawUtf8;
    function Token(const Form: RawUtf8; out Tok: TOAuth2TokenResponse;
      const Headers: RawUtf8 = ''): integer;
    function Exchange(const ClientId, Code, Redirect, Verifier: RawUtf8;
      out Tok: TOAuth2TokenResponse; const Headers: RawUtf8 = '';
      const Extra: RawUtf8 = ''): integer;
    function NewTokens(const ClientId: RawUtf8; out Tok: TOAuth2TokenResponse;
      const Scope: RawUtf8 = 'read'; const Headers: RawUtf8 = '';
      const Extra: RawUtf8 = ''): boolean;
    function Refresh(const ClientId, RefreshToken: RawUtf8;
      out Tok: TOAuth2TokenResponse; const Headers: RawUtf8 = '';
      const Extra: RawUtf8 = ''): integer;
    function Bearer(const AccessToken: RawUtf8): TOAuth2Error;
    function GrantOf(const AccessToken: RawUtf8): RawUtf8;
    function Introspect(const Tok: RawUtf8; const Hint: RawUtf8 = '';
      const Headers: RawUtf8 = ''): TOAuth2ServerResponse;
    function Inactive(const Tok: RawUtf8; const Hint: RawUtf8 = ''): boolean;
    function Forge(const Claims: array of const): RawUtf8;
    // start Count threads on Work, released together: their outcomes
    function RunThreads(Count: integer;
      const Work: TOnHardeningWork): TIntegerDynArray;
    function CountOf(const Outcomes: TIntegerDynArray; Value: integer): integer;
    // run Work as RACE_THREADS threads, each doing Flows whole flows: check that
    // all succeeded, or tell which step of which thread failed, and how
    procedure RunFlows(const Work: TOnHardeningWork; Flows: integer);
    function WorkPost(Index: integer): integer;
    function WorkApprove(Index: integer): integer;
    function WorkAuthorize(Index: integer): integer;
    function WorkFlow(Index: integer): integer;
    function WorkFlowOrPurge(Index: integer): integer;
    procedure CheckOnAuthorize;
    procedure CheckHostileStore(const Store: IOAuth2Store);
    procedure CheckServerRaces(aGrace: integer);
    procedure CheckTyp(const GrantId: RawUtf8; Iat: TUnixTime);
    procedure CheckClientDeletion(const Store: IOAuth2Store);
  public
    destructor Destroy; override;
  published
    procedure AuthorizationCodes;
    procedure Pkce;
    procedure RedirectUris;
    procedure RefreshTokens;
    procedure JwtAccessTokens;
    procedure Requests;
    procedure ClientAuthentication;
    procedure DynamicRegistration;
    procedure Introspection;
    procedure ResourceGuard;
    procedure Stores;
    procedure OrmUnderLoad;
    procedure ClientDeletion;
    procedure RefreshRaceLost;
    procedure CodeRaceLost;
    procedure ConsentPage;
  end;

implementation

const
  ISSUER: RawUtf8 = 'https://as.example.com';
  MCP: RawUtf8 = 'https://api.example.com/mcp';
  OTHER: RawUtf8 = 'https://other.example.com';
  APP_CB: RawUtf8 = 'https://app.example.com/cb';
  LOOP4_CB: RawUtf8 = 'http://127.0.0.1/cb';
  LOOP6_CB: RawUtf8 = 'http://[::1]/cb';
  REG_CB: RawUtf8 = 'http://127.0.0.1/callback';
  VERIFIER: RawUtf8 = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  FORM_TYPE = 'application/x-www-form-urlencoded';
  INACTIVE_JSON = '{"active":false}';
  RACE_THREADS = 8;
  RACE_AUTHORIZE = 50000; // calls of OnAuthorize per thread
  // reserved to these tests, on the loopback only
  HTTP_PORT = '18085';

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

function BasicAuth(const Raw: RawUtf8): RawUtf8;
begin
  result := 'Authorization: Basic ' + BinToBase64(Raw);
end;

function Many(const Text: RawUtf8; Count: integer): RawUtf8;
var
  i: integer;
  w: TTextWriter;
  tmp: TTextWriterStackBuffer;
begin
  w := TTextWriter.CreateOwnedStream(tmp);
  try
    for i := 1 to Count do
      w.AddString(Text);
    w.SetText(result);
  finally
    w.Free;
  end;
end;

// two bytes which are not UTF-8, whatever the code page of this source
function NotUtf8: RawUtf8;
begin
  SetLength(result, 2);
  result[1] := AnsiChar($FF);
  result[2] := AnsiChar($FE);
end;

// the three parts of a JWT
procedure SplitJwt(const Jwt: RawUtf8; out Head, Payload, Signature: RawUtf8);
var
  a, b: PtrInt;
begin
  a := PosExChar('.', Jwt);
  b := PosEx('.', Jwt, a + 1);
  Head := copy(Jwt, 1, a - 1);
  Payload := copy(Jwt, a + 1, b - a - 1);
  Signature := copy(Jwt, b + 1, maxInt);
end;

type
  // to sign any header, as an issuer sharing the key of the server would
  TJwtSigner = class(TJwtAbstract);

// a JWT of these claims, with this header, signed by Jwt - with a "jti" if
// they have none, so that a forged token has the defects it was given only
function SignJwt(Jwt: TJwtAbstract; const Header: RawUtf8;
  const Claims: array of const): RawUtf8;
var
  payload: TDocVariantData;
begin
  payload.InitObject(Claims, JSON_FAST);
  if payload.GetValueIndex('jti') < 0 then
    payload.AddValue('jti', 'forged');
  result := BinToBase64uri(Header) + '.' + BinToBase64uri(payload.ToJson);
  result := result + '.' + TJwtSigner(Jwt).ComputeSignature(result);
end;

// how many references a string has
function RefCount(const Text: RawUtf8): integer;
begin
  result := PStrRec(PAnsiChar(pointer(Text)) - _STRRECSIZE)^.refCnt;
end;

// the number of CRLF separated lines of some headers
function HeaderLines(const Headers: RawUtf8): integer;
var
  i: PtrInt;
begin
  result := 1;
  for i := 1 to length(Headers) do
    if Headers[i] = #10 then
      inc(result);
end;


{ TOAuth2CountingStore }

function TOAuth2CountingStore.Clients: integer;
begin
  fSafe.Lock;
  result := fClientCount;
  fSafe.UnLock;
end;

function TOAuth2CountingStore.Pendings: integer;
begin
  fSafe.Lock;
  result := fPendingCount;
  fSafe.UnLock;
end;

function TOAuth2CountingStore.Codes: integer;
begin
  fSafe.Lock;
  result := fCodeCount;
  fSafe.UnLock;
end;

function TOAuth2CountingStore.Grants: integer;
begin
  fSafe.Lock;
  result := fGrantCount;
  fSafe.UnLock;
end;

function TOAuth2CountingStore.Tokens: integer;
begin
  fSafe.Lock;
  result := fTokenCount;
  fSafe.UnLock;
end;


{ TOAuth2RacingStore }

function TOAuth2RacingStore.AddGrant(const Grant: TOAuth2Grant): boolean;
begin
  if DeleteOnAddGrant <> '' then
  begin
    inherited DeleteClient(DeleteOnAddGrant);
    DeleteOnAddGrant := '';
  end;
  result := inherited AddGrant(Grant);
end;

function TOAuth2RacingStore.ConsumeCode(const Hash, GrantId: RawUtf8;
  KeepUntil: TUnixTime; out UsedBy: RawUtf8): boolean;
var
  first: TThreadMethod;
begin
  first := OnConsume;
  OnConsume := nil;
  if Assigned(first) then
    first; // outside of any lock of the store
  result := inherited ConsumeCode(Hash, GrantId, KeepUntil, UsedBy);
end;

function TOAuth2RacingStore.RotateRefreshToken(const Hash: RawUtf8;
  Now: TUnixTime; const Successor: TOAuth2RefreshToken): boolean;
var
  other: TOAuth2RefreshToken;
begin
  if RotateFirst then
  begin
    RotateFirst := false;
    other := Successor;
    other.Hash := OAuth2TokenHash(OAuth2RandomToken);
    inherited RotateRefreshToken(Hash, Now, other); // the winner
  end;
  result := inherited RotateRefreshToken(Hash, Now, Successor);
end;


{ THardeningThread }

type
  THardeningGate = record
    Ready: integer;
    Go: cardinal;
  end;
  PHardeningGate = ^THardeningGate;

  THardeningThread = class(TThread)
  protected
    fWork: TOnHardeningWork;
    fIndex: integer;
    fGate: PHardeningGate;
    procedure Execute; override;
  public
    Outcome: integer;
    Failed: boolean;
    constructor Create(const aWork: TOnHardeningWork; aIndex: integer;
      aGate: PHardeningGate);
  end;

constructor THardeningThread.Create(const aWork: TOnHardeningWork;
  aIndex: integer; aGate: PHardeningGate);
begin
  fWork := aWork;
  fIndex := aIndex;
  fGate := aGate;
  inherited Create({suspended=}false);
end;

procedure THardeningThread.Execute;
begin
  try
    LockedInc32(@fGate^.Ready);
    while not LockedExc32(fGate^.Go, 1, 1) do
      SleepHiRes(0);
    Outcome := fWork(fIndex);
  except
    on Exception do
      Failed := true;
  end;
end;


{ TTestOAuth2Hardening }

destructor TTestOAuth2Hardening.Destroy;
begin
  fResource.Free;
  fServer2.Free;
  fServer.Free;
  inherited Destroy;
end;

function TTestOAuth2Hardening.Clock: TUnixTime;
begin
  result := fNow;
end;

procedure TTestOAuth2Hardening.OnAuthorize(Sender: TOAuth2Server;
  const Pending: TOAuth2PendingAuthorization;
  const Request: TOAuth2ServerRequest; var Response: TOAuth2ServerResponse);
begin
  // of the last request: for the single-thread tests - but the races come here
  // from several threads, and assigning a record is not atomic: without a lock,
  // its previous strings may be released twice, i.e. while still in use
  fPendingSafe.Lock;
  try
    fPending := Pending;
  finally
    fPendingSafe.UnLock;
  end;
  Response.Status := HTTP_SUCCESS;
  Response.ContentType := 'text/plain';
  Response.Body := Pending.Id; // for the threads
end;

function TTestOAuth2Hardening.OnHttp(Ctxt: THttpServerRequestAbstract): cardinal;
var
  tok: TOAuth2AccessToken;
begin
  result := fServer.Request(Ctxt);
  if result <> HTTP_NOTFOUND then
    exit;
  result := fResource.Request(Ctxt);
  if result <> HTTP_NOTFOUND then
    exit;
  if not IdemPChar(pointer(Ctxt.Url), '/API/ME') then
    exit;
  result := fResource.VerifyRequest(Ctxt, ['read'], tok);
  if result <> HTTP_SUCCESS then
    exit;
  Ctxt.OutContent := JsonEncode(['sub', tok.Subject]);
  Ctxt.OutContentType := JSON_CONTENT_TYPE;
end;

function TTestOAuth2Hardening.OnIntrospectAudience(const CallerId,
  Audience: RawUtf8): boolean;
begin
  // rs-app serves MCP only
  result := not fDenyOther or
            (CallerId <> 'rs-app') or
            (Audience = MCP);
end;

function TTestOAuth2Hardening.RacyGrantActive(const GrantId: RawUtf8): boolean;
begin
  // the store answers "active", then the grant is revoked - and notified -
  // before the resource server caches this answer
  result := fServer.GrantActive(GrantId);
  if fRevokeDuringCheck then
  begin
    fRevokeDuringCheck := false;
    fServer.RevokeGrant(GrantId);
  end;
end;

procedure TTestOAuth2Hardening.WinCodeRace;
begin
  CheckEqual(Token(fRaceForm, fRaceWinner), HTTP_SUCCESS, 'the winner');
end;

procedure TTestOAuth2Hardening.CountGrantRevoked(const GrantId: RawUtf8);
begin
  inc(fRevokedCount);
  fResource.GrantRevoked(GrantId);
end;

function TTestOAuth2Hardening.NewServerOn(const Store: IOAuth2Store;
  aGrace: integer; aClients: boolean): TOAuth2Server;
var
  s: TOAuth2ServerSettings;
begin
  s := OAuth2ServerSettings(ISSUER);
  s.Resources := TRawUtf8DynArrayFrom([MCP, OTHER]);
  s.ScopesSupported := TRawUtf8DynArrayFrom(['read', 'write', 'admin']);
  s.DefaultScopes := TRawUtf8DynArrayFrom(['read']);
  s.DynamicRegistration := true;
  s.RedirectAllowlist := TRawUtf8DynArrayFrom([REG_CB,
    'https://chat.example.com/oauth/*']);
  s.ClientCredentials := true;
  s.RefreshReuseGraceSeconds := aGrace;
  s.IntrospectionClients := TRawUtf8DynArrayFrom(['rs-app', 'public-app']);
  result := TOAuth2Server.Create(s,
    OAuth2JwtHS256('a test secret of at least 32 bytes long'), Store);
  result.Clock := Clock;
  result.OnAuthorize := OnAuthorize;
  result.OnIntrospectAudience := OnIntrospectAudience;
  if not aClients then
    exit;
  result.AddClient('public-app', '', oamNone,
    [ogtAuthorizationCode, ogtRefreshToken], [APP_CB, LOOP4_CB, LOOP6_CB], [],
    'Public App');
  result.AddClient('other-app', '', oamNone,
    [ogtAuthorizationCode, ogtRefreshToken], [APP_CB], [], 'Other App');
  result.AddClient('basic-app', 'basic-secret', oamSecretBasic,
    [ogtAuthorizationCode, ogtRefreshToken, ogtClientCredentials], [APP_CB],
    ['read', 'write'], 'Basic App');
  result.AddClient('post-app', 'post-secret', oamSecretPost,
    [ogtAuthorizationCode, ogtRefreshToken], [APP_CB], [], 'Post App');
  result.AddClient('rs-app', 'rs-secret', oamSecretBasic,
    [ogtClientCredentials], [], ['read'], 'Resource Server');
end;

procedure TTestOAuth2Hardening.NewServer(const Store: IOAuth2Store;
  aGrace: integer);
begin
  FreeAndNil(fResource);
  FreeAndNil(fServer2);
  FreeAndNil(fServer);
  fNow := UnixTimeUtc;
  fDenyOther := false;
  fServer := NewServerOn(Store, aGrace, true);
  fResource := fServer.NewResourceServer(MCP, ['read', 'write']);
  fServer.OnGrantRevoked := fResource.GrantRevoked;
end;

function TTestOAuth2Hardening.Server(Index: integer): TOAuth2Server;
begin
  if (fServer2 <> nil) and
     odd(Index) then
    result := fServer2
  else
    result := fServer;
end;

function TTestOAuth2Hardening.Call(const Method, Url, Body, ContentType,
  Headers: RawUtf8): TOAuth2ServerResponse;
begin
  Check(fServer.Process(OAuth2ServerRequest(Method, Url, Body, ContentType,
    Headers), result), 'routed');
  // whatever the request, the engine answers it: never an internal error
  Check(result.Status <> HTTP_SERVERERROR, 'no internal error');
end;

function TTestOAuth2Hardening.PostForm(const Url, Form,
  Headers: RawUtf8): TOAuth2ServerResponse;
begin
  result := Call('POST', Url, Form, FORM_TYPE, Headers);
end;

function TTestOAuth2Hardening.AuthorizeRaw(
  const Query: RawUtf8): TOAuth2ServerResponse;
begin
  fPending.Id := '';
  result := Call('GET', '/oauth/authorize?' + Query);
end;

function TTestOAuth2Hardening.Authorize(const ClientId, Redirect, Verifier,
  Extra: RawUtf8): TOAuth2ServerResponse;
begin
  result := AuthorizeRaw(OAuth2Form(['response_type', 'code', 'client_id',
    ClientId, 'redirect_uri', Redirect, 'code_challenge',
    OAuth2PkceChallenge(Verifier), 'code_challenge_method', 'S256', 'state',
    'xyz']) + Extra);
end;

function TTestOAuth2Hardening.Refused(
  const Response: TOAuth2ServerResponse): boolean;
begin
  result := (Response.Status = HTTP_BADREQUEST) and
            (Location(Response) = '') and
            (fPending.Id = '');
end;

function TTestOAuth2Hardening.RedirectedError(
  const Response: TOAuth2ServerResponse; const Redirect, Error: RawUtf8): boolean;
var
  loc: RawUtf8;
begin
  loc := Location(Response);
  result := (Response.Status = HTTP_FOUND) and
            (copy(loc, 1, length(Redirect) + 1) = Redirect + '?') and
            (QueryParam(loc, 'error') = Error) and
            (QueryParam(loc, 'iss') = ISSUER) and
            (QueryParam(loc, 'code') = '') and
            (fPending.Id = '');
end;

function TTestOAuth2Hardening.NewCode(const ClientId, Redirect, Verifier,
  Extra, Scope: RawUtf8): RawUtf8;
var
  r: TOAuth2ServerResponse;
  url: RawUtf8;
begin
  result := '';
  r := Authorize(ClientId, Redirect, Verifier, Extra + '&scope=' +
    UrlEncode(Scope));
  if not CheckEqual(r.Status, HTTP_SUCCESS, 'authorize') then
    exit;
  url := fServer.ApproveAuthorization(fPending.Id, 'alice', Scope);
  Check(url <> '', 'approve');
  result := QueryParam(url, 'code');
end;

function TTestOAuth2Hardening.Token(const Form: RawUtf8;
  out Tok: TOAuth2TokenResponse; const Headers: RawUtf8): integer;
var
  r: TOAuth2ServerResponse;
  desc: RawUtf8;
begin
  r := PostForm('/oauth/token', Form, Headers);
  result := r.Status;
  Check(PosEx('Cache-Control: no-store', r.Headers) > 0, 'no-store');
  if result = HTTP_SUCCESS then
    Check(OAuth2ParseTokenJson(r.Body, Tok, desc) = oeNone)
  else
  begin
    // the error code is returned in AccessToken
    Tok.AccessToken := JsonU(r.Body, 'error');
    Tok.RefreshToken := '';
  end;
end;

function TTestOAuth2Hardening.Exchange(const ClientId, Code, Redirect,
  Verifier: RawUtf8; out Tok: TOAuth2TokenResponse;
  const Headers, Extra: RawUtf8): integer;
begin
  result := Token(OAuth2Form(['grant_type', 'authorization_code',
    'client_id', ClientId, 'code', Code, 'redirect_uri', Redirect,
    'code_verifier', Verifier]) + Extra, Tok, Headers);
end;

function TTestOAuth2Hardening.NewTokens(const ClientId: RawUtf8;
  out Tok: TOAuth2TokenResponse; const Scope, Headers, Extra: RawUtf8): boolean;
var
  code: RawUtf8;
begin
  code := NewCode(ClientId, APP_CB, VERIFIER, Extra, Scope);
  result := CheckEqual(Exchange(ClientId, code, APP_CB, VERIFIER, Tok,
    Headers), HTTP_SUCCESS, 'exchange');
end;

function TTestOAuth2Hardening.Refresh(const ClientId, RefreshToken: RawUtf8;
  out Tok: TOAuth2TokenResponse; const Headers, Extra: RawUtf8): integer;
begin
  result := Token(OAuth2Form(['grant_type', 'refresh_token', 'client_id',
    ClientId, 'refresh_token', RefreshToken]) + Extra, Tok, Headers);
end;

function TTestOAuth2Hardening.Bearer(const AccessToken: RawUtf8): TOAuth2Error;
var
  t: TOAuth2AccessToken;
begin
  result := fResource.Verify('Bearer ' + AccessToken, [], t);
end;

function TTestOAuth2Hardening.GrantOf(const AccessToken: RawUtf8): RawUtf8;
var
  t: TOAuth2AccessToken;
  rs: TOAuth2ResourceServer;
begin
  // no grant check, no cache: only what the token says
  rs := TOAuth2ResourceServer.Create(ISSUER, MCP, fServer.Jwt, []);
  try
    rs.Clock := Clock;
    if rs.Verify('Bearer ' + AccessToken, [], t) = oeNone then
      result := t.GrantId
    else
      result := '';
  finally
    rs.Free;
  end;
end;

function TTestOAuth2Hardening.Introspect(const Tok, Hint,
  Headers: RawUtf8): TOAuth2ServerResponse;
var
  h: RawUtf8;
begin
  h := Headers;
  if h = '' then
    h := BasicAuth('rs-app:rs-secret');
  result := PostForm('/oauth/introspect', OAuth2Form(['token', Tok,
    'token_type_hint', Hint]), h);
end;

function TTestOAuth2Hardening.Inactive(const Tok, Hint: RawUtf8): boolean;
var
  r: TOAuth2ServerResponse;
begin
  // RFC 7662 2.2: nothing but "active":false
  r := Introspect(Tok, Hint);
  result := (r.Status = HTTP_SUCCESS) and
            (r.Body = INACTIVE_JSON);
end;

function TTestOAuth2Hardening.Forge(const Claims: array of const): RawUtf8;
begin
  // signed by the key of the server, as an access token: only the claims are
  // hostile
  result := SignJwt(fServer.Jwt, '{"alg":"HS256","typ":"at+jwt"}', Claims);
end;

function TTestOAuth2Hardening.RunThreads(Count: integer;
  const Work: TOnHardeningWork): TIntegerDynArray;
var
  threads: array of THardeningThread;
  gate: THardeningGate;
  i: integer;
begin
  result := nil;
  SetLength(result, Count);
  SetLength(threads, Count);
  gate.Ready := 0;
  gate.Go := 0;
  for i := 0 to Count - 1 do
    threads[i] := THardeningThread.Create(Work, i, @gate);
  while not LockedExc32(cardinal(gate.Ready), Count, Count) do
    SleepHiRes(0);
  Check(LockedExc32(gate.Go, 1, 0), 'go');
  for i := 0 to Count - 1 do
  begin
    threads[i].WaitFor;
    Check(not threads[i].Failed, 'no exception in a thread');
    result[i] := threads[i].Outcome;
    threads[i].Free;
  end;
end;

function TTestOAuth2Hardening.CountOf(const Outcomes: TIntegerDynArray;
  Value: integer): integer;
var
  i: PtrInt;
begin
  result := 0;
  for i := 0 to high(Outcomes) do
    if Outcomes[i] = Value then
      inc(result);
end;

procedure TTestOAuth2Hardening.RunFlows(const Work: TOnHardeningWork;
  Flows: integer);
var
  outcomes: TIntegerDynArray;
  i: PtrInt;
begin
  fFlows := Flows;
  fFlowsDone := 0;
  fRaceBodies := nil;
  SetLength(fRaceBodies, RACE_THREADS);
  outcomes := RunThreads(RACE_THREADS, Work);
  for i := 0 to high(outcomes) do
    CheckUtf8(outcomes[i] = 0, 'thread % failed at step %: %',
      [i, outcomes[i], fRaceBodies[i]]);
end;

function TTestOAuth2Hardening.WorkPost(Index: integer): integer;
var
  r: TOAuth2ServerResponse;
begin
  // the same token request, from every thread
  if Server(Index).Process(OAuth2ServerRequest('POST', '/oauth/token',
       fRaceForm, FORM_TYPE), r) then
    result := r.Status
  else
    result := 0;
  if Index < length(fRaceBodies) then
    fRaceBodies[Index] := r.Body; // pre-sized: one slot per thread
end;

function TTestOAuth2Hardening.WorkApprove(Index: integer): integer;
begin
  result := ord(Server(Index).ApproveAuthorization(
    fRaceId, 'alice', 'read') <> '');
end;

function TTestOAuth2Hardening.WorkAuthorize(Index: integer): integer;
var
  req: TOAuth2ServerRequest;
  r: TOAuth2ServerResponse;
  n: integer;
begin
  // our own callback, with one of two pending authorizations in turn
  for n := 1 to RACE_AUTHORIZE do
    OnAuthorize(fServer, fRacePending[(n + Index) and 1], req, r);
  result := 0;
end;

procedure TTestOAuth2Hardening.CheckOnAuthorize;
var
  refs: array[0..1] of TRawUtf8DynArray;
  before: array[0..1] of integer;
  i, n: PtrInt;
begin
  // two strings, with more references than the race could ever release by
  // mistake: their count tells of any such mistake, and nothing is corrupted
  for i := 0 to 1 do
  begin
    fRacePending[i].Id := FormatUtf8('race-pending-%', [i]);
    SetLength(refs[i], RACE_THREADS * RACE_AUTHORIZE);
    for n := 0 to high(refs[i]) do
      refs[i][n] := fRacePending[i].Id;
  end;
  for i := 0 to 1 do // after this loop: its temporary strings are counted too
    before[i] := RefCount(fRacePending[i].Id);
  CheckEqual(CountOf(RunThreads(RACE_THREADS, WorkAuthorize), 0), RACE_THREADS);
  fPending.Id := '';
  for i := 0 to 1 do
    CheckEqual(RefCount(fRacePending[i].Id), before[i],
      'OnAuthorize from several threads');
end;

function TTestOAuth2Hardening.WorkFlow(Index: integer): integer;
var
  r: TOAuth2ServerResponse;
  tok: TOAuth2TokenResponse;
  desc, code, verifier: RawUtf8;
  n, i: integer;
begin
  // whole flows, each step on another server when there are two: 0 if all
  // succeeded, else the step which failed
  try
    for n := 1 to fFlows do
    begin
      result := 1;
      verifier := OAuth2PkceVerifier;
      if not Server(Index).Process(OAuth2ServerRequest('GET',
           '/oauth/authorize?' + OAuth2Form(['response_type', 'code',
           'client_id', 'public-app', 'redirect_uri', APP_CB, 'code_challenge',
           OAuth2PkceChallenge(verifier), 'code_challenge_method', 'S256',
           'state', 'xyz'])), r) or
         (r.Status <> HTTP_SUCCESS) then
        exit;
      result := 2;
      code := QueryParam(Server(Index + 1).ApproveAuthorization(r.Body,
        'alice', 'read'), 'code');
      if code = '' then
        exit;
      result := 3;
      if not Server(Index).Process(OAuth2ServerRequest('POST', '/oauth/token',
           OAuth2Form(['grant_type', 'authorization_code', 'client_id',
           'public-app', 'code', code, 'redirect_uri', APP_CB, 'code_verifier',
           verifier]), FORM_TYPE), r) or
         (r.Status <> HTTP_SUCCESS) or
         (OAuth2ParseTokenJson(r.Body, tok, desc) <> oeNone) then
        exit;
      for i := 1 to 3 do
      begin
        result := 3 + i;
        if not Server(Index + i).Process(OAuth2ServerRequest('POST',
             '/oauth/token', OAuth2Form(['grant_type', 'refresh_token',
             'client_id', 'public-app', 'refresh_token', tok.RefreshToken]),
             FORM_TYPE), r) or
           (r.Status <> HTTP_SUCCESS) or
           (OAuth2ParseTokenJson(r.Body, tok, desc) <> oeNone) then
          exit;
      end;
      result := 7;
      if not Server(Index + 1).GrantActive(GrantOf(tok.AccessToken)) then
        exit;
    end;
    result := 0;
  finally
    if result <> 0 then
      fRaceBodies[Index] := FormatUtf8('flow % status % body % refresh % ' +
        'access %', [n, r.Status, r.Body, tok.RefreshToken, tok.AccessToken]);
    LockedInc32(@fFlowsDone);
  end;
end;

function TTestOAuth2Hardening.WorkFlowOrPurge(Index: integer): integer;
var
  p: TOAuth2PendingAuthorization;
  c: TOAuth2Code;
  n: integer;
begin
  if Index <> 0 then
  begin
    result := WorkFlow(Index);
    exit;
  end;
  // thread 0 purges, and feeds the store with expired entries, until the
  // flows of the other threads are done
  result := 0;
  n := 0;
  p.ClientId := 'public-app';
  p.RedirectUri := APP_CB;
  p.ExpiresAt := fNow - 1;
  c.ClientId := 'public-app';
  c.ExpiresAt := fNow - 1;
  repeat
    inc(n);
    p.Id := FormatUtf8('expired-pending-%', [n]);
    c.Hash := FormatUtf8('expired-code-%', [n]);
    if not fServer.Store.AddPending(p) or
       not fServer.Store.AddCode(c) then
      result := 1;
    if n and 15 = 0 then
      Server(n shr 4).Purge;
  until LockedExc32(cardinal(fFlowsDone), RACE_THREADS - 1, RACE_THREADS - 1);
  fServer.Purge;
end;


procedure TTestOAuth2Hardening.AuthorizationCodes;
var
  t, t2: TOAuth2TokenResponse;
  code, gid: RawUtf8;
  r: TOAuth2ServerResponse;
  outcomes: TIntegerDynArray;
  i: integer;
begin
  NewServer;
  // a code is bound to its client, redirect URI, resource and verifier
  code := NewCode('public-app', APP_CB, VERIFIER);
  CheckEqual(Exchange('other-app', code, APP_CB, VERIFIER, t),
    HTTP_BADREQUEST, 'another client');
  CheckEqual(t.AccessToken, 'invalid_grant');
  CheckEqual(Exchange('basic-app', code, APP_CB, VERIFIER, t,
    BasicAuth('basic-app:basic-secret')), HTTP_BADREQUEST, 'confidential');
  CheckEqual(Exchange('public-app', code, APP_CB + '/', VERIFIER, t),
    HTTP_BADREQUEST, 'redirect_uri /');
  CheckEqual(Exchange('public-app', code, 'https://APP.example.com/cb',
    VERIFIER, t), HTTP_BADREQUEST, 'redirect_uri case');
  CheckEqual(Exchange('public-app', code, LOOP4_CB, VERIFIER, t),
    HTTP_BADREQUEST, 'another registered redirect_uri');
  CheckEqual(Exchange('public-app', code, '', VERIFIER, t),
    HTTP_BADREQUEST, 'no redirect_uri');
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t, '',
    '&resource=' + UrlEncode(OTHER)), HTTP_BADREQUEST, 'another resource');
  CheckEqual(t.AccessToken, 'invalid_target');
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t, '',
    '&resource=' + UrlEncode('https://evil.example.com')), HTTP_BADREQUEST);
  CheckEqual(Exchange('public-app', code, APP_CB, OAuth2PkceVerifier, t),
    HTTP_BADREQUEST, 'another verifier');
  CheckEqual(Exchange('public-app', code + #0, APP_CB, VERIFIER, t),
    HTTP_BADREQUEST, 'NUL');
  CheckEqual(Exchange('public-app', code + ' ', APP_CB, VERIFIER, t),
    HTTP_BADREQUEST, 'space');
  CheckEqual(Exchange('public-app', LowerCase(code), APP_CB, VERIFIER, t),
    HTTP_BADREQUEST, 'case');
  CheckEqual(Exchange('public-app', OAuth2TokenHash(code), APP_CB, VERIFIER,
    t), HTTP_BADREQUEST, 'the stored hash is not a code');
  CheckEqual(Exchange('public-app', Many('A', 1 shl 20), APP_CB, VERIFIER, t),
    HTTP_BADREQUEST, 'huge');
  // RFC 6749 3.2: the code is read from the body, never from the query
  r := Call('POST', '/oauth/token?' + OAuth2Form(['code', code]),
    OAuth2Form(['grant_type', 'authorization_code', 'client_id', 'public-app',
    'redirect_uri', APP_CB, 'code_verifier', VERIFIER]), FORM_TYPE);
  CheckEqual(r.Status, HTTP_BADREQUEST, 'code in the query');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_request');
  // none of these attempts gave anything, nor burned the code of the client
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t), HTTP_SUCCESS);
  gid := GrantOf(t.AccessToken);
  Check(fServer.GrantActive(gid));
  // a replay by another client is refused, without revoking the grant
  CheckEqual(Exchange('other-app', code, APP_CB, VERIFIER, t2),
    HTTP_BADREQUEST);
  Check(fServer.GrantActive(gid), 'a stranger can not revoke');
  // RFC 6749 4.1.2: a replay is refused, and revokes what the code gave
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t2),
    HTTP_BADREQUEST, 'replay');
  CheckEqual(t2.AccessToken, 'invalid_grant');
  Check(not fServer.GrantActive(gid), 'revoked by the replay');
  CheckEqual(ord(Bearer(t.AccessToken)), ord(oeInvalidToken));
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_BADREQUEST);
  Check(Inactive(t.AccessToken));
  Check(Inactive(t.RefreshToken));
  // a replay with a wrong verifier revokes too: the code leaked
  Check(NewTokens('public-app', t));
  // expiry, at the second
  code := NewCode('public-app', APP_CB, VERIFIER);
  inc(fNow, 59);
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t), HTTP_SUCCESS,
    'last second');
  dec(fNow, 59);
  code := NewCode('public-app', APP_CB, VERIFIER);
  inc(fNow, 60);
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t),
    HTTP_BADREQUEST, 'expired');
  CheckEqual(t.AccessToken, 'invalid_grant');
  fNow := UnixTimeUtc;
  code := NewCode('public-app', APP_CB, VERIFIER);
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t), HTTP_SUCCESS);
  // once its grant is revoked, the code gives nothing more
  gid := GrantOf(t.AccessToken);
  Check(fServer.RevokeGrant(gid));
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t2),
    HTTP_BADREQUEST, 'after revocation');
  Check(not fServer.GrantActive(gid));
  // the code of a confidential client needs its secret
  code := NewCode('basic-app', APP_CB, VERIFIER);
  CheckEqual(Exchange('basic-app', code, APP_CB, VERIFIER, t),
    HTTP_UNAUTHORIZED, 'no secret');
  CheckEqual(Exchange('basic-app', code, APP_CB, VERIFIER, t,
    BasicAuth('basic-app:wrong')), HTTP_UNAUTHORIZED, 'wrong secret');
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t),
    HTTP_BADREQUEST, 'a public client');
  CheckEqual(Exchange('', code, APP_CB, VERIFIER, t,
    BasicAuth('basic-app:basic-secret')), HTTP_SUCCESS);
  // a pending authorization is approved once, even from several threads
  for i := 1 to 3 do
  begin
    Authorize('public-app', APP_CB, VERIFIER);
    fRaceId := fPending.Id;
    outcomes := RunThreads(RACE_THREADS, WorkApprove);
    CheckEqual(CountOf(outcomes, 1), 1, 'one approval');
    Check(fServer.DenyAuthorization(fRaceId) = '', 'answered');
  end;
  // a code is exchanged once, even from several threads
  CheckServerRaces(0);
end;

procedure TTestOAuth2Hardening.CheckServerRaces(aGrace: integer);
var
  t, t2: TOAuth2TokenResponse;
  r: TOAuth2ServerResponse;
  outcomes: TIntegerDynArray;
  desc, gid: RawUtf8;
  i, j, won: integer;
begin
  // the servers were created by the caller - RFC 6749 4.1.2, RFC 9700 4.2.1
  // and 4.14.2
  for i := 1 to 4 do
  begin
    fRaceForm := OAuth2Form(['grant_type', 'authorization_code', 'client_id',
      'public-app', 'code', NewCode('public-app', APP_CB, VERIFIER),
      'redirect_uri', APP_CB, 'code_verifier', VERIFIER]);
    fRaceBodies := nil;
    SetLength(fRaceBodies, RACE_THREADS);
    outcomes := RunThreads(RACE_THREADS, WorkPost);
    CheckEqual(CountOf(outcomes, HTTP_SUCCESS), 1, 'one exchange');
    CheckEqual(CountOf(outcomes, HTTP_BADREQUEST), RACE_THREADS - 1);
    // the losers replayed the code, in parallel: as a replay in sequence, it
    // revokes the grant of the winner - checked before any other replay
    t.AccessToken := '';
    for j := 0 to high(outcomes) do
      if outcomes[j] = HTTP_SUCCESS then
        Check(OAuth2ParseTokenJson(fRaceBodies[j], t, desc) = oeNone);
    fRaceBodies := nil;
    gid := GrantOf(t.AccessToken);
    Check(gid <> '', 'the tokens of the winner');
    Check(not fServer.GrantActive(gid), 'the race revoked the grant');
    Check(not Server(1).GrantActive(gid), 'on every server');
    CheckEqual(ord(Bearer(t.AccessToken)), ord(oeInvalidToken), 'guard');
    Check(Inactive(t.AccessToken), 'introspection');
    Check(Inactive(t.RefreshToken), 'refresh introspection');
    CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_BADREQUEST,
      'refresh');
    // and nothing more afterwards
    CheckEqual(Token(fRaceForm, t), HTTP_BADREQUEST, 'replay after the race');
  end;
  for i := 1 to 4 do
  begin
    if not NewTokens('public-app', t) then
      exit;
    gid := GrantOf(t.AccessToken);
    fRaceForm := OAuth2Form(['grant_type', 'refresh_token', 'client_id',
      'public-app', 'refresh_token', t.RefreshToken]);
    // the winner is not known: its tokens are not either. Count them.
    outcomes := RunThreads(RACE_THREADS, WorkPost);
    won := CountOf(outcomes, HTTP_SUCCESS);
    CheckEqual(won, 1, 'one rotation');
    CheckEqual(CountOf(outcomes, HTTP_BADREQUEST), RACE_THREADS - 1);
    if aGrace = 0 then
      // the losers reused the token, even those which lost the rotation
      Check(not fServer.GrantActive(gid), 'the race revoked the grant');
    if aGrace > 0 then
      // the losers were parallel requests of the client: the grant lives
      Check(fServer.GrantActive(gid), 'grace');
    // the rotated token gives nothing more
    r := PostForm('/oauth/token', fRaceForm);
    CheckEqual(r.Status, HTTP_BADREQUEST);
    Check(OAuth2ParseTokenJson(r.Body, t2, desc) = oeInvalidGrant);
    if aGrace = 0 then
      Check(not fServer.GrantActive(gid), 'reuse revoked the grant');
    Check(not Server(1).GrantActive(gid) or
          (aGrace > 0), 'on every server');
  end;
end;

procedure TTestOAuth2Hardening.Pkce;
const
  BAD_CHALLENGES: array[0..8] of RawUtf8 = (
    '',                                              // no challenge
    'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c',    // 42 characters
    'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cMx',  // 44 characters
    'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM=',  // padding
    'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM',   // base64, not base64url
    'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw/cM',
    'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw.cM',
    'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw cM',
    'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSst%2DcM');
  BAD_METHODS: array[0..5] of RawUtf8 = (
    '', 'plain', 's256', 'S256 ', 'S512', 'none');
var
  base, challenge, code, v: RawUtf8;
  t: TOAuth2TokenResponse;
  r: TOAuth2ServerResponse;
  i: PtrInt;
begin
  NewServer;
  base := OAuth2Form(['response_type', 'code', 'client_id', 'public-app',
    'redirect_uri', APP_CB, 'state', 'xyz']);
  challenge := OAuth2PkceChallenge(VERIFIER);
  // RFC 7636 4.3, OAuth 2.1: S256 only, never plain nor a missing method
  for i := 0 to high(BAD_METHODS) do
    CheckUtf8(RedirectedError(AuthorizeRaw(base + '&' + OAuth2Form([
      'code_challenge', challenge, 'code_challenge_method', BAD_METHODS[i]])),
      APP_CB, 'invalid_request'), 'method %', [BAD_METHODS[i]]);
  // a plain challenge, i.e. the verifier itself
  Check(RedirectedError(AuthorizeRaw(base + '&' + OAuth2Form([
    'code_challenge', VERIFIER, 'code_challenge_method', 'plain'])),
    APP_CB, 'invalid_request'));
  // RFC 7636 4.2: the challenge is base64url(sha256), 43 characters
  for i := 0 to high(BAD_CHALLENGES) do
    CheckUtf8(RedirectedError(AuthorizeRaw(base + '&' + OAuth2Form([
      'code_challenge', BAD_CHALLENGES[i], 'code_challenge_method', 'S256'])),
      APP_CB, 'invalid_request'), 'challenge %', [BAD_CHALLENGES[i]]);
  // no PKCE at all
  Check(RedirectedError(AuthorizeRaw(base), APP_CB, 'invalid_request'));
  // repeated
  Check(RedirectedError(AuthorizeRaw(base + '&' + OAuth2Form([
    'code_challenge', challenge, 'code_challenge_method', 'S256',
    'code_challenge', OAuth2PkceChallenge(OAuth2PkceVerifier)])),
    APP_CB, 'invalid_request'), 'two challenges');
  Check(RedirectedError(AuthorizeRaw(base + '&' + OAuth2Form([
    'code_challenge', challenge, 'code_challenge_method', 'plain',
    'code_challenge_method', 'S256'])), APP_CB, 'invalid_request'),
    'two methods');
  // RFC 7636 4.1: a verifier is 43 to 128 unreserved characters - a challenge
  // computed from an invalid verifier is never satisfied
  for i := 0 to 5 do
  begin
    case i of
      0:
        v := copy(VERIFIER, 1, 42);
      1:
        v := Many('a', 129);
      2:
        v := copy(VERIFIER, 1, 42) + '+';
      3:
        v := copy(VERIFIER, 1, 42) + '/';
      4:
        v := copy(VERIFIER, 1, 42) + #0;
      5:
        v := copy(VERIFIER, 1, 41) + #$C3#$A9;
    end;
    code := NewCode('public-app', APP_CB, v);
    CheckUtf8(Exchange('public-app', code, APP_CB, v, t) = HTTP_BADREQUEST,
      'verifier %', [i]);
    CheckEqual(t.AccessToken, 'invalid_grant');
  end;
  // the bounds are accepted
  v := Many('a', 128);
  code := NewCode('public-app', APP_CB, v);
  CheckEqual(Exchange('public-app', code, APP_CB, v, t), HTTP_SUCCESS, '128');
  // a verifier is required, exact, and sent once
  code := NewCode('public-app', APP_CB, VERIFIER);
  CheckEqual(Exchange('public-app', code, APP_CB, '', t), HTTP_BADREQUEST);
  CheckEqual(t.AccessToken, 'invalid_request', 'no verifier');
  CheckEqual(Exchange('public-app', code, APP_CB, challenge, t),
    HTTP_BADREQUEST, 'the challenge is not the verifier');
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER + '~', t),
    HTTP_BADREQUEST, 'longer');
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER + #0, t),
    HTTP_BADREQUEST, 'NUL');
  CheckEqual(Exchange('public-app', code, APP_CB, LowerCase(VERIFIER), t),
    HTTP_BADREQUEST, 'case');
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t, '',
    '&code_verifier=' + VERIFIER), HTTP_BADREQUEST, 'twice');
  CheckEqual(t.AccessToken, 'invalid_request');
  r := Call('POST', '/oauth/token?code_verifier=' + VERIFIER, OAuth2Form([
    'grant_type', 'authorization_code', 'client_id', 'public-app', 'code',
    code, 'redirect_uri', APP_CB]), FORM_TYPE);
  CheckEqual(r.Status, HTTP_BADREQUEST, 'verifier in the query');
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t), HTTP_SUCCESS);
end;

procedure TTestOAuth2Hardening.RedirectUris;
const
  // none of them is registered: no redirection, whatever else is wrong
  BAD: array[0..58] of RawUtf8 = (
    '',
    'https://APP.example.com/cb',
    'HTTPS://app.example.com/cb',
    'https://app.example.com/CB',
    'https://app.example.com/cb/',
    'https://app.example.com/cb?x=1',
    'https://app.example.com/cb#frag',
    'https://app.example.com/cb/../cb',
    'https://app.example.com/./cb',
    'https://app.example.com/x/../cb',
    'https://app.example.com/%63b',
    'https://app.example.com/cb%2F',
    'https://app.example.com/cb%00',
    'https://app.example.com//cb',
    'https://app.example.com:443/cb',
    'https://app.example.com./cb',
    'https://app.example.com@evil.example/cb',
    'https://user:pw@app.example.com/cb',
    'https://evil.example\@app.example.com/cb',
    'https://evil.example#@app.example.com/cb',
    'https://evil.example?@app.example.com/cb',
    'https://app.example.com.evil.example/cb',
    'https://evil.example/https://app.example.com/cb',
    'https://app.example.com\cb',
    '//app.example.com/cb',
    'https:/app.example.com/cb',
    'https:app.example.com/cb',
    'http://app.example.com/cb',
    ' https://app.example.com/cb',
    'https://app.example.com/cb ',
    'javascript:alert(1)//https://app.example.com/cb',
    'data:text/html,https://app.example.com/cb',
    'https://app.example.com/cb'#13#10'Set-Cookie: a=b',
    'https://app.example.com/cb%0d%0aSet-Cookie:%20a=b',
    'https://xn--pp-xia.example.com/cb',
    'https://'#$D0#$B0'pp.example.com/cb', // cyrillic a
    'http://localhost/cb',
    'http://localhost:8080/cb',
    'http://127.0.0.2:8080/cb',
    'http://127.1:8080/cb',
    'http://0x7f.1:8080/cb',
    'http://0x7f.0.0.1:8080/cb',
    'http://2130706433:8080/cb',
    'http://0177.0.0.1:8080/cb',
    'http://127.0.0.1.:8080/cb',
    'http://127.0.0.1:0/cb',
    'http://127.0.0.1:65536/cb',
    'http://127.0.0.1:080/cb',
    'http://127.0.0.1:80:80/cb',
    'http://127.0.0.1:/cb',
    'http://127.0.0.1:8080@evil.example/cb',
    'http://127.0.0.1:8080/cb/',
    'http://127.0.0.1:8080/other',
    'http://127.0.0.1:8080',
    'https://127.0.0.1:8080/cb',
    'http://[::1/cb',
    'http://[::1]evil.example/cb',
    'http://[0:0:0:0:0:0:0:1]:8080/cb',
    'http://[::ffff:127.0.0.1]:8080/cb');
  // RFC 8252 7.3: any port of the registered loopback IP literals
  GOOD: array[0..5] of RawUtf8 = (
    'https://app.example.com/cb',
    'http://127.0.0.1/cb',
    'http://127.0.0.1:1/cb',
    'http://127.0.0.1:65535/cb',
    'http://[::1]/cb',
    'http://[::1]:49152/cb');
var
  i: PtrInt;
  r: TOAuth2ServerResponse;
  loc, state, url, challenge: RawUtf8;
begin
  NewServer;
  challenge := OAuth2PkceChallenge(VERIFIER);
  // RFC 6749 3.1.2.4, RFC 9700 4.1: an exact match, or no redirection at all
  for i := 0 to high(BAD) do
  begin
    CheckUtf8(Refused(Authorize('public-app', BAD[i], VERIFIER)),
      'refused %', [BAD[i]]);
    // RFC 6749 4.1.2.1: neither through an error of the request
    CheckUtf8(Refused(AuthorizeRaw(OAuth2Form(['response_type', 'token',
      'client_id', 'public-app', 'redirect_uri', BAD[i], 'scope', #1,
      'state', 'xyz']))), 'no open redirect %', [BAD[i]]);
  end;
  for i := 0 to high(GOOD) do
    CheckUtf8(Authorize('public-app', GOOD[i], VERIFIER).Status = HTTP_SUCCESS,
      'accepted %', [GOOD[i]]);
  // the redirect URI of another client, or of nobody
  Check(Refused(Authorize('other-app', LOOP4_CB, VERIFIER)));
  Check(Refused(Authorize('nobody', APP_CB, VERIFIER)));
  Check(Refused(Authorize('', APP_CB, VERIFIER)));
  Check(Refused(Authorize('rs-app', APP_CB, VERIFIER)), 'no redirect URI');
  // sent twice: never the second, never the first
  Check(Refused(Authorize('public-app', APP_CB, VERIFIER,
    '&redirect_uri=' + UrlEncode('https://evil.example/cb'))));
  Check(Refused(Authorize('public-app', 'https://evil.example/cb', VERIFIER,
    '&redirect_uri=' + UrlEncode(APP_CB))));
  Check(Refused(Authorize('public-app', APP_CB, VERIFIER,
    '&redirect%5Furi=' + UrlEncode('https://evil.example/cb'))), 'encoded');
  Check(Refused(Authorize('public-app', APP_CB, VERIFIER,
    '&client_id=other-app')), 'two clients');
  // an error is sent to the validated URI only, with the port asked for
  r := AuthorizeRaw(OAuth2Form(['response_type', 'token', 'client_id',
    'public-app', 'redirect_uri', 'http://127.0.0.1:7777/cb', 'state', 'xyz']));
  Check(RedirectedError(r, 'http://127.0.0.1:7777/cb',
    'unsupported_response_type'));
  // RFC 6749 A.5: a state has no control character, as CR, LF or NUL
  for i := 0 to 3 do
  begin
    case i of
      0:
        state := 'a'#13#10'Set-Cookie: sid=1'#13#10#13#10'<html>';
      1:
        state := 'a'#10'b';
      2:
        state := 'a'#0'b';
      3:
        state := #9;
    end;
    r := AuthorizeRaw(OAuth2Form(['response_type', 'code', 'client_id',
      'public-app', 'redirect_uri', APP_CB, 'code_challenge', challenge,
      'code_challenge_method', 'S256', 'state', state]));
    Check(RedirectedError(r, APP_CB, 'invalid_request'), 'state');
    CheckEqual(HeaderLines(r.Headers), 3, 'Location, Cache-Control, Pragma');
    Check(PosEx('state=', Location(r)) = 0, 'not echoed');
  end;
  // the separators of a state never reach the Location header raw
  state := 'a Set-Cookie: sid=1;<html>&code=forged&error=none&iss=https://' +
    'evil.example#%0D%0A+' + NotUtf8 + #127;
  r := AuthorizeRaw(OAuth2Form(['response_type', 'token', 'client_id',
    'public-app', 'redirect_uri', APP_CB, 'state', state]));
  Check(RedirectedError(r, APP_CB, 'unsupported_response_type'));
  CheckEqual(HeaderLines(r.Headers), 3, 'Location, Cache-Control, Pragma');
  loc := Location(r);
  CheckEqual(QueryParam(loc, 'state'), state, 'echoed exactly');
  Check(PosExChar('#', loc) = 0, 'no fragment');
  Check(PosExChar(' ', loc) = 0, 'no space');
  // the same state through a successful authorization
  r := AuthorizeRaw(OAuth2Form(['response_type', 'code', 'client_id',
    'public-app', 'redirect_uri', APP_CB, 'code_challenge', challenge,
    'code_challenge_method', 'S256', 'state', state]));
  CheckEqual(r.Status, HTTP_SUCCESS);
  url := fServer.ApproveAuthorization(fPending.Id, 'alice', 'read');
  Check(copy(url, 1, length(APP_CB) + 6) = APP_CB + '?code=', 'approved');
  Check(PosExChar(#13, url) + PosExChar(#10, url) + PosExChar('#', url) = 0);
  CheckEqual(QueryParam(url, 'state'), state);
  CheckEqual(QueryParam(url, 'iss'), ISSUER, 'RFC 9207');
  // and through a refusal, whose description comes from the application
  r := AuthorizeRaw(OAuth2Form(['response_type', 'code', 'client_id',
    'public-app', 'redirect_uri', APP_CB, 'code_challenge', challenge,
    'code_challenge_method', 'S256', 'state', state]));
  url := fServer.DenyAuthorization(fPending.Id,
    'no'#13#10'Location: https://evil.example&error=none#');
  Check(copy(url, 1, length(APP_CB) + 7) = APP_CB + '?error=', 'denied');
  Check(PosExChar(#13, url) + PosExChar(#10, url) + PosExChar('#', url) = 0);
  CheckEqual(QueryParam(url, 'error'), 'access_denied');
  CheckEqual(QueryParam(url, 'state'), state);
  // a state too long is not echoed
  r := AuthorizeRaw(OAuth2Form(['response_type', 'code', 'client_id',
    'public-app', 'redirect_uri', APP_CB, 'code_challenge', challenge,
    'code_challenge_method', 'S256', 'state', Many('s', 1025)]));
  Check(RedirectedError(r, APP_CB, 'invalid_request'));
  Check(length(Location(r)) < 300, 'state dropped');
  // the core rules, as a client would be registered
  for i := 1 to high(BAD) do
    if (i <> 14) and (i <> 15) and (i <> 34) and (i <> 13) and (i <> 10) and
       (i <> 11) and (i <> 12) and (i <> 3) and (i <> 4) and (i <> 33) and
       (i <> 36) and (i <> 37) and (i <> 21) and (i <> 22) and (i <> 54) and
       (i <> 51) and (i <> 52) and (i <> 53) then
      CheckUtf8(OAuth2RedirectUriError(BAD[i]) <> '', 'invalid %', [BAD[i]]);
  for i := 0 to high(BAD) do
  begin
    Check(not OAuth2RedirectSame(APP_CB, BAD[i]));
    Check(not OAuth2RedirectSame(LOOP4_CB, BAD[i]));
    Check(not OAuth2RedirectSame(LOOP6_CB, BAD[i]));
  end;
  // RFC 8252 7.3: a registered port is exact, and https is not any-port
  Check(not OAuth2RedirectSame('http://127.0.0.1:8080/cb',
    'http://127.0.0.1:8081/cb'));
  Check(not OAuth2RedirectSame('http://127.0.0.1:8080/cb',
    'http://127.0.0.1/cb'));
  Check(not OAuth2RedirectSame('https://app.example.com/cb',
    'https://app.example.com:8443/cb'));
  Check(not OAuth2RedirectSame('http://127.0.0.1/cb', 'http://[::1]:80/cb'));
  Check(not OAuth2RedirectSame('http://127.0.0.1/cb',
    'https://127.0.0.1:80/cb'), 'scheme');
end;

procedure TTestOAuth2Hardening.RefreshTokens;
var
  t, t2, t3, t4: TOAuth2TokenResponse;
  gid: RawUtf8;
  r: TOAuth2ServerResponse;
begin
  NewServer;
  // RFC 9700 4.14.2: a rotated token presented again revokes the whole grant
  Check(NewTokens('public-app', t));
  gid := GrantOf(t.AccessToken);
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_SUCCESS);
  Check(t2.RefreshToken <> t.RefreshToken, 'rotated');
  CheckEqual(Refresh('public-app', t2.RefreshToken, t3), HTTP_SUCCESS);
  CheckEqual(Refresh('public-app', t.RefreshToken, t4), HTTP_BADREQUEST);
  CheckEqual(t4.AccessToken, 'invalid_grant');
  Check(not fServer.GrantActive(gid), 'reuse revokes the grant');
  CheckEqual(Refresh('public-app', t3.RefreshToken, t4), HTTP_BADREQUEST,
    'the latest token too');
  CheckEqual(ord(Bearer(t.AccessToken)), ord(oeInvalidToken));
  CheckEqual(ord(Bearer(t2.AccessToken)), ord(oeInvalidToken));
  CheckEqual(ord(Bearer(t3.AccessToken)), ord(oeInvalidToken));
  Check(Inactive(t3.RefreshToken));
  Check(Inactive(t3.AccessToken));
  // RFC 6749 6: a refresh token is bound to its client
  Check(NewTokens('public-app', t));
  gid := GrantOf(t.AccessToken);
  CheckEqual(Refresh('other-app', t.RefreshToken, t2), HTTP_BADREQUEST,
    'another client');
  CheckEqual(Refresh('basic-app', t.RefreshToken, t2,
    BasicAuth('basic-app:basic-secret')), HTTP_BADREQUEST);
  CheckEqual(Refresh('', t.RefreshToken, t2), HTTP_UNAUTHORIZED, 'no client');
  Check(fServer.GrantActive(gid), 'a stranger can not revoke');
  // never from the query, never the access token, never the stored hash
  r := Call('POST', '/oauth/token?refresh_token=' + t.RefreshToken,
    'grant_type=refresh_token&client_id=public-app', FORM_TYPE);
  CheckEqual(r.Status, HTTP_BADREQUEST, 'query');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_request');
  CheckEqual(Refresh('public-app', t.AccessToken, t2), HTTP_BADREQUEST);
  CheckEqual(Refresh('public-app', OAuth2TokenHash(t.RefreshToken), t2),
    HTTP_BADREQUEST);
  CheckEqual(Refresh('public-app', t.RefreshToken + #0, t2), HTTP_BADREQUEST);
  CheckEqual(Refresh('public-app', t.RefreshToken, t2, '',
    '&refresh_token=' + t.RefreshToken), HTTP_BADREQUEST, 'twice');
  CheckEqual(ord(Bearer(t.RefreshToken)), ord(oeInvalidToken));
  // RFC 6749 6: the scope is never widened
  CheckEqual(Refresh('public-app', t.RefreshToken, t2, '',
    '&scope=read+write'), HTTP_BADREQUEST, 'wider');
  CheckEqual(t2.AccessToken, 'invalid_scope');
  CheckEqual(Refresh('public-app', t.RefreshToken, t2, '', '&scope=admin'),
    HTTP_BADREQUEST);
  CheckEqual(Refresh('public-app', t.RefreshToken, t2, '', '&scope=READ'),
    HTTP_BADREQUEST, 'case');
  CheckEqual(Refresh('public-app', t.RefreshToken, t2, '', '&scope=%2A'),
    HTTP_BADREQUEST, 'wildcard');
  CheckEqual(Refresh('public-app', t.RefreshToken, t2, '',
    '&scope=read&scope=write'), HTTP_BADREQUEST, 'twice');
  // RFC 8707 2.2: nor the resource changed
  CheckEqual(Refresh('public-app', t.RefreshToken, t2, '',
    '&resource=' + UrlEncode(OTHER)), HTTP_BADREQUEST, 'another resource');
  CheckEqual(t2.AccessToken, 'invalid_target');
  CheckEqual(Refresh('public-app', t.RefreshToken, t2, '',
    '&resource=' + UrlEncode(MCP) + '&resource=' + UrlEncode(OTHER)),
    HTTP_BADREQUEST, 'two resources');
  // none of these attempts used the token
  CheckEqual(Refresh('public-app', t.RefreshToken, t2, '',
    '&resource=' + UrlEncode(MCP)), HTTP_SUCCESS);
  CheckEqual(t2.Scope, 'read');
  CheckEqual(ord(Bearer(t2.AccessToken)), ord(oeNone));
  // a narrowed access token does not narrow the grant, nor widen it
  Check(NewTokens('public-app', t, 'read write'));
  CheckEqual(Refresh('public-app', t.RefreshToken, t2, '', '&scope=write'),
    HTTP_SUCCESS);
  CheckEqual(t2.Scope, 'write');
  CheckEqual(Refresh('public-app', t2.RefreshToken, t3, '',
    '&scope=write+admin'), HTTP_BADREQUEST);
  CheckEqual(Refresh('public-app', t2.RefreshToken, t3), HTTP_SUCCESS);
  CheckEqual(t3.Scope, 'read write');
  // the refresh token of a confidential client needs its secret
  Check(NewTokens('basic-app', t, 'read', BasicAuth('basic-app:basic-secret')));
  CheckEqual(Refresh('basic-app', t.RefreshToken, t2), HTTP_UNAUTHORIZED);
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_BADREQUEST);
  CheckEqual(Refresh('basic-app', t.RefreshToken, t2,
    BasicAuth('basic-app:basic-secret')), HTTP_SUCCESS);
  // expiry, at the second
  Check(NewTokens('public-app', t));
  inc(fNow, 30 * SecsPerDay - 1);
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_SUCCESS,
    'last second');
  inc(fNow, 30 * SecsPerDay);
  CheckEqual(Refresh('public-app', t2.RefreshToken, t3), HTTP_BADREQUEST,
    'expired');
  CheckEqual(t3.AccessToken, 'invalid_grant');
  fNow := UnixTimeUtc;
  // RFC 7009: revoked through the endpoint, by its client only
  Check(NewTokens('public-app', t));
  gid := GrantOf(t.AccessToken);
  CheckEqual(PostForm('/oauth/revoke', OAuth2Form(['client_id', 'other-app',
    'token', t.RefreshToken])).Status, HTTP_SUCCESS);
  Check(fServer.GrantActive(gid), 'another client revokes nothing');
  CheckEqual(PostForm('/oauth/revoke', OAuth2Form(['token',
    t.RefreshToken])).Status, HTTP_UNAUTHORIZED);
  CheckEqual(Call('POST', '/oauth/revoke?' + OAuth2Form(['client_id',
    'public-app', 'token', t.RefreshToken]), '', FORM_TYPE).Status,
    HTTP_UNAUTHORIZED, 'query');
  Check(fServer.GrantActive(gid));
  CheckEqual(PostForm('/oauth/revoke', OAuth2Form(['client_id', 'public-app',
    'token', t.RefreshToken])).Status, HTTP_SUCCESS);
  Check(not fServer.GrantActive(gid));
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_BADREQUEST);
  CheckEqual(ord(Bearer(t.AccessToken)), ord(oeInvalidToken));
  // the grace window: parallel refreshes of one client, not a theft
  NewServer(nil, 5);
  Check(NewTokens('public-app', t));
  gid := GrantOf(t.AccessToken);
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_SUCCESS);
  inc(fNow, 5);
  CheckEqual(Refresh('public-app', t.RefreshToken, t3), HTTP_BADREQUEST,
    'refused within the window');
  Check(fServer.GrantActive(gid), 'but not revoked');
  inc(fNow);
  CheckEqual(Refresh('public-app', t.RefreshToken, t3), HTTP_BADREQUEST);
  Check(not fServer.GrantActive(gid), 'revoked after the window');
  // within the window, but once the successor was used: a theft
  Check(NewTokens('public-app', t));
  gid := GrantOf(t.AccessToken);
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_SUCCESS);
  CheckEqual(Refresh('public-app', t2.RefreshToken, t3), HTTP_SUCCESS);
  CheckEqual(Refresh('public-app', t.RefreshToken, t4), HTTP_BADREQUEST);
  Check(not fServer.GrantActive(gid), 'the successor was used');
  // rotation from several threads
  CheckServerRaces(5);
  NewServer;
  CheckServerRaces(0);
end;

procedure TTestOAuth2Hardening.JwtAccessTokens;
var
  t: TOAuth2TokenResponse;
  access: TOAuth2AccessToken;
  good, h, p, s, gid, json, sig: RawUtf8;
  bad: TRawUtf8DynArray;
  i, forged: PtrInt;
  iat: TUnixTime;

  procedure Add(const Jwt: RawUtf8);
  begin
    AddRawUtf8(bad, Jwt);
  end;

  function Head(const Json: RawUtf8): RawUtf8;
  begin
    result := BinToBase64uri(Json);
  end;

begin
  NewServer;
  Check(NewTokens('public-app', t));
  good := t.AccessToken;
  iat := fNow;
  CheckEqual(ord(fResource.Verify('Bearer ' + good, [], access)), ord(oeNone));
  gid := access.GrantId;
  SplitJwt(good, h, p, s);
  json := Base64uriToBin(p);
  Check(PosEx('"scope":"read"', json) > 0, 'payload');
  // RFC 9068 2.1: an access token says it is one
  CheckEqual(Base64uriToBin(h), '{"alg":"HS256","typ":"at+jwt"}', 'header');
  // RFC 8725 3.1, 3.2: the algorithm is the one of the server, never "none"
  Add(Head('{"alg":"none","typ":"JWT"}') + '.' + p + '.');
  Add(Head('{"alg":"none","typ":"JWT"}') + '.' + p + '.' + s);
  Add(Head('{"alg":"None","typ":"JWT"}') + '.' + p + '.');
  Add(Head('{"alg":"NONE"}') + '.' + p + '.');
  Add(Head('{"alg":"nOnE","typ":"JWT"}') + '.' + p);
  Add(Head('{"alg":"HS384","typ":"JWT"}') + '.' + p + '.' + s);
  Add(Head('{"alg":"RS256","typ":"JWT"}') + '.' + p + '.' + s);
  Add(Head('{"alg":"ES256","typ":"JWT"}') + '.' + p + '.' + s);
  Add(Head('{"alg":"hs256","typ":"JWT"}') + '.' + p + '.' + s);
  // a modified header: the signature covers it
  Add(Head('{"typ":"JWT","alg":"HS256"}') + '.' + p + '.' + s);
  Add(Head('{"alg":"HS256","typ":"JWT"}') + '.' + p + '.' + s);
  Add(Head('{"typ":"at+jwt","alg":"HS256"}') + '.' + p + '.' + s);
  Add(Head('{"alg":"HS256","typ":"application/at+jwt"}') + '.' + p + '.' + s);
  Add(Head('{"alg":"HS256"}') + '.' + p + '.' + s);
  Add(Head('{"alg":"HS256","typ":"JWT","kid":"../../etc/passwd"}') + '.' + p +
    '.' + s);
  Add(Head('{"alg":"HS256","typ":"JWT","jku":"https://evil.example/k"}') +
    '.' + p + '.' + s);
  Add(Head('{"alg":"HS256","typ":"JWT"} ') + '.' + p + '.' + s);
  Add(h + '=.' + p + '.' + s);
  // a modified payload
  Add(h + '.' + BinToBase64uri(StringReplaceAll(json, '"scope":"read"',
    '"scope":"read admin"')) + '.' + s);
  Add(h + '.' + BinToBase64uri(StringReplaceAll(json, '"alice"', '"admin"')) +
    '.' + s);
  Add(h + '.' + BinToBase64uri(json + ' ') + '.' + s);
  Add(h + '.' + p + '=.' + s);
  // a modified, truncated or missing signature
  Add(h + '.' + p + '.');
  Add(h + '.' + p);
  Add(h + '.' + p + '.' + copy(s, 1, length(s) - 1));
  Add(h + '.' + p + '.' + copy(s, 1, 4));
  Add(h + '.' + p + '.' + s + 'A');
  sig := s;
  sig[1] := AnsiChar(ord(sig[1]) xor 1);
  Add(h + '.' + p + '.' + sig);
  Add(h + '.' + p + '.' + BinToBase64uri(Many(#0, 32)));
  // extra dots, extra parts, white space
  Add(good + '.');
  Add(good + '.' + s);
  Add('.' + good);
  Add(h + '.' + p + '..' + s);
  Add(h + '..' + p + '.' + s);
  Add(h + '.' + h + '.' + p + '.' + s);
  Add('.');
  Add('..');
  Add('...');
  Add('a.b.c');
  Add(h);
  Add(h + '.');
  Add(good + ' ' + good);
  Add(good + #13#10'X-Admin: 1');
  // RFC 6750 2.1: "Bearer", spaces, the token - no NUL nor control character
  // is trimmed around it
  Add(good + #0);
  Add(good + #0'A');
  Add(#0 + good);
  Add(#9 + good);
  Add(good + #10);
  Add(h + '.' + p + #0'.' + s);
  Add(h + '.' + p + '. ' + s);
  Add(h + ' .' + p + '.' + s);
  // huge
  Add(Many('A', 1 shl 20));
  Add(h + '.' + Many('A', 1 shl 20) + '.' + s);
  Add(h + '.' + p + '.' + Many('A', 1 shl 20));
  Add(good + Many('.', 1 shl 16));
  Add(Many(good + '.', 200));
  // another key
  with OAuth2JwtHS256('another secret of at least 32 bytes long') do
  try
    Options := Options + [joAllowUnexpectedClaims];
    Add(Compute(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
      'public-app', 'scope', 'read', 'iat', iat, 'exp', iat + 3600, 'jti',
      'x', OAUTH2_GRANT_CLAIM, gid]));
  finally
    Free;
  end;
  // RFC 9068 4, RFC 8725 3.8, 3.9: signed by the server, with hostile claims
  forged := length(bad);
  CheckEqual(ord(Bearer(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP,
    'client_id', 'public-app', 'scope', 'read', 'iat', iat, 'exp', iat + 60,
    OAUTH2_GRANT_CLAIM, gid]))), ord(oeNone), 'the forge is sound');
  Add(Forge(['iss', ISSUER + '/', 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read', 'iat', iat, 'exp', iat + 60,
    OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', 'https://AS.example.com', 'sub', 'alice', 'aud', MCP,
    'client_id', 'public-app', 'scope', 'read', 'iat', iat, 'exp', iat + 60,
    OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', 'https://evil.example', 'sub', 'alice', 'aud', MCP,
    'client_id', 'public-app', 'scope', 'read', 'iat', iat, 'exp', iat + 60,
    OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['sub', 'alice', 'aud', MCP, 'client_id', 'public-app', 'scope',
    'read', 'iat', iat, 'exp', iat + 60, OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', OTHER, 'client_id',
    'public-app', 'scope', 'read', 'iat', iat, 'exp', iat + 60,
    OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP + '/', 'client_id',
    'public-app', 'scope', 'read', 'iat', iat, 'exp', iat + 60,
    OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', 'https://API.example.com/mcp',
    'client_id', 'public-app', 'scope', 'read', 'iat', iat, 'exp', iat + 60,
    OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', _ArrFast([OTHER, MCP]),
    'client_id', 'public-app', 'scope', 'read', 'iat', iat, 'exp', iat + 60,
    OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'client_id', 'public-app',
    'scope', 'read', 'iat', iat, 'exp', iat + 60, OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'aud', MCP, 'client_id', 'public-app', 'scope',
    'read', 'iat', iat, 'exp', iat + 60, OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'scope', 'read',
    'iat', iat, 'exp', iat + 60, OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read', 'iat', iat, 'exp', iat + 60]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read', 'iat', iat, 'exp', iat + 60,
    OAUTH2_GRANT_CLAIM, 'unknown-grant']));
  // "exp" at its bounds
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read', 'iat', iat, OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read', 'iat', iat - 60, 'exp', iat,
    OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read', 'iat', iat - 60, 'exp', iat - 1,
    OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read', 'iat', iat, 'exp', 0,
    OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read', 'iat', iat, 'exp', -1,
    OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read', 'iat', iat, 'exp', 'never',
    OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read', 'iat', iat, 'exp', true,
    OAUTH2_GRANT_CLAIM, gid]));
  // "iat" and "nbf" in the future
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read', 'iat', iat + 3600, 'exp', iat + 7200,
    OAUTH2_GRANT_CLAIM, gid]));
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read', 'iat', iat, 'nbf', iat + 3600, 'exp',
    iat + 7200, OAUTH2_GRANT_CLAIM, gid]));
  // a scope which is not one
  Add(Forge(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read"admin', 'iat', iat, 'exp', iat + 60,
    OAUTH2_GRANT_CLAIM, gid]));
  for i := 0 to high(bad) do
    CheckUtf8(Bearer(bad[i]) = oeInvalidToken, 'refused token %', [i]);
  // neither as a refresh token, nor by the other endpoints
  for i := 0 to forged - 1 do
    if length(bad[i]) < 4096 then
    begin
      CheckUtf8(Inactive(bad[i]), 'inactive %', [i]);
      CheckEqual(PostForm('/oauth/revoke', OAuth2Form(['client_id',
        'public-app', 'token', bad[i]])).Status, HTTP_SUCCESS);
    end;
  Check(fServer.GrantActive(gid), 'no forged token revoked the grant');
  CheckEqual(ord(Bearer(good)), ord(oeNone), 'still valid');
  // the clock of the server, at the second - RFC 9068 4
  fNow := iat + 3599;
  CheckEqual(ord(Bearer(good)), ord(oeNone), 'last second');
  fNow := iat + 3600;
  CheckEqual(ord(Bearer(good)), ord(oeInvalidToken), 'exp');
  Check(Inactive(good));
  fNow := iat - 60;
  CheckEqual(ord(Bearer(good)), ord(oeNone), 'clock skew');
  fNow := iat - 61;
  CheckEqual(ord(Bearer(good)), ord(oeInvalidToken), 'iat in the future');
  fNow := iat;
  // RFC 9068 4, RFC 8725 3.11: signed by the key of the server, with sound
  // claims, but not typed as an access token - e.g. an ID token, a logout
  // token or any JWT of another application sharing the key
  CheckTyp(gid, iat);
  // a resource server never accepts the "none" algorithm, nor claims of its own
  try
    TOAuth2ResourceServer.Create(ISSUER, MCP, TJwtNone.Create([], [], 0), [],
      true).Free;
    Check(false, 'none');
  except
    on E: EOAuth2Server do
      Check(true);
  end;
end;

procedure TTestOAuth2Hardening.CheckTyp(const GrantId: RawUtf8;
  Iat: TUnixTime);
const
  // the "typ" of the header, as JSON - '' for none
  REFUSED: array[0..21] of RawUtf8 = (
    '"typ":"JWT"',
    '"typ":"jwt"',
    '',
    '"typ":""',
    '"typ":null',
    '"typ":1',
    '"typ":["at+jwt"]',
    '"typ":{"at":"jwt"}',
    '"typ":"at+jwt "',
    '"typ":" at+jwt"',
    '"typ":"at+jwt\u0000"',
    '"typ":"at+jw"',
    '"typ":"at+jwtx"',
    '"typ":"application/jwt"',
    '"typ":"application/at+jwt+x"',
    '"typ":"text/at+jwt"',
    '"typ":"applicationat+jwt"',
    '"typ":"id_token+jwt"',
    '"typ":"logout+jwt"',
    '"TYP":"at+jwt"',
    '"typ":"at+jwt","typ":"JWT"',
    '"typ":"JWT","typ":"at+jwt"');
  // RFC 9068 4: the media type, and its case-insensitive forms
  ACCEPTED: array[0..3] of RawUtf8 = (
    'at+jwt',
    'AT+JWT',
    'application/at+jwt',
    'Application/At+Jwt');
var
  claims: TDocVariantData;
  tok, head: RawUtf8;
  i: PtrInt;

  function Sign(const Header: RawUtf8): RawUtf8;
  begin
    result := BinToBase64uri(Header) + '.' + BinToBase64uri(claims.ToJson);
    result := result + '.' + TJwtSigner(fServer.Jwt).ComputeSignature(result);
  end;

  procedure CheckRefused(const Token, Why: RawUtf8);
  begin
    CheckUtf8(Bearer(Token) = oeInvalidToken, 'guard %', [Why]);
    CheckUtf8(Inactive(Token), 'introspection %', [Why]);
    CheckUtf8(Inactive(Token, 'access_token'), 'hint %', [Why]);
    CheckEqual(PostForm('/oauth/revoke', OAuth2Form(['client_id',
      'public-app', 'token', Token])).Status, HTTP_SUCCESS);
  end;

begin
  claims.InitObject(['iss', ISSUER, 'sub', 'alice', 'aud', MCP, 'client_id',
    'public-app', 'scope', 'read', 'iat', Iat, 'exp', Iat + 60, 'jti', 'j1',
    OAUTH2_GRANT_CLAIM, GrantId], JSON_FAST);
  for i := 0 to high(REFUSED) do
  begin
    head := '{"alg":"HS256"';
    if REFUSED[i] <> '' then
      head := head + ',' + REFUSED[i];
    CheckRefused(Sign(head + '}'), REFUSED[i]);
  end;
  // the same claims through TJwtAbstract.Compute(), i.e. "typ":"JWT"
  tok := fServer.Jwt.Compute(['iss', ISSUER, 'sub', 'alice', 'aud', MCP,
    'client_id', 'public-app', 'scope', 'read', 'iat', Iat, 'exp', Iat + 60,
    'jti', 'j1', OAUTH2_GRANT_CLAIM, GrantId]);
  CheckRefused(tok, 'Compute');
  // a sound "typ", but a header out of the RFC 7515 rules
  CheckRefused(Sign('{"alg":"HS256","typ":"at+jwt","crit":["exp"]}'), 'crit');
  CheckRefused(Sign('{"alg":"hs256","typ":"at+jwt"}'), 'alg case');
  CheckRefused(Sign('{"alg":"HS256","alg":"HS256","typ":"at+jwt"}'), 'two alg');
  CheckRefused(Sign('{"typ":"at+jwt"}'), 'no alg');
  CheckRefused(Sign('["HS256","at+jwt"]'), 'not an object');
  CheckRefused(Sign('{"alg":"HS256","typ":"at+jwt"'), 'truncated');
  CheckRefused(Sign('{"alg":"HS256","typ":"at+jwt"}x'), 'trailing text');
  CheckRefused(Sign('{"alg":"HS256","typ":"at+jwt"},{}'), 'two objects');
  CheckRefused(Sign('{"alg":"HS256","typ":"at+jwt"}}'), 'trailing brace');
  CheckRefused(Sign('{"alg":"HS256","typ":"at+jwt"}'#0'x'), 'trailing zero');
  // RFC 9068 2.2: "iat" and "jti" are required, as the other claims
  claims.Delete('jti');
  CheckRefused(Sign('{"alg":"HS256","typ":"at+jwt"}'), 'no jti');
  claims.AddValue('jti', '');
  CheckRefused(Sign('{"alg":"HS256","typ":"at+jwt"}'), 'void jti');
  claims.AddOrUpdateValue('jti', 'j1');
  claims.Delete('iat');
  CheckRefused(Sign('{"alg":"HS256","typ":"at+jwt"}'), 'no iat');
  claims.AddValue('iat', 0);
  CheckRefused(Sign('{"alg":"HS256","typ":"at+jwt"}'), 'iat of 0');
  claims.AddOrUpdateValue('iat', Iat);
  // none of them revoked the grant
  Check(fServer.GrantActive(GrantId), 'nothing revoked');
  for i := 0 to high(ACCEPTED) do
  begin
    tok := Sign('{"alg":"HS256","typ":"' + ACCEPTED[i] + '"}');
    CheckUtf8(Bearer(tok) = oeNone, 'accepted %', [ACCEPTED[i]]);
    CheckUtf8(not Inactive(tok), 'active %', [ACCEPTED[i]]);
  end;
  // any member order, and other members, are fine once signed
  CheckEqual(ord(Bearer(Sign('{"typ":"at+jwt","kid":"k1","alg":"HS256"}'))),
    ord(oeNone), 'order');
end;

procedure TTestOAuth2Hardening.Requests;
const
  TOKEN_PARAMS: array[0..6] of RawUtf8 = (
    'client_id', 'grant_type', 'code', 'redirect_uri', 'code_verifier',
    'scope', 'client_secret');
  AUTHORIZE_PARAMS: array[0..5] of RawUtf8 = (
    'response_type', 'state', 'code_challenge', 'code_challenge_method',
    'scope', 'resource');
  BAD_TYPES: array[0..7] of RawUtf8 = (
    '', 'application/json', 'text/plain', 'multipart/form-data; boundary=x',
    'application/xml', 'application/x-www-form', 'x-www-form-urlencoded',
    ' application/x-www-form-urlencoded');
  METHODS: array[0..6] of RawUtf8 = (
    'GET', 'HEAD', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'post');
  PATHS: array[0..3] of RawUtf8 = (
    '/oauth/token', '/oauth/revoke', '/oauth/introspect', '/oauth/register');
var
  t: TOAuth2TokenResponse;
  r: TOAuth2ServerResponse;
  code, form, base, state, bomb: RawUtf8;
  scopes: TRawUtf8DynArray;
  i, j: PtrInt;
  seed: cardinal;
  start: Int64;

  function Next: cardinal;
  begin
    // a fixed sequence: the same hostile bodies at every run
    seed := seed * 1664525 + 1013904223;
    result := seed shr 8;
  end;

  function Garbage: RawUtf8;
  const
    ALPHABET: RawUtf8 = '&&&===%%++'#0#13#10' abcdefghijklmnopqrstuvwxyz' +
      '_0123456789ABCDEF';
  var
    n: PtrInt;
  begin
    SetLength(result, Next mod 200);
    for n := 1 to length(result) do
      result[n] := ALPHABET[1 + Next mod cardinal(length(ALPHABET))];
    if Next and 3 = 0 then
      result := result + NotUtf8;
    // sometimes after a real parameter name
    case Next mod 6 of
      0:
        result := 'client_id=public-app&' + result;
      1:
        result := 'grant_type=refresh_token&refresh_token=' + result;
      2:
        result := 'grant_type=authorization_code&client_id=public-app&code=' +
          result;
      3:
        result := 'token=' + result + '&client_id=public-app';
    end;
  end;

begin
  NewServer;
  // RFC 6749 Appendix B: every byte of a value is encoded, a NUL as the others
  Check(OAuth2Form(['a', 'x'#0'y', 'b', #0]) = 'a=x%00y&b=%00');
  Check(OAuth2FormEncode(#0#0) = '%00%00');
  Check(OAuth2FormEncode('a b&c') = UrlEncode('a b&c'));
  Check(OAuth2FormValue('a=x%00y&b=%00', 'a') = 'x'#0'y');
  Check(OAuth2FormDecode('x%00y') = 'x'#0'y');
  // a raw NUL byte is not form-urlencoded: the value is not what precedes it
  Check(OAuth2FormValue('a=x'#0'y&b=z', 'a') <> 'x');
  CheckEqual(length(OAuth2FormValue('a=x'#0'y&b=z', 'a')), 3);
  CheckEqual(OAuth2FormValue('a=x'#0'y&b=z', 'b'), 'z');
  CheckEqual(OAuth2FormValue('a'#0'b=x', 'a'), '');
  code := NewCode('public-app', APP_CB, VERIFIER);
  form := OAuth2Form(['grant_type', 'authorization_code', 'client_id',
    'public-app', 'code', code, 'redirect_uri', APP_CB, 'code_verifier',
    VERIFIER]);
  CheckEqual(Token(StringReplaceAll(form, 'code=', 'code=x'#0), t),
    HTTP_BADREQUEST, 'raw NUL');
  CheckEqual(Token(form + #0, t), HTTP_BADREQUEST, 'raw NUL at the end');
  CheckEqual(Token(StringReplaceAll(form, 'public-app', 'public-app'#0'x'), t),
    HTTP_UNAUTHORIZED, 'raw NUL in the client');
  // RFC 6749 3.2: a parameter is not sent twice, even with the same value
  for i := 0 to high(TOKEN_PARAMS) do
  begin
    CheckEqual(Token(form + '&' + TOKEN_PARAMS[i] + '=a&' + TOKEN_PARAMS[i] +
      '=a', t), HTTP_BADREQUEST);
    CheckEqual(t.AccessToken, 'invalid_request', TOKEN_PARAMS[i]);
    CheckEqual(Token(TOKEN_PARAMS[i] + '=&' + TOKEN_PARAMS[i] + '=&' + form,
      t), HTTP_BADREQUEST, 'empty');
    CheckEqual(t.AccessToken, 'invalid_request', TOKEN_PARAMS[i]);
    CheckEqual(Token(StringReplaceAll(TOKEN_PARAMS[i], '_', '%5F') + '=x&' +
      form + '&' + TOKEN_PARAMS[i] + '=x', t), HTTP_BADREQUEST, 'encoded name');
    CheckEqual(t.AccessToken, 'invalid_request', TOKEN_PARAMS[i]);
    CheckEqual(Token(StringReplaceAll(TOKEN_PARAMS[i], 'c', '%63') + '=x&' +
      form + '&' + TOKEN_PARAMS[i] + '=x', t), HTTP_BADREQUEST, 'encoded name');
    CheckEqual(t.AccessToken, 'invalid_request', TOKEN_PARAMS[i]);
  end;
  CheckEqual(Token(form + '&resource=' + UrlEncode(MCP) + '&resource=' +
    UrlEncode(MCP), t), HTTP_BADREQUEST);
  CheckEqual(t.AccessToken, 'invalid_target', 'RFC 8707 2: one resource');
  // RFC 6749 3.2: parameters of the token endpoint are in the body only
  r := Call('POST', '/oauth/token?' + form, '', FORM_TYPE);
  CheckEqual(r.Status, HTTP_BADREQUEST, 'all in the query');
  CheckEqual(JsonU(r.Body, 'error'), 'invalid_request');
  r := Call('POST', '/oauth/token?grant_type=client_credentials',
    'grant_type=authorization_code&client_id=public-app', FORM_TYPE,
    BasicAuth('basic-app:basic-secret'));
  CheckEqual(r.Status, HTTP_UNAUTHORIZED, 'the query changes nothing');
  r := Call('POST', '/oauth/token?client_secret=post-secret',
    'grant_type=refresh_token&client_id=post-app&refresh_token=x', FORM_TYPE);
  CheckEqual(r.Status, HTTP_UNAUTHORIZED, 'secret in the query');
  r := Call('GET', '/oauth/token?' + form);
  CheckEqual(r.Status, HTTP_NOTALLOWED, 'GET');
  // an authorization request by POST reads its body only
  fPending.Id := '';
  r := Call('POST', '/oauth/authorize?' + OAuth2Form(['response_type', 'code',
    'client_id', 'public-app', 'redirect_uri', APP_CB, 'code_challenge',
    OAuth2PkceChallenge(VERIFIER), 'code_challenge_method', 'S256']), '',
    FORM_TYPE);
  Check(Refused(r), 'POST with a query');
  // the methods and the content types
  for i := 0 to high(PATHS) do
    for j := 0 to high(METHODS) do
    begin
      r := Call(METHODS[j], PATHS[i], form, FORM_TYPE);
      CheckUtf8(r.Status = HTTP_NOTALLOWED, '% %', [METHODS[j], PATHS[i]]);
      Check(PosEx('Allow: POST', r.Headers) > 0, 'Allow');
    end;
  for i := 0 to 2 do
    for j := 0 to high(BAD_TYPES) do
    begin
      r := Call('POST', PATHS[i], form, BAD_TYPES[j],
        BasicAuth('rs-app:rs-secret'));
      CheckUtf8(r.Status = HTTP_BADREQUEST, '% as %', [PATHS[i], BAD_TYPES[j]]);
    end;
  r := Call('POST', '/oauth/token', JsonEncode(['grant_type',
    'authorization_code', 'client_id', 'public-app', 'code', code,
    'redirect_uri', APP_CB, 'code_verifier', VERIFIER]), JSON_CONTENT_TYPE);
  CheckEqual(r.Status, HTTP_BADREQUEST, 'a JSON body');
  r := Call('PUT', '/oauth/authorize?' + form);
  CheckEqual(r.Status, HTTP_NOTALLOWED);
  for j := 1 to high(BAD_TYPES) do
  begin
    fPending.Id := '';
    Check(Refused(Call('POST', '/oauth/authorize', form, BAD_TYPES[j])));
  end;
  // paths are exact
  Check(not fServer.Process(OAuth2ServerRequest('POST', '/oauth/token/', form,
    FORM_TYPE), r));
  Check(not fServer.Process(OAuth2ServerRequest('POST', '/oauth//token', form,
    FORM_TYPE), r));
  Check(not fServer.Process(OAuth2ServerRequest('POST', '/OAUTH/TOKEN', form,
    FORM_TYPE), r));
  Check(not fServer.Process(OAuth2ServerRequest('POST', '/oauth/%74oken', form,
    FORM_TYPE), r));
  Check(not fServer.Process(OAuth2ServerRequest('POST', '/oauth/token;x', form,
    FORM_TYPE), r));
  Check(not fServer.Process(OAuth2ServerRequest('POST', '/oauth/../oauth/token',
    form, FORM_TYPE), r));
  // "+" is a space, as "%20" - and nothing else
  CheckEqual(Token(StringReplaceAll(form, 'authorization_code',
    'authorization+code'), t), HTTP_BADREQUEST);
  CheckEqual(t.AccessToken, 'unsupported_grant_type');
  CheckEqual(Token(StringReplaceAll(form, 'authorization_code',
    'authorization%20code'), t), HTTP_BADREQUEST);
  CheckEqual(Token(StringReplaceAll(form, 'authorization_code',
    'AUTHORIZATION_CODE'), t), HTTP_BADREQUEST, 'case');
  CheckEqual(Token(StringReplaceAll(form, 'authorization_code',
    'authorization_code%00'), t), HTTP_BADREQUEST, 'NUL');
  CheckEqual(Token(StringReplaceAll(form, 'authorization_code', 'password') +
    '&username=alice&password=x', t), HTTP_BADREQUEST, 'OAuth 2.1: no password');
  CheckEqual(t.AccessToken, 'unsupported_grant_type');
  CheckEqual(Token(StringReplaceAll(form, 'authorization_code',
    'urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer'), t),
    HTTP_BADREQUEST);
  Check(Authorize('public-app', APP_CB, VERIFIER,
    '&scope=read+write').Status = HTTP_SUCCESS);
  CheckEqual(OAuth2ScopeJoin(fPending.Scopes), 'read write');
  Check(Authorize('public-app', APP_CB, VERIFIER,
    '&scope=read%20write').Status = HTTP_SUCCESS);
  CheckEqual(OAuth2ScopeJoin(fPending.Scopes), 'read write');
  Check(RedirectedError(Authorize('public-app', APP_CB, VERIFIER,
    '&scope=read%2Bwrite'), APP_CB, 'invalid_scope'), 'a literal +');
  // RFC 6749 Appendix A: no parameter holds a NUL byte - it never matches,
  // and a value is never cut at it; neither does invalid UTF-8
  Check(Refused(Authorize('public-app'#0, APP_CB, VERIFIER)));
  Check(Refused(Authorize('public-app'#0'x', APP_CB, VERIFIER)));
  Check(Refused(Authorize(#0'public-app', APP_CB, VERIFIER)));
  Check(Refused(Authorize('public-app' + NotUtf8, APP_CB, VERIFIER)));
  Check(Refused(Authorize('public-app', APP_CB + #0, VERIFIER)));
  Check(Refused(AuthorizeRaw('client_id=public-app%00&redirect_uri=' +
    UrlEncode(APP_CB))));
  Check(Refused(AuthorizeRaw('client_id=public-app'#0'&redirect_uri=' +
    UrlEncode(APP_CB))), 'raw NUL');
  Check(RedirectedError(Authorize('public-app', APP_CB, VERIFIER,
    '&scope=read%00'), APP_CB, 'invalid_scope'));
  Check(RedirectedError(Authorize('public-app', APP_CB, VERIFIER,
    '&scope=%FF%FE'), APP_CB, 'invalid_scope'));
  Check(RedirectedError(Authorize('public-app', APP_CB, VERIFIER,
    '&scope=read%0Awrite'), APP_CB, 'invalid_scope'));
  Check(RedirectedError(Authorize('public-app', APP_CB, VERIFIER,
    '&resource=' + UrlEncode(MCP) + '%00'), APP_CB, 'invalid_target'));
  Check(RedirectedError(Authorize('public-app', APP_CB, VERIFIER,
    '&resource=' + UrlEncode(MCP + '/')), APP_CB, 'invalid_target'));
  Check(RedirectedError(Authorize('public-app', APP_CB, VERIFIER,
    '&resource=' + UrlEncode('https://API.example.com/mcp')), APP_CB,
    'invalid_target'));
  Check(RedirectedError(Authorize('public-app', APP_CB, VERIFIER,
    '&resource=' + UrlEncode(MCP + '#x')), APP_CB, 'invalid_target'));
  Check(RedirectedError(AuthorizeRaw(OAuth2Form(['response_type', 'code'#0,
    'client_id', 'public-app', 'redirect_uri', APP_CB])), APP_CB,
    'unsupported_response_type'));
  Check(RedirectedError(AuthorizeRaw(OAuth2Form(['response_type',
    'code token', 'client_id', 'public-app', 'redirect_uri', APP_CB])),
    APP_CB, 'unsupported_response_type'), 'OAuth 2.1: no implicit');
  Check(RedirectedError(AuthorizeRaw(OAuth2Form(['response_type',
    'token', 'client_id', 'public-app', 'redirect_uri', APP_CB])),
    APP_CB, 'unsupported_response_type'));
  // repeated parameters of the authorization request
  base := OAuth2Form(['response_type', 'code', 'client_id', 'public-app',
    'redirect_uri', APP_CB, 'code_challenge', OAuth2PkceChallenge(VERIFIER),
    'code_challenge_method', 'S256', 'state', 'xyz', 'scope', 'read',
    'resource', MCP]);
  CheckEqual(AuthorizeRaw(base).Status, HTTP_SUCCESS);
  for i := 0 to high(AUTHORIZE_PARAMS) do
  begin
    r := AuthorizeRaw(base + '&' + AUTHORIZE_PARAMS[i] + '=' +
      UrlEncode(OAuth2FormValue(base, AUTHORIZE_PARAMS[i])));
    CheckEqual(r.Status, HTTP_FOUND, AUTHORIZE_PARAMS[i]);
    Check(fPending.Id = '', 'nothing pending');
    Check(QueryParam(Location(r), 'error') <> '');
  end;
  // a state which is not text comes back as it was sent
  state := NotUtf8 + '%2B+ &=#'#127 + NotUtf8;
  r := AuthorizeRaw(OAuth2Form(['response_type', 'code', 'client_id',
    'public-app', 'redirect_uri', APP_CB, 'code_challenge',
    OAuth2PkceChallenge(VERIFIER), 'code_challenge_method', 'S256', 'state',
    state]));
  CheckEqual(r.Status, HTTP_SUCCESS);
  CheckEqual(QueryParam(fServer.ApproveAuthorization(fPending.Id, 'alice',
    'read'), 'state'), state);
  // oversized requests are answered, quickly, and store nothing
  start := GetTickCount64;
  CheckEqual(Token(Many('a=b&', 500000) + form + Many('&c', 500000), t),
    HTTP_SUCCESS, 'unknown parameters are ignored, however many');
  CheckEqual(Token(form + '&x=' + Many('A', 4 shl 20), t), HTTP_BADREQUEST,
    'replay');
  CheckEqual(Token(Many('&', 2 shl 20), t), HTTP_BADREQUEST);
  CheckEqual(Token(Many('=', 2 shl 20), t), HTTP_BADREQUEST);
  CheckEqual(Token(Many('%', 2 shl 20), t), HTTP_BADREQUEST);
  CheckEqual(Token('grant_type=refresh_token&client_id=' + Many('A', 2 shl 20),
    t), HTTP_UNAUTHORIZED);
  CheckEqual(Token('grant_type=refresh_token&client_id=public-app&' +
    'refresh_token=' + Many('A', 2 shl 20), t), HTTP_BADREQUEST);
  CheckEqual(Token('grant_type=' + Many('A', 2 shl 20), t), HTTP_BADREQUEST);
  Check(Refused(Authorize(Many('A', 513), APP_CB, VERIFIER)));
  Check(Refused(Authorize('public-app', APP_CB + Many('/a', 300), VERIFIER)));
  // RFC 6749 3.3: thousands of scopes shall not cost a quadratic time
  bomb := '';
  for i := 1 to 150000 do
    bomb := bomb + UInt32ToUtf8(i) + ' ';
  fPending.Id := '';
  r := Call('POST', '/oauth/authorize', base + '&scope=' + UrlEncode(bomb),
    FORM_TYPE);
  Check(fPending.Id = '', 'nothing pending');
  CheckEqual(r.Status, HTTP_FOUND, 'scope bomb');
  Check(not OAuth2ScopeSplit(bomb, scopes), 'too long to be a scope');
  Check(scopes = nil);
  Check(OAuth2ScopeSplit(Many('scope ', 500), scopes));
  CheckEqual(length(scopes), 1);
  NotifyTestSpeed('oversized requests', 12, 0, nil, {onlylog=}true);
  CheckUtf8(GetTickCount64 - start < 20000, 'oversized requests took % ms',
    [GetTickCount64 - start]);
  // hostile bodies on every endpoint: always answered, never an exception
  seed := 20261220;
  for i := 1 to 3000 do
  begin
    form := Garbage;
    case i and 7 of
      0:
        r := PostForm('/oauth/token', form);
      1:
        r := PostForm('/oauth/token', form, BasicAuth(Garbage));
      2:
        r := PostForm('/oauth/revoke', form);
      3:
        r := PostForm('/oauth/introspect', form,
          BasicAuth('rs-app:rs-secret'));
      4:
        r := Call('POST', '/oauth/register', form, JSON_CONTENT_TYPE);
      5:
        r := Call('GET', '/oauth/authorize?' + form);
      6:
        r := Call('POST', '/oauth/authorize', form, FORM_TYPE);
      7:
        r := PostForm('/oauth/token', form, 'Authorization: ' + Garbage);
    end;
    if (i and 7) in [5, 6] then
      Check((r.Status = HTTP_BADREQUEST) or
            (r.Status = HTTP_FOUND), 'authorize')
    else
      CheckUtf8((r.Status >= 400) and
                (r.Status < 500) or
                ((i and 7 in [2, 3]) and
                 (r.Status = HTTP_SUCCESS)), 'garbage % answered %',
        [i, r.Status]);
    Check(PosEx(#13#10#13#10, r.Headers) = 0, 'headers');
  end;
  // the legitimate flow still works
  Check(NewTokens('public-app', t));
  CheckEqual(ord(Bearer(t.AccessToken)), ord(oeNone));
end;

procedure TTestOAuth2Hardening.ClientAuthentication;
const
  CC = 'grant_type=client_credentials';
  // RFC 6749 2.3.1: none of them is basic-app with its secret
  BAD_BASIC: array[0..20] of RawUtf8 = (
    'basic-appbasic-secret',        // no colon
    'basic-app%3Abasic-secret',     // encoded colon
    'basic-app:',                   // empty secret
    ':basic-secret',                // empty identifier
    ':',
    'basic-app:basic-secret ',
    'basic-app:basic-secre',
    'basic-app:basic-secrets',
    'basic-app:BASIC-SECRET',
    'basic-app:basic-secret'#0,
    'basic-app:basic-secret%00',
    'basic-app'#0':basic-secret',
    'basic-app :basic-secret',
    'Basic-App:basic-secret',
    'basic-app:basic-secret:basic-secret',
    'basic-app:post-secret',        // the secret of another client
    'post-app:basic-secret',
    'post-app:post-secret',         // not a Basic client
    'public-app:basic-secret',      // a public client has no secret
    'nobody:basic-secret',
    'basic-app:x');
  BAD_HEADERS: array[0..12] of RawUtf8 = (
    'Authorization: Basic',
    'Authorization: Basic ',
    'Authorization: Basic !!!',
    'Authorization: Basic YmFzaWMtYXBwOmJhc2ljLXNlY3JldA==garbage',
    'Authorization: Basic YmFzaWMtYXBwOmJhc2ljLXNlY3JldA== YmFzaWM=',
    'Authorization: BasicYmFzaWMtYXBwOmJhc2ljLXNlY3JldA==',
    'Authorization: Bearer YmFzaWMtYXBwOmJhc2ljLXNlY3JldA==',
    'Authorization: Bearer basic-secret',
    'Authorization: Digest username="basic-app"',
    'Authorization: Negotiate YmFzaWMtYXBwOmJhc2ljLXNlY3JldA==',
    'Authorization: basic-app:basic-secret',
    'X-Authorization: Basic YmFzaWMtYXBwOmJhc2ljLXNlY3JldA==',
    'Proxy-Authorization: Basic YmFzaWMtYXBwOmJhc2ljLXNlY3JldA==');
var
  t: TOAuth2TokenResponse;
  r, unknown: TOAuth2ServerResponse;
  good, long: RawUtf8;
  i: PtrInt;
begin
  NewServer;
  good := BasicAuth('basic-app:basic-secret');
  CheckEqual(Token(CC, t, good), HTTP_SUCCESS);
  CheckEqual(Token(CC, t, 'Authorization: basic ' +
    BinToBase64('basic-app:basic-secret')), HTTP_SUCCESS, 'scheme case');
  CheckEqual(Token(CC, t, BasicAuth('basic%2Dapp:basic%2Dsecret')),
    HTTP_SUCCESS, 'RFC 6749 2.3.1: form-encoded');
  CheckEqual(Token(CC + '&client_id=basic-app', t, good), HTTP_SUCCESS);
  // the answer to an unknown client, compared with the others below
  unknown := PostForm('/oauth/token', CC, BasicAuth('nobody:basic-secret'));
  CheckEqual(unknown.Status, HTTP_UNAUTHORIZED);
  for i := 0 to high(BAD_BASIC) do
  begin
    r := PostForm('/oauth/token', CC, BasicAuth(BAD_BASIC[i]));
    CheckUtf8(r.Status = HTTP_UNAUTHORIZED, 'Basic %', [i]);
    // RFC 6749 5.2: a Basic challenge, and nothing about what was wrong
    Check(PosEx('WWW-Authenticate: Basic', r.Headers) > 0, 'challenge');
    CheckEqual(r.Body, unknown.Body, 'same answer');
    CheckEqual(r.Headers, unknown.Headers, 'same headers');
  end;
  for i := 0 to high(BAD_HEADERS) do
    CheckUtf8(Token(CC, t, BAD_HEADERS[i]) = HTTP_UNAUTHORIZED, 'header %',
      [BAD_HEADERS[i]]);
  // RFC 6749 2.3: one authentication method per request
  CheckEqual(Token(CC + '&client_secret=basic-secret', t, good),
    HTTP_UNAUTHORIZED, 'Basic and a secret in the body');
  CheckEqual(Token(CC + '&client_id=basic-app&client_secret=basic-secret', t,
    good), HTTP_UNAUTHORIZED);
  CheckEqual(Token(CC + '&client_id=post-app', t, good), HTTP_UNAUTHORIZED,
    'two identities');
  CheckEqual(Token(CC + '&client_id=rs-app', t, good), HTTP_UNAUTHORIZED);
  // RFC 9110 11.6.2: one Authorization header, whichever would be the good one
  CheckEqual(Token(CC, t, good + #13#10 + good), HTTP_UNAUTHORIZED,
    'Authorization twice');
  CheckEqual(Token(CC, t, good + #13#10 + BasicAuth('rs-app:rs-secret')),
    HTTP_UNAUTHORIZED, 'two clients');
  CheckEqual(Token(CC, t, BasicAuth('basic-app:wrong') + #13#10 + good),
    HTTP_UNAUTHORIZED, 'bad then good');
  CheckEqual(Token(CC, t, good + #13#10 + BasicAuth('basic-app:wrong')),
    HTTP_UNAUTHORIZED, 'good then bad');
  CheckEqual(Token(CC, t, good + #13#10'authorization: Bearer x'),
    HTTP_UNAUTHORIZED, 'two schemes');
  CheckEqual(Token(CC, t, 'Accept: */*'#13#10 + good + #13#10'X-Other: 1'),
    HTTP_SUCCESS, 'other headers');
  // the registered method only
  CheckEqual(Token(CC + '&client_id=basic-app&client_secret=basic-secret', t),
    HTTP_UNAUTHORIZED, 'a Basic client by POST');
  CheckEqual(Token('grant_type=refresh_token&refresh_token=x', t,
    BasicAuth('post-app:post-secret')), HTTP_UNAUTHORIZED,
    'a POST client by Basic');
  CheckEqual(Token('grant_type=refresh_token&refresh_token=x&client_id=' +
    'post-app&client_secret=post-secret', t), HTTP_BADREQUEST, 'authenticated');
  CheckEqual(t.AccessToken, 'invalid_grant');
  CheckEqual(Token('grant_type=refresh_token&refresh_token=x&client_id=' +
    'post-app&client_secret=', t), HTTP_UNAUTHORIZED, 'empty secret');
  CheckEqual(Token('grant_type=refresh_token&refresh_token=x&client_id=' +
    'post-app', t), HTTP_UNAUTHORIZED, 'no secret');
  CheckEqual(Token('grant_type=refresh_token&refresh_token=x&client_id=' +
    'post-app&client_secret=post-secret%00', t), HTTP_UNAUTHORIZED);
  CheckEqual(Token('grant_type=refresh_token&refresh_token=x&client_id=' +
    'post-app&client_secret=' + OAuth2TokenHash('post-secret'), t),
    HTTP_UNAUTHORIZED, 'the stored hash is not the secret');
  // a public client sends no secret, and gets no client_credentials
  CheckEqual(Token('grant_type=refresh_token&refresh_token=x&client_id=' +
    'public-app', t), HTTP_BADREQUEST, 'a public client');
  CheckEqual(Token('grant_type=refresh_token&refresh_token=x&client_id=' +
    'public-app&client_secret=x', t), HTTP_UNAUTHORIZED,
    'a public client with a secret');
  CheckEqual(Token('grant_type=refresh_token&refresh_token=x', t,
    BasicAuth('public-app:x')), HTTP_UNAUTHORIZED);
  CheckEqual(Token(CC + '&client_id=public-app', t), HTTP_BADREQUEST);
  CheckEqual(t.AccessToken, 'unauthorized_client');
  CheckEqual(Token(CC + '&client_id=post-app&client_secret=post-secret', t),
    HTTP_BADREQUEST, 'not registered for it');
  CheckEqual(t.AccessToken, 'unauthorized_client');
  CheckEqual(Token(CC, t), HTTP_UNAUTHORIZED, 'nobody');
  // client_credentials: only the scopes and resources of the client
  CheckEqual(Token(CC + '&scope=admin', t, good), HTTP_BADREQUEST);
  CheckEqual(t.AccessToken, 'invalid_scope');
  CheckEqual(Token(CC + '&scope=write', t, BasicAuth('rs-app:rs-secret')),
    HTTP_BADREQUEST);
  CheckEqual(Token(CC + '&resource=' + UrlEncode('https://evil.example'), t,
    good), HTTP_BADREQUEST);
  CheckEqual(t.AccessToken, 'invalid_target');
  CheckEqual(Token(CC, t, good), HTTP_SUCCESS);
  Check(t.RefreshToken = '', 'RFC 6749 4.4.3: no refresh token');
  // oversized credentials
  long := Many('A', 1 shl 20);
  CheckEqual(Token(CC, t, BasicAuth(long + ':' + long)), HTTP_UNAUTHORIZED);
  CheckEqual(Token(CC, t, BasicAuth('basic-app:' + long)), HTTP_UNAUTHORIZED);
  CheckEqual(Token(CC, t, 'Authorization: Basic ' + long), HTTP_UNAUTHORIZED);
  CheckEqual(Token(CC + '&client_id=post-app&client_secret=' + long, t),
    HTTP_UNAUTHORIZED);
  // the revocation endpoint authenticates the same way
  CheckEqual(PostForm('/oauth/revoke', 'token=x&client_id=basic-app').Status,
    HTTP_UNAUTHORIZED);
  CheckEqual(PostForm('/oauth/revoke', 'token=x', good + #13#10 + good).Status,
    HTTP_UNAUTHORIZED);
  CheckEqual(PostForm('/oauth/revoke', 'token=x', good).Status, HTTP_SUCCESS);
end;

procedure TTestOAuth2Hardening.DynamicRegistration;
const
  // RFC 7591 2, 5: none of them may be registered on this server
  BAD_REDIRECTS: array[0..27] of RawUtf8 = (
    'javascript:alert(document.cookie)',
    'javascript://127.0.0.1/callback%0aalert(1)',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox(1)',
    'file:///etc/passwd',
    'myapp://callback',
    'ftp://127.0.0.1/callback',
    'http://evil.example/callback',
    'https://evil.example/oauth/x',
    'http://localhost/callback',
    'http://127.0.0.2/callback',
    'http://127.0.0.1.evil.example/callback',
    'http://127.0.0.1:8080@evil.example/callback',
    'http://127.0.0.1/callback/../admin',
    'http://127.0.0.1/callback?next=https://evil.example',
    'http://127.0.0.1/callback#x',
    'http://127.0.0.1/other',
    'https://127.0.0.1/callback',
    'https://chat.example.com/oauth/',
    'https://chat.example.com/oauth/a/b',
    'https://chat.example.com/oauth/..',
    'https://chat.example.com/oauth/a%2Fb',
    'https://chat.example.com/oauth/a?x=1',
    'https://chat.example.com/oauth',
    'https://chat.example.com/other/a',
    'https://chat.example.com.evil.example/oauth/a',
    'https://chat.example.com@evil.example/oauth/a',
    'https://CHAT.example.com/oauth/a');
  BAD_METADATA: array[0..32] of RawUtf8 = (
    '',
    'null',
    '[]',
    '"redirect_uris"',
    '{}',
    '{"redirect_uris":null}',
    '{"redirect_uris":[]}',
    '{"redirect_uris":"http://127.0.0.1/callback"}',
    '{"redirect_uris":[1]}',
    '{"redirect_uris":[null]}',
    '{"redirect_uris":[["http://127.0.0.1/callback"]]}',
    '{"redirect_uris":[{"uri":"http://127.0.0.1/callback"}]}',
    '{"redirect_uris":["http://127.0.0.1/callback",true]}',
    '{"redirect_uris":["http://127.0.0.1/callback"]',
    '{"redirect_uris":["http://127.0.0.1/callback"],"grant_types":["implicit"]}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"grant_types":["password"]}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"grant_types":' +
      '["authorization_code","client_credentials"]}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"grant_types":' +
      '["authorization_code","urn:ietf:params:oauth:grant-type:jwt-bearer"]}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"grant_types":' +
      '["urn:ietf:params:oauth:grant-type:device_code"]}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"grant_types":' +
      '["refresh_token"]}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"grant_types":' +
      '"authorization_code"}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"grant_types":[1]}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"response_types":["token"]}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"response_types":' +
      '["code","token"]}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"response_types":[]}',
    '{"redirect_uris":["http://127.0.0.1/callback"],' +
      '"token_endpoint_auth_method":"private_key_jwt"}',
    '{"redirect_uris":["http://127.0.0.1/callback"],' +
      '"token_endpoint_auth_method":"NONE"}',
    '{"redirect_uris":["http://127.0.0.1/callback"],' +
      '"token_endpoint_auth_method":0}',
    '{"redirect_uris":["http://127.0.0.1/callback"],' +
      '"token_endpoint_auth_method":["none"]}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"scope":"read superuser"}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"scope":["read"]}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"scope":"read\nwrite"}',
    '{"redirect_uris":["http://127.0.0.1/callback"],"client_name":["x"]}');
var
  r: TOAuth2ServerResponse;
  c: TOAuth2ClientInfo;
  t: TOAuth2TokenResponse;
  store: TOAuth2CountingStore;
  id, secret, json, code: RawUtf8;
  doc: TDocVariantData;
  i: PtrInt;
  before, created: integer;
  s: TOAuth2ServerSettings;
  closed: TOAuth2Server;

  function Register(const Json: RawUtf8;
    const Headers: RawUtf8 = ''): TOAuth2ServerResponse;
  begin
    result := Call('POST', '/oauth/register', Json, JSON_CONTENT_TYPE, Headers);
    if result.Status = HTTP_CREATED then
      inc(created)
    else
      Check(PosEx('"client_secret"', result.Body) = 0, 'no secret in an error');
  end;

begin
  store := TOAuth2CountingStore.Create;
  NewServer(store);
  before := store.Clients;
  created := 0;
  for i := 0 to high(BAD_REDIRECTS) do
  begin
    r := Register(JsonEncode(['redirect_uris', _ArrFast([BAD_REDIRECTS[i]])]));
    CheckUtf8(r.Status = HTTP_BADREQUEST, 'refused %', [BAD_REDIRECTS[i]]);
    CheckEqual(JsonU(r.Body, 'error'), 'invalid_redirect_uri');
    // one allowed URI does not let another in
    r := Register(JsonEncode(['redirect_uris', _ArrFast([REG_CB,
      BAD_REDIRECTS[i]])]));
    CheckUtf8(r.Status = HTTP_BADREQUEST, 'refused with a good one %',
      [BAD_REDIRECTS[i]]);
    r := Register(JsonEncode(['redirect_uris', _ArrFast([BAD_REDIRECTS[i],
      'https://chat.example.com/oauth/cb'])]));
    CheckEqual(r.Status, HTTP_BADREQUEST);
  end;
  for i := 0 to high(BAD_METADATA) do
    CheckUtf8(Register(BAD_METADATA[i]).Status = HTTP_BADREQUEST,
      'refused metadata %', [i]);
  // a segment of a prefix: 128 characters at most
  CheckEqual(Register(JsonEncode(['redirect_uris', _ArrFast([
    'https://chat.example.com/oauth/' + Many('a', 128)])])).Status,
    HTTP_CREATED);
  CheckEqual(Register(JsonEncode(['redirect_uris', _ArrFast([
    'https://chat.example.com/oauth/' + Many('a', 129)])])).Status,
    HTTP_BADREQUEST);
  // huge arrays, huge bodies, deep nesting
  doc.InitFast(dvArray);
  for i := 1 to 10 do
    doc.AddItem(FormatUtf8('https://chat.example.com/oauth/%', [i]));
  CheckEqual(Register(JsonEncode(['redirect_uris', variant(doc)])).Status,
    HTTP_CREATED, '10 URIs');
  doc.AddItem('https://chat.example.com/oauth/11');
  CheckEqual(Register(JsonEncode(['redirect_uris', variant(doc)])).Status,
    HTTP_BADREQUEST, '11 URIs');
  for i := 12 to 5000 do
    doc.AddItem(REG_CB);
  CheckEqual(Register(JsonEncode(['redirect_uris', variant(doc)])).Status,
    HTTP_BADREQUEST, '5000 URIs');
  CheckEqual(Register('{"redirect_uris":["' + REG_CB + '"],"x":"' +
    Many('A', 16384) + '"}').Status, HTTP_BADREQUEST, 'too large');
  CheckEqual(Register('{"redirect_uris":["' + REG_CB + '"],"x":' +
    Many('[', 16000)).Status, HTTP_BADREQUEST, 'deep arrays');
  r := Register('{"redirect_uris":["' + REG_CB + '"],"x":' +
    Many('{"a":', 3000) + '1' + Many('}', 3001));
  Check((r.Status = HTTP_CREATED) or
        (r.Status = HTTP_BADREQUEST), 'deep objects');
  CheckEqual(Register('{"redirect_uris":["' + REG_CB + '"],"client_name":"' +
    Many('n', 101) + '"}').Status, HTTP_BADREQUEST, 'long name');
  CheckEqual(Register('{"redirect_uris":["' + REG_CB + '"],"client_name":"' +
    NotUtf8 + '"}').Status, HTTP_BADREQUEST, 'name which is not UTF-8');
  CheckEqual(Register('{"redirect_uris":["' + REG_CB + '"],"client_name":"' +
    'a\r\nb"}').Status, HTTP_BADREQUEST, 'CRLF in a name');
  // wrong content types and methods
  CheckEqual(Call('POST', '/oauth/register', '{"redirect_uris":["' + REG_CB +
    '"]}', FORM_TYPE).Status, HTTP_BADREQUEST);
  CheckEqual(Call('POST', '/oauth/register', 'redirect_uris=' +
    UrlEncode(REG_CB), FORM_TYPE).Status, HTTP_BADREQUEST);
  CheckEqual(Call('POST', '/oauth/register', '{"redirect_uris":["' + REG_CB +
    '"]}', '').Status, HTTP_BADREQUEST);
  CheckEqual(Call('GET', '/oauth/register?redirect_uris=' +
    UrlEncode(REG_CB)).Status, HTTP_NOTALLOWED);
  Check(created >= 2);
  CheckEqual(store.Clients, before + created, 'nothing else was stored');
  // the identifier and the secret are those of the server, never of the caller
  r := Register('{"redirect_uris":["' + REG_CB + '"],"client_id":"basic-app",' +
    '"client_secret":"chosen","client_secret_expires_at":1,' +
    '"client_id_issued_at":1,"is_dynamic":false,"IsDynamic":false,' +
    '"logo_uri":"javascript:alert(1)","client_uri":"https://evil.example",' +
    '"jwks_uri":"http://169.254.169.254/latest","software_statement":"a.b.c",' +
    '"client_name":"<script>alert(1)</script>","scope":"read"}');
  CheckEqual(r.Status, HTTP_CREATED);
  id := JsonU(r.Body, 'client_id');
  secret := JsonU(r.Body, 'client_secret');
  Check(id <> 'basic-app');
  Check(length(id) >= 32, 'random identifier');
  Check(length(secret) >= 43, 'random secret');
  Check(secret <> 'chosen');
  Check(PosEx('javascript', r.Body) + PosEx('evil.example', r.Body) +
    PosEx('169.254', r.Body) + PosEx('software_statement', r.Body) = 0,
    'unknown metadata is not echoed');
  Check(store.GetClient(id, c));
  Check(c.IsDynamic, 'dynamic');
  CheckEqual(c.Name, '<script>alert(1)</script>', 'kept as text: to be escaped');
  CheckEqual(length(c.RedirectUris), 1);
  Check(c.SecretHash <> secret, 'only a hash is stored');
  Check(PosEx(secret, RecordSaveJson(c, TypeInfo(TOAuth2ClientInfo))) = 0);
  CheckEqual(Token('grant_type=client_credentials', t,
    BasicAuth('basic-app:chosen')), HTTP_UNAUTHORIZED);
  CheckEqual(Token('grant_type=client_credentials', t,
    BasicAuth('basic-app:basic-secret')), HTTP_SUCCESS, 'untouched');
  // a dynamic client is never more than an authorization_code client
  CheckEqual(Token('grant_type=client_credentials', t,
    BasicAuth(id + ':' + secret)), HTTP_BADREQUEST);
  CheckEqual(t.AccessToken, 'unauthorized_client');
  CheckEqual(Introspect('x', '', BasicAuth(id + ':' + secret)).Status,
    HTTP_FORBIDDEN, 'no introspection');
  Check(Refused(Authorize(id, APP_CB, VERIFIER)), 'its own redirect URIs only');
  Check(RedirectedError(Authorize(id, REG_CB, VERIFIER, '&scope=write'),
    REG_CB, 'invalid_scope'), 'its own scopes only');
  code := NewCode(id, 'http://127.0.0.1:5000/callback', VERIFIER);
  CheckEqual(Exchange(id, code, 'http://127.0.0.1:5000/callback', VERIFIER, t),
    HTTP_UNAUTHORIZED, 'its secret is required');
  CheckEqual(Exchange('', code, 'http://127.0.0.1:5000/callback', VERIFIER, t,
    BasicAuth(id + ':' + secret)), HTTP_SUCCESS);
  // repeated members: whatever is kept was validated
  r := Register('{"redirect_uris":["' + REG_CB + '"],"redirect_uris":' +
    '["https://evil.example/cb"],"token_endpoint_auth_method":"none"}');
  if r.Status = HTTP_CREATED then
  begin
    Check(store.GetClient(JsonU(r.Body, 'client_id'), c));
    for i := 0 to high(c.RedirectUris) do
      CheckEqual(c.RedirectUris[i], REG_CB);
    Check(PosEx('evil', r.Body) = 0);
  end
  else
    CheckEqual(r.Status, HTTP_BADREQUEST);
  // RFC 7591 3: this server has no initial access token - registration is
  // open to the allowlisted redirect URIs, and a bearer changes nothing
  CheckEqual(Register('{"redirect_uris":["https://evil.example/cb"]}',
    'Authorization: Bearer ' + Forge(['iss', ISSUER, 'sub', 'admin', 'aud',
    MCP, 'client_id', 'basic-app', 'scope', 'admin', 'exp', fNow + 60])).Status,
    HTTP_BADREQUEST);
  CheckEqual(Register('{"redirect_uris":["https://evil.example/cb"]}',
    BasicAuth('basic-app:basic-secret')).Status, HTTP_BADREQUEST);
  // a flood of registrations is stored whole, then purged once idle
  before := store.Clients;
  created := 0;
  json := '{"redirect_uris":["' + REG_CB + '"],' +
    '"token_endpoint_auth_method":"none"}';
  for i := 1 to 2000 do
    if Register(json).Status <> HTTP_CREATED then
      Check(false, 'registration');
  CheckEqual(created, 2000);
  CheckEqual(store.Clients, before + 2000, 'no limit: see the report');
  inc(fNow, 31 * SecsPerDay);
  fServer.Purge;
  CheckEqual(store.Clients, 5, 'only the static clients are left');
  Check(not store.GetClient(id, c), 'purged with its expired grant');
  // without any allowlist, nothing can be registered
  s := fServer.Settings;
  s.RedirectAllowlist := nil;
  closed := TOAuth2Server.Create(s, OAuth2JwtHS256);
  try
    Check(closed.Process(OAuth2ServerRequest('POST', '/oauth/register', json,
      JSON_CONTENT_TYPE), r));
    CheckEqual(r.Status, HTTP_BADREQUEST, 'no allowlist');
  finally
    closed.Free;
  end;
  // and a server without registration does not route it
  s.DynamicRegistration := false;
  closed := TOAuth2Server.Create(s, OAuth2JwtHS256);
  try
    Check(not closed.Process(OAuth2ServerRequest('POST', '/oauth/register',
      json, JSON_CONTENT_TYPE), r), 'not routed');
    Check(PosEx('registration_endpoint', closed.Metadata) = 0);
  finally
    closed.Free;
  end;
end;

procedure TTestOAuth2Hardening.Introspection;
var
  t, alt, t2: TOAuth2TokenResponse;
  r: TOAuth2ServerResponse;
  rs, gid, garbage: RawUtf8;
  s: TOAuth2ServerSettings;
  closed: TOAuth2Server;
  i: PtrInt;
begin
  NewServer;
  rs := BasicAuth('rs-app:rs-secret');
  Check(NewTokens('public-app', t));
  Check(NewTokens('public-app', alt, 'read', '',
    '&resource=' + UrlEncode(OTHER)));
  gid := GrantOf(t.AccessToken);
  // active tokens, whatever the hint - RFC 7662 2.1
  for i := 0 to 3 do
  begin
    case i of
      0:
        garbage := '';
      1:
        garbage := 'access_token';
      2:
        garbage := 'refresh_token';
      3:
        garbage := 'saml2'#0;
    end;
    r := Introspect(t.AccessToken, garbage);
    CheckEqual(r.Status, HTTP_SUCCESS);
    Check(IdemPChar(pointer(r.Body), '{"ACTIVE":TRUE'), 'access');
    CheckEqual(JsonU(r.Body, 'aud'), MCP);
    r := Introspect(t.RefreshToken, garbage);
    Check(IdemPChar(pointer(r.Body), '{"ACTIVE":TRUE'), 'refresh');
    // what an answer never holds
    Check(PosEx(t.RefreshToken, r.Body) = 0, 'not the token');
    Check(PosEx(OAuth2TokenHash(t.RefreshToken), r.Body) = 0, 'not its hash');
    Check(PosEx(gid, r.Body) = 0, 'not the grant');
    Check(PosEx('token_type', r.Body) = 0);
  end;
  Check(PosEx(gid, Introspect(t.AccessToken).Body) = 0, 'not the grant');
  // introspection is not a use: the refresh token still works
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_SUCCESS);
  // RFC 7662 2.1: the caller authenticates, as a confidential client
  CheckEqual(Introspect(t.AccessToken, '', 'X-None: 1').Status,
    HTTP_UNAUTHORIZED, 'nobody');
  CheckEqual(Introspect(t.AccessToken, '',
    BasicAuth('rs-app:wrong')).Status, HTTP_UNAUTHORIZED);
  CheckEqual(Introspect(t.AccessToken, '',
    'Authorization: Bearer ' + t.AccessToken).Status, HTTP_UNAUTHORIZED,
    'a token does not introspect itself');
  // a public client, even on the allowlist
  r := PostForm('/oauth/introspect', OAuth2Form(['token', t.AccessToken,
    'client_id', 'public-app']));
  CheckEqual(r.Status, HTTP_UNAUTHORIZED, 'public caller');
  Check(PosEx('alice', r.Body) = 0);
  r := Introspect(t.AccessToken, '', BasicAuth('public-app:'));
  CheckEqual(r.Status, HTTP_UNAUTHORIZED, 'public caller by Basic');
  // a confidential client off the allowlist learns nothing
  r := Introspect(t.AccessToken, '', BasicAuth('basic-app:basic-secret'));
  CheckEqual(r.Status, HTTP_FORBIDDEN, 'off the allowlist');
  Check(PosEx('alice', r.Body) + PosEx('active', r.Body) +
    PosEx('scope', r.Body) = 0, 'nothing about the token');
  r := Introspect('garbage', '', BasicAuth('basic-app:basic-secret'));
  CheckEqual(r.Status, HTTP_FORBIDDEN, 'the same for any token');
  r := PostForm('/oauth/introspect', OAuth2Form(['token', t.AccessToken,
    'client_id', 'post-app', 'client_secret', 'post-secret']));
  CheckEqual(r.Status, HTTP_FORBIDDEN);
  // the token is in the body, once
  CheckEqual(Call('GET', '/oauth/introspect?token=' + t.AccessToken, '', '',
    rs).Status, HTTP_NOTALLOWED);
  CheckEqual(Call('POST', '/oauth/introspect?token=' + t.AccessToken, '',
    FORM_TYPE, rs).Status, HTTP_BADREQUEST, 'query');
  CheckEqual(PostForm('/oauth/introspect', 'token=' + t.AccessToken +
    '&token=' + t.AccessToken, rs).Status, HTTP_BADREQUEST, 'twice');
  CheckEqual(PostForm('/oauth/introspect', 'token=', rs).Status,
    HTTP_BADREQUEST);
  // RFC 7662 4: a caller sees the tokens of its own resource only
  Check(not Inactive(alt.AccessToken), 'no restriction yet');
  fDenyOther := true;
  Check(Inactive(alt.AccessToken), 'another resource');
  Check(Inactive(alt.AccessToken, 'access_token'));
  Check(Inactive(alt.AccessToken, 'refresh_token'));
  Check(Inactive(alt.RefreshToken), 'refresh token of another resource');
  Check(Inactive(alt.RefreshToken, 'refresh_token'));
  Check(Inactive(alt.RefreshToken, 'access_token'));
  Check(not Inactive(t.AccessToken), 'its own resource');
  // RFC 7662 2.2: an inactive answer says nothing else, whatever the reason
  Check(Inactive('garbage'));
  Check(Inactive(#0));
  Check(Inactive(t.RefreshToken), 'rotated');
  Check(Inactive(OAuth2TokenHash(t2.RefreshToken)), 'a hash');
  Check(Inactive(gid), 'a grant identifier');
  Check(Inactive(t.AccessToken + 'A'), 'tampered');
  Check(Inactive(Many('A', 1 shl 20)), 'huge');
  inc(fNow, 3600);
  Check(Inactive(t.AccessToken), 'expired');
  Check(not Inactive(t2.RefreshToken), 'the refresh token lives');
  dec(fNow, 3600);
  Check(fServer.RevokeGrant(gid));
  Check(Inactive(t.AccessToken), 'revoked');
  Check(Inactive(t2.AccessToken));
  Check(Inactive(t2.RefreshToken));
  Check(Inactive(t2.RefreshToken, 'refresh_token'));
  // every answer forbids its storage
  r := Introspect('garbage');
  Check(PosEx('Cache-Control: no-store', r.Headers) > 0);
  // a server without introspection clients has no such endpoint
  s := fServer.Settings;
  s.IntrospectionClients := nil;
  closed := TOAuth2Server.Create(s, OAuth2JwtHS256);
  try
    Check(not closed.Process(OAuth2ServerRequest('POST', '/oauth/introspect',
      'token=x', FORM_TYPE, rs), r), 'not routed');
    Check(PosEx('introspection_endpoint', closed.Metadata) = 0);
  finally
    closed.Free;
  end;
end;

procedure TTestOAuth2Hardening.ResourceGuard;
var
  http: THttpServer;
  client: THttpClientSocket;
  t, alt, cc: TOAuth2TokenResponse;
  access: TOAuth2AccessToken;
  rs: TOAuth2ResourceServer;
  auth, bearer, gid: RawUtf8;
  i: integer;
begin
  NewServer;
  Check(NewTokens('public-app', t));
  Check(NewTokens('public-app', alt, 'read', '',
    '&resource=' + UrlEncode(OTHER)));
  CheckEqual(Token('grant_type=client_credentials&scope=write', cc,
    BasicAuth('basic-app:basic-secret')), HTTP_SUCCESS);
  bearer := 'Authorization: Bearer ' + t.AccessToken;
  http := THttpServer.Create('127.0.0.1:' + HTTP_PORT, nil, nil,
    'oauth2hard', 2);
  try
    http.OnRequest := OnHttp;
    http.WaitStarted(10);
    client := THttpClientSocket.Open('127.0.0.1', HTTP_PORT);
    try
      CheckEqual(client.Get('/api/me', 0, bearer), HTTP_SUCCESS);
      CheckEqual(JsonU(client.Content, 'sub'), 'alice');
      // RFC 9110 11.1: the scheme is case-insensitive
      CheckEqual(client.Get('/api/me', 0, 'Authorization: bearer ' +
        t.AccessToken), HTTP_SUCCESS, 'bearer');
      CheckEqual(client.Get('/api/me', 0, 'authorization: BEARER ' +
        t.AccessToken), HTTP_SUCCESS, 'BEARER');
      // OAuth 2.1, RFC 6750 2.3: never from the query string, nor a body
      CheckEqual(client.Get('/api/me?access_token=' + t.AccessToken),
        HTTP_UNAUTHORIZED, 'query');
      auth := client.HeaderGetValue('WWW-AUTHENTICATE');
      Check(IdemPChar(pointer(auth), 'BEARER RESOURCE_METADATA="'), 'challenge');
      Check(PosEx('error=', auth) = 0, 'RFC 6750 3.1: no token, no error code');
      CheckEqual(client.Get('/api/me?Authorization=' + UrlEncode('Bearer ' +
        t.AccessToken)), HTTP_UNAUTHORIZED);
      CheckEqual(client.Post('/api/me', 'access_token=' + t.AccessToken,
        FORM_TYPE), HTTP_UNAUTHORIZED, 'body');
      CheckEqual(client.Get('/api/me', 0, 'X-Authorization: Bearer ' +
        t.AccessToken), HTTP_UNAUTHORIZED);
      CheckEqual(client.Get('/api/me', 0, 'Cookie: access_token=' +
        t.AccessToken), HTTP_UNAUTHORIZED);
      // not a bearer token
      CheckEqual(client.Get('/api/me', 0, 'Authorization: ' + t.AccessToken),
        HTTP_UNAUTHORIZED);
      CheckEqual(client.Get('/api/me', 0, 'Authorization: Bearer'),
        HTTP_UNAUTHORIZED);
      CheckEqual(client.Get('/api/me', 0, 'Authorization: Bearer' +
        t.AccessToken), HTTP_UNAUTHORIZED);
      CheckEqual(client.Get('/api/me', 0, 'Authorization: Basic ' +
        BinToBase64('alice:' + t.AccessToken)), HTTP_UNAUTHORIZED);
      CheckEqual(client.Get('/api/me', 0, 'Authorization: Token ' +
        t.AccessToken), HTTP_UNAUTHORIZED);
      CheckEqual(client.Get('/api/me', 0, 'Authorization: Bearer ' +
        t.RefreshToken), HTTP_UNAUTHORIZED, 'refresh token');
      auth := client.HeaderGetValue('WWW-AUTHENTICATE');
      Check(PosEx('error="invalid_token"', auth) > 0, 'RFC 6750 3.1');
      Check(PosEx(t.RefreshToken, auth) = 0, 'the token is not echoed');
      Check(PosEx(t.RefreshToken, client.Content) = 0);
      CheckEqual(client.Get('/api/me', 0, 'Authorization: Bearer ' +
        t.AccessToken + ', Basic eDp5'), HTTP_UNAUTHORIZED, 'two credentials');
      CheckEqual(client.Get('/api/me', 0, 'Authorization: Bearer x"' +
        ', error="none'), HTTP_UNAUTHORIZED);
      auth := client.HeaderGetValue('WWW-AUTHENTICATE');
      Check(PosEx('none', auth) = 0, 'nothing of the request in the challenge');
      // RFC 9110 5.3, 11.6.2: Authorization is sent once
      CheckEqual(client.Get('/api/me', 0, bearer + #13#10 + bearer),
        HTTP_UNAUTHORIZED, 'twice');
      CheckEqual(client.Get('/api/me', 0, bearer + #13#10 +
        'Authorization: Bearer garbage'), HTTP_UNAUTHORIZED, 'good then bad');
      CheckEqual(client.Get('/api/me', 0, 'Authorization: Bearer garbage' +
        #13#10 + bearer), HTTP_UNAUTHORIZED, 'bad then good');
      CheckEqual(client.Get('/api/me', 0, 'Authorization: Basic eDp5' +
        #13#10 + bearer), HTTP_UNAUTHORIZED, 'Basic then Bearer');
      CheckEqual(client.Get('/api/me', 0, 'Accept: */*'#13#10 + bearer +
        #13#10'X-Other: Authorization: Bearer x'), HTTP_SUCCESS, 'other headers');
      // RFC 8707 2.2: a token minted for another resource
      CheckEqual(client.Get('/api/me', 0, 'Authorization: Bearer ' +
        alt.AccessToken), HTTP_UNAUTHORIZED, 'audience');
      auth := client.HeaderGetValue('WWW-AUTHENTICATE');
      Check(PosEx('error="invalid_token"', auth) > 0);
      // RFC 6750 3.1: a valid token without the scope
      CheckEqual(client.Get('/api/me', 0, 'Authorization: Bearer ' +
        cc.AccessToken), HTTP_FORBIDDEN, 'scope');
      auth := client.HeaderGetValue('WWW-AUTHENTICATE');
      Check(PosEx('error="insufficient_scope"', auth) > 0);
      Check(PosEx('scope="read"', auth) > 0);
      Check(PosEx('no-store', client.Headers) > 0);
      // the metadata of the resource, and of the server: read only
      CheckEqual(client.Get(OAUTH2_WELL_KNOWN_RESOURCE + '/mcp'), HTTP_SUCCESS);
      CheckEqual(client.Post(OAUTH2_WELL_KNOWN_RESOURCE + '/mcp', '{}',
        JSON_CONTENT_TYPE), HTTP_NOTFOUND);
      CheckEqual(client.Post(OAUTH2_WELL_KNOWN_AS, '{}', JSON_CONTENT_TYPE),
        HTTP_NOTALLOWED);
      // RFC 7009 2.1: revoked through the endpoint, refused at once
      CheckEqual(client.Get('/api/me', 0, bearer), HTTP_SUCCESS, 'cached');
      CheckEqual(client.Post('/oauth/revoke', OAuth2Form(['token',
        t.AccessToken, 'client_id', 'other-app']), FORM_TYPE), HTTP_SUCCESS);
      CheckEqual(client.Get('/api/me', 0, bearer), HTTP_SUCCESS,
        'not by another client');
      CheckEqual(client.Post('/oauth/revoke?' + OAuth2Form(['token',
        t.AccessToken, 'client_id', 'public-app']), '', FORM_TYPE),
        HTTP_UNAUTHORIZED, 'not from the query');
      CheckEqual(client.Get('/api/me', 0, bearer), HTTP_SUCCESS);
      CheckEqual(client.Post('/oauth/revoke', OAuth2Form(['token',
        t.AccessToken, 'client_id', 'public-app']), FORM_TYPE), HTTP_SUCCESS);
      CheckEqual(client.Content, '');
      CheckEqual(client.Get('/api/me', 0, bearer), HTTP_UNAUTHORIZED,
        'revoked while a positive answer was cached');
    finally
      client.Free;
    end;
  finally
    http.Free;
  end;
  // a resource server only accepts its own audience
  rs := fServer.NewResourceServer(OTHER, []);
  try
    CheckEqual(ord(rs.Verify('Bearer ' + alt.AccessToken, [], access)),
      ord(oeNone));
    CheckEqual(ord(rs.Verify('Bearer ' + cc.AccessToken, [], access)),
      ord(oeInvalidToken), 'a token of the first resource');
  finally
    rs.Free;
  end;
  // RFC 7009 2.1: a revocation notified while the store was being asked is
  // not overwritten by the answer of the store, which came first
  for i := 1 to 3 do
  begin
    Check(NewTokens('public-app', t));
    gid := GrantOf(t.AccessToken);
    rs := fServer.NewResourceServer(MCP, []);
    try
      rs.OnGrantActive := RacyGrantActive;
      fServer.OnGrantRevoked := rs.GrantRevoked;
      if i > 1 then
        // a positive answer is cached, then expires
        CheckEqual(ord(rs.Verify('Bearer ' + t.AccessToken, [], access)),
          ord(oeNone));
      inc(fNow, (i - 1) * 11);
      fRevokeDuringCheck := true;
      rs.Verify('Bearer ' + t.AccessToken, [], access);
      Check(not fRevokeDuringCheck, 'the store was asked');
      Check(not fServer.GrantActive(gid), 'revoked meanwhile');
      CheckEqual(ord(rs.Verify('Bearer ' + t.AccessToken, [], access)),
        ord(oeInvalidToken), 'the revocation wins');
      inc(fNow, 11);
      CheckEqual(ord(rs.Verify('Bearer ' + t.AccessToken, [], access)),
        ord(oeInvalidToken), 'and for good');
    finally
      fServer.OnGrantRevoked := fResource.GrantRevoked;
      rs.Free;
    end;
    fNow := UnixTimeUtc;
  end;
end;

procedure TTestOAuth2Hardening.CheckHostileStore(const Store: IOAuth2Store);
const
  // as client_id, state, subject, code, token: neither found nor harmful
  HOSTILE: array[0..13] of RawUtf8 = (
    'public-app'' OR ''1''=''1',
    'public-app''--',
    'public-app'');DROP TABLE OAuth2Client;--',
    'public-app"',
    'public-app\',
    'public-app):',
    ':(''public-app''):',
    'public-app%',
    'public-app_',
    'PUBLIC-APP',
    'public-app ',
    'public-app'#0,
    'public-app'#0'x',
    'public-app'); // after two bytes which are not UTF-8
var
  t, t2: TOAuth2TokenResponse;
  c: TOAuth2ClientInfo;
  p: TOAuth2PendingAuthorization;
  k: TOAuth2Code;
  g: TOAuth2Grant;
  rt: TOAuth2RefreshToken;
  r: TOAuth2ServerResponse;
  state, url, code, h, used: RawUtf8;
  i: PtrInt;
begin
  NewServer(Store);
  Check(NewTokens('public-app', t));
  for i := 0 to high(HOSTILE) do
  begin
    h := HOSTILE[i];
    if i = high(HOSTILE) then
      h := NotUtf8 + h;
    // lookups are exact
    Check(not Store.GetClient(h, c), 'client');
    Check(not Store.GetPending(h, p), 'pending');
    Check(not Store.TakePending(h, p));
    Check(not Store.GetCode(h, k), 'code');
    Check(not Store.ConsumeCode(h, 'g', fNow + 60, used));
    CheckEqual(used, '');
    CheckEqual(length(Store.ClientGrants(h)), 0, 'client grants');
    Check(not Store.GetGrant(h, g), 'grant');
    Check(not Store.RevokeGrant(h));
    Check(not Store.ExtendGrant(h, fNow + 60));
    Check(not Store.GetRefreshToken(h, rt), 'token');
    Check(not Store.DeleteClient(h));
    CheckEqual(Store.LatestGeneration(h), 0);
    Store.TouchClient(h, fNow);
    // through the endpoints
    CheckUtf8(Refused(Authorize(h, APP_CB, VERIFIER)), 'client %', [i]);
    CheckEqual(Refresh(h, t.RefreshToken, t2), HTTP_UNAUTHORIZED);
    CheckEqual(Refresh('public-app', h, t2), HTTP_BADREQUEST);
    CheckEqual(Exchange('public-app', h, APP_CB, VERIFIER, t2),
      HTTP_BADREQUEST);
    Check(fServer.ApproveAuthorization(h, 'alice', 'read') = '');
    Check(fServer.DenyAuthorization(h) = '');
    Check(not fServer.GrantActive(h));
    Check(not fServer.RevokeGrant(h));
    CheckEqual(PostForm('/oauth/revoke', OAuth2Form(['client_id',
      'public-app', 'token', h])).Status, HTTP_SUCCESS);
    Check(Inactive(h));
    // as a state and a subject: stored and given back exactly
    state := h + ' ' + h;
    r := AuthorizeRaw(OAuth2Form(['response_type', 'code', 'client_id',
      'public-app', 'redirect_uri', APP_CB, 'code_challenge',
      OAuth2PkceChallenge(VERIFIER), 'code_challenge_method', 'S256',
      'state', state]));
    if PosExChar(#0, h) > 0 then
    begin
      Check(RedirectedError(r, APP_CB, 'invalid_request'), 'NUL in a state');
      continue;
    end;
    CheckEqual(r.Status, HTTP_SUCCESS);
    CheckEqual(fPending.State, state);
    Check(fServer.GetPendingAuthorization(fPending.Id, p));
    CheckUtf8(p.State = state, 'pending state %', [i]);
    Check(fServer.ApproveAuthorization(fPending.Id, h + #10, 'read') =
      '', 'a subject has no control character');
    url := fServer.ApproveAuthorization(fPending.Id, h, 'read');
    CheckUtf8(QueryParam(url, 'state') = state, 'state %', [i]);
    code := QueryParam(url, 'code');
    CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t2),
      HTTP_SUCCESS);
    if IsValidUtf8(h) then
    begin
      r := Introspect(t2.AccessToken);
      CheckUtf8(JsonU(r.Body, 'sub') = h, 'subject %', [i]);
    end;
  end;
  // everything is still there
  Check(Store.GetClient('public-app', c));
  Check(Store.GetClient('basic-app', c));
  CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_SUCCESS);
  CheckEqual(ord(Bearer(t2.AccessToken)), ord(oeNone));
end;

procedure TTestOAuth2Hardening.Stores;
var
  store: TOAuth2CountingStore;
  orm: IOAuth2Store;
  t, t2: TOAuth2TokenResponse;
  code: RawUtf8;
  i: integer;
  start: Int64;
begin
  // every unauthenticated authorization request is stored until it expires:
  // the store has no limit of its own (see the report) but forgets them all
  store := TOAuth2CountingStore.Create;
  NewServer(store);
  CheckEqual(store.Clients, 5);
  start := GetTickCount64;
  for i := 1 to 20000 do
    if AuthorizeRaw(OAuth2Form(['response_type', 'code', 'client_id',
         'public-app', 'redirect_uri', APP_CB, 'code_challenge',
         OAuth2PkceChallenge(VERIFIER), 'code_challenge_method', 'S256',
         'state', 'xyz'])).Status <> HTTP_SUCCESS then
      Check(false, 'authorize');
  CheckEqual(store.Pendings, 20000, 'no limit');
  // refused requests are never stored
  for i := 1 to 1000 do
  begin
    Authorize('public-app', 'https://evil.example/cb', VERIFIER);
    Authorize('nobody', APP_CB, VERIFIER);
    AuthorizeRaw(OAuth2Form(['response_type', 'token', 'client_id',
      'public-app', 'redirect_uri', APP_CB]));
    Authorize('public-app', APP_CB, VERIFIER, '&scope=superuser');
    Exchange('public-app', 'code', APP_CB, VERIFIER, t);
    Refresh('public-app', 'token', t);
  end;
  CheckEqual(store.Pendings, 20000);
  CheckEqual(store.Codes, 0);
  CheckEqual(store.Grants, 0);
  CheckEqual(store.Tokens, 0);
  // codes: one per approval, and a failed exchange leaves no grant alive
  for i := 1 to 200 do
  begin
    code := NewCode('public-app', APP_CB, VERIFIER);
    Exchange('public-app', code, APP_CB, OAuth2PkceVerifier, t);
    Exchange('other-app', code, APP_CB, VERIFIER, t);
  end;
  CheckEqual(store.Codes, 200);
  CheckEqual(store.Grants, 0, 'no grant from a refused exchange');
  CheckEqual(store.Tokens, 0);
  Check(NewTokens('public-app', t));
  for i := 1 to 50 do
  begin
    CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_SUCCESS);
    t := t2;
  end;
  CheckEqual(store.Grants, 1);
  CheckEqual(store.Tokens, 51, 'rotated tokens are kept to detect their reuse');
  NotifyTestSpeed('authorization requests', 20000, 0, nil, {onlylog=}true);
  CheckUtf8(GetTickCount64 - start < 60000, 'took % ms',
    [GetTickCount64 - start]);
  // everything expires: nothing is left but the clients
  inc(fNow, 599);
  fServer.Purge;
  CheckEqual(store.Pendings, 20000, 'not yet');
  CheckEqual(store.Codes, 1, 'the used code lives as long as its grant');
  inc(fNow, 2);
  fServer.Purge;
  CheckEqual(store.Pendings, 0, 'expired');
  inc(fNow, 31 * SecsPerDay);
  fServer.Purge;
  CheckEqual(store.Codes, 0);
  CheckEqual(store.Grants, 0);
  CheckEqual(store.Tokens, 0);
  CheckEqual(store.Clients, 5);
  // the callback of these tests is itself safe from several threads
  for i := 1 to 3 do
    CheckOnAuthorize;
  // Purge() against whole flows, from several threads
  NewServer(TOAuth2CountingStore.Create);
  RunFlows(WorkFlowOrPurge, 40);
  Check(not fServer.Store.GetPending('expired-pending-1', fPending), 'purged');
  // hostile keys and values, on every store
  CheckHostileStore(TOAuth2MemoryStore.Create);
  orm := TOAuth2OrmStore.CreateSqlite3;
  CheckHostileStore(orm);
  orm := nil;
  NewServer;
end;

procedure TTestOAuth2Hardening.OrmUnderLoad;
var
  a, b: IOAuth2Store;
  fn: TFileName;
  grace: integer;
begin
  // two servers, each with its own connection to one SQLite3 file: as two
  // processes sharing the database
  for grace := 0 to 1 do
  begin
    fn := Executable.ProgramFilePath + 'oauth2-hardening.db3';
    DeleteFile(fn);
    try
      a := TOAuth2OrmStore.CreateSqlite3(fn);
      b := TOAuth2OrmStore.CreateSqlite3(fn);
      NewServer(a, grace * 30);
      fServer2 := NewServerOn(b, grace * 30, false);
      // whole flows, each step on the other server
      RunFlows(WorkFlow, 5);
      // one code, one refresh token, sent to both servers at once
      CheckServerRaces(grace * 30);
    finally
      FreeAndNil(fResource);
      FreeAndNil(fServer2);
      FreeAndNil(fServer);
      a := nil;
      b := nil;
      Check(DeleteFile(fn), 'delete the database');
    end;
  end;
  NewServer;
end;

procedure TTestOAuth2Hardening.CheckClientDeletion(const Store: IOAuth2Store);
const
  BASIC = 'basic-app:basic-secret';
var
  t1, t2, t3, tc, other, t: TOAuth2TokenResponse;
  gone: array[0..2] of TOAuth2TokenResponse;
  revoked, code, pending: RawUtf8;
  i: PtrInt;
begin
  NewServer(Store);
  fServer.OnGrantRevoked := CountGrantRevoked;
  // three live grants of basic-app - two codes and client_credentials - one
  // already revoked, and a grant of another client
  code := NewCode('basic-app', APP_CB, VERIFIER);
  CheckEqual(Exchange('', code, APP_CB, VERIFIER, t1, BasicAuth(BASIC)),
    HTTP_SUCCESS);
  code := NewCode('basic-app', APP_CB, VERIFIER);
  CheckEqual(Exchange('', code, APP_CB, VERIFIER, t2, BasicAuth(BASIC)),
    HTTP_SUCCESS);
  CheckEqual(Token('grant_type=client_credentials', tc, BasicAuth(BASIC)),
    HTTP_SUCCESS);
  code := NewCode('basic-app', APP_CB, VERIFIER);
  CheckEqual(Exchange('', code, APP_CB, VERIFIER, t3, BasicAuth(BASIC)),
    HTTP_SUCCESS);
  revoked := GrantOf(t3.AccessToken);
  Check(fServer.RevokeGrant(revoked));
  Check(NewTokens('public-app', other));
  gone[0] := t1;
  gone[1] := t2;
  gone[2] := tc;
  // the resource server caches them as active
  for i := 0 to high(gone) do
    CheckEqual(ord(Bearer(gone[i].AccessToken)), ord(oeNone), 'before');
  // a pending authorization and a code of the client, not yet exchanged
  code := NewCode('basic-app', APP_CB, VERIFIER);
  CheckEqual(Authorize('basic-app', APP_CB, VERIFIER).Status, HTTP_SUCCESS);
  pending := fPending.Id;
  fRevokedCount := 0;
  Check(fServer.DeleteClient('basic-app'), 'deleted');
  CheckEqual(fRevokedCount, 3, 'each live grant revoked and notified once');
  Check(not fServer.DeleteClient('basic-app'), 'deleted once');
  CheckEqual(fRevokedCount, 3, 'nothing more to revoke');
  for i := 0 to high(gone) do
  begin
    // at once, despite the cache of the resource server
    CheckEqual(ord(Bearer(gone[i].AccessToken)), ord(oeInvalidToken), 'guard');
    Check(Inactive(gone[i].AccessToken), 'introspection');
    Check(not fServer.GrantActive(GrantOf(gone[i].AccessToken)), 'revoked');
  end;
  for i := 0 to 1 do
  begin
    Check(Inactive(gone[i].RefreshToken), 'refresh introspection');
    CheckEqual(Refresh('', gone[i].RefreshToken, t, BasicAuth(BASIC)),
      HTTP_UNAUTHORIZED, 'refresh of a deleted client');
  end;
  CheckEqual(Exchange('', code, APP_CB, VERIFIER, t, BasicAuth(BASIC)),
    HTTP_UNAUTHORIZED, 'code of a deleted client');
  CheckEqual(Token('grant_type=client_credentials', t, BasicAuth(BASIC)),
    HTTP_UNAUTHORIZED, 'client_credentials of a deleted client');
  // a client registered again with the same identifier gets nothing back
  fServer.AddClient('basic-app', 'basic-secret', oamSecretBasic,
    [ogtAuthorizationCode, ogtRefreshToken, ogtClientCredentials], [APP_CB],
    ['read', 'write'], 'Basic App');
  for i := 0 to 1 do
    CheckEqual(Refresh('', gone[i].RefreshToken, t, BasicAuth(BASIC)),
      HTTP_BADREQUEST, 'refresh after a new registration');
  // nor what was authorized to the deleted client
  CheckEqual(Exchange('', code, APP_CB, VERIFIER, t, BasicAuth(BASIC)),
    HTTP_BADREQUEST, 'code after a new registration');
  CheckEqual(fServer.ApproveAuthorization(pending, 'alice', 'read'), '',
    'pending authorization after a new registration');
  for i := 0 to high(gone) do
    CheckEqual(ord(Bearer(gone[i].AccessToken)), ord(oeInvalidToken));
  // the other client is untouched
  CheckEqual(ord(Bearer(other.AccessToken)), ord(oeNone), 'other client');
  CheckEqual(Refresh('public-app', other.RefreshToken, t), HTTP_SUCCESS);
  // an unknown client: nothing to delete, nothing revoked
  Check(not fServer.DeleteClient('nobody'));
  Check(not fServer.DeleteClient(''));
  CheckEqual(fRevokedCount, 3);
end;

procedure TTestOAuth2Hardening.ClientDeletion;
var
  orm: IOAuth2Store;
  racing: TOAuth2RacingStore;
  t: TOAuth2TokenResponse;
  r: TOAuth2ServerResponse;
  code: RawUtf8;
begin
  CheckClientDeletion(TOAuth2MemoryStore.Create);
  orm := TOAuth2OrmStore.CreateSqlite3;
  CheckClientDeletion(orm);
  orm := nil;
  // deleted after the client authenticated, before its grant is stored: the
  // grant is revoked, and no token is issued
  racing := TOAuth2RacingStore.Create;
  NewServer(racing);
  racing.DeleteOnAddGrant := 'basic-app';
  r := PostForm('/oauth/token', 'grant_type=client_credentials',
    BasicAuth('basic-app:basic-secret'));
  CheckEqual(r.Status, HTTP_UNAUTHORIZED, 'client_credentials');
  Check(PosEx('access_token', r.Body) = 0);
  Check(PosEx('WWW-Authenticate: Basic', r.Headers) > 0, 'Basic challenge');
  CheckEqual(length(racing.ClientGrants('basic-app')), 0, 'grant revoked');
  CheckEqual(racing.Grants, 1, 'the grant was stored, then revoked');
  code := NewCode('public-app', APP_CB, VERIFIER);
  racing.DeleteOnAddGrant := 'public-app';
  CheckEqual(Exchange('public-app', code, APP_CB, VERIFIER, t),
    HTTP_BADREQUEST, 'code');
  CheckEqual(t.AccessToken, 'invalid_grant');
  CheckEqual(length(racing.ClientGrants('public-app')), 0, 'grant revoked');
  CheckEqual(racing.Grants, 2);
  NewServer;
end;

procedure TTestOAuth2Hardening.RefreshRaceLost;
var
  racing: TOAuth2RacingStore;
  t, t2: TOAuth2TokenResponse;
  gid: RawUtf8;
  grace: integer;
begin
  // RFC 9700 4.14.2: a refresh token rotated by a concurrent request while
  // this one was checking it is reused all the same
  for grace := 0 to 1 do
  begin
    racing := TOAuth2RacingStore.Create;
    NewServer(racing, grace * 30);
    Check(NewTokens('public-app', t));
    gid := GrantOf(t.AccessToken);
    racing.RotateFirst := true;
    CheckEqual(Refresh('public-app', t.RefreshToken, t2), HTTP_BADREQUEST,
      'lost the rotation');
    Check(not racing.RotateFirst, 'raced');
    if grace = 0 then
    begin
      Check(not fServer.GrantActive(gid), 'reuse revokes the grant');
      CheckEqual(ord(Bearer(t.AccessToken)), ord(oeInvalidToken));
    end
    else
    begin
      // within the grace: two parallel refreshes of the same client
      Check(fServer.GrantActive(gid), 'grace');
      CheckEqual(ord(Bearer(t.AccessToken)), ord(oeNone));
    end;
  end;
  NewServer;
end;

procedure TTestOAuth2Hardening.CodeRaceLost;
var
  racing: TOAuth2RacingStore;
  t: TOAuth2TokenResponse;
  gid: RawUtf8;
begin
  // RFC 6749 4.1.2, RFC 9700 4.2.4: the same code, exchanged by a concurrent
  // request while this one was checking it - a replay all the same
  racing := TOAuth2RacingStore.Create;
  NewServer(racing);
  fServer.OnGrantRevoked := CountGrantRevoked;
  fRevokedCount := 0;
  fRaceForm := OAuth2Form(['grant_type', 'authorization_code', 'client_id',
    'public-app', 'code', NewCode('public-app', APP_CB, VERIFIER),
    'redirect_uri', APP_CB, 'code_verifier', VERIFIER]);
  racing.OnConsume := WinCodeRace;
  CheckEqual(Token(fRaceForm, t), HTTP_BADREQUEST, 'lost the race');
  CheckEqual(t.AccessToken, 'invalid_grant');
  Check(not Assigned(racing.OnConsume), 'raced');
  gid := GrantOf(fRaceWinner.AccessToken);
  Check(gid <> '', 'the tokens of the winner');
  Check(not fServer.GrantActive(gid), 'the loser revoked the grant');
  CheckEqual(fRevokedCount, 1, 'notified once: the grant of the loser was ' +
    'never used');
  CheckEqual(ord(Bearer(fRaceWinner.AccessToken)), ord(oeInvalidToken));
  Check(Inactive(fRaceWinner.AccessToken));
  CheckEqual(Refresh('public-app', fRaceWinner.RefreshToken, t),
    HTTP_BADREQUEST, 'refresh');
  CheckEqual(length(racing.ClientGrants('public-app')), 0, 'no live grant');
  NewServer;
end;

procedure TTestOAuth2Hardening.ConsentPage;
var
  r: TOAuth2ServerResponse;
  p, real: TOAuth2PendingAuthorization;
  id, name, esc: RawUtf8;
begin
  NewServer;
  // another client registers the name of public-app, then a hostile one
  r := Call('POST', '/oauth/register', '{"redirect_uris":["' + REG_CB +
    '"],"token_endpoint_auth_method":"none","client_name":"Public App"}',
    JSON_CONTENT_TYPE);
  CheckEqual(r.Status, HTTP_CREATED);
  id := JsonU(r.Body, 'client_id');
  CheckEqual(Authorize('public-app', APP_CB, VERIFIER).Status, HTTP_SUCCESS);
  Check(fServer.GetPendingAuthorization(fPending.Id, real));
  CheckEqual(Authorize(id, 'http://127.0.0.1:5000/callback', VERIFIER).Status,
    HTTP_SUCCESS);
  Check(fServer.GetPendingAuthorization(fPending.Id, p));
  // the same name: only the redirection host tells them apart
  CheckEqual(p.ClientName, real.ClientName, 'a copied name');
  CheckEqual(p.RedirectUri, 'http://127.0.0.1:5000/callback',
    'the validated redirect URI');
  CheckEqual(OAuth2RedirectHost(p.RedirectUri), '127.0.0.1');
  CheckEqual(OAuth2RedirectHost(real.RedirectUri), 'app.example.com');
  CheckEqual(fPending.RedirectUri, p.RedirectUri, 'given to OnAuthorize');
  // the name is given back as the client wrote it: the page escapes it
  name := '<img src=x onerror=alert(1)>"''&amp;';
  r := Call('POST', '/oauth/register', JsonEncode(['redirect_uris',
    _ArrFast([REG_CB]), 'token_endpoint_auth_method', 'none', 'client_name',
    name]), JSON_CONTENT_TYPE);
  CheckEqual(r.Status, HTTP_CREATED);
  id := JsonU(r.Body, 'client_id');
  CheckEqual(Authorize(id, REG_CB, VERIFIER).Status, HTTP_SUCCESS);
  Check(fServer.GetPendingAuthorization(fPending.Id, p));
  CheckEqual(p.ClientName, name, 'not escaped by the server');
  esc := HtmlEscape(p.ClientName);
  Check(PosExChar('<', esc) + PosExChar('>', esc) + PosExChar('"', esc) = 0,
    'escaped by the page');
  CheckEqual(OAuth2RedirectHost(p.RedirectUri), '127.0.0.1');
end;

end.
