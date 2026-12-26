unit test.oauth2.orm;

// - tests of mormot.ext.oauth2.server.orm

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
  mormot.db.raw.sqlite3,
  mormot.db.raw.sqlite3.static,
  mormot.orm.core,
  mormot.rest.memserver,
  mormot.ext.oauth2,
  mormot.ext.oauth2.server,
  mormot.ext.oauth2.server.orm;

type
  /// a TOAuth2OrmStore whose next FailCommits claims fail at commit time, as
  // on a SQLITE_BUSY, and whose next FailClaims claims can't be inserted, as
  // on a database error - optionally over a TRestServerFullMemory, i.e. an ORM
  // without true transactions, where the store restores what it changed
  TOAuth2FailingOrmStore = class(TOAuth2OrmStore)
  protected
    fMemory: TRestServerFullMemory;
    function TransactionEnd(Success: boolean): boolean; override;
    function Claim(const Target, Owner: RawUtf8;
      ExpiresAt: TUnixTime): boolean; override;
  public
    FailCommits, FailClaims: integer;
    constructor CreateInMemory;
    destructor Destroy; override;
  end;

  TTestOAuth2Orm = class(TSynTestCase)
  protected
    fNow: TUnixTime;
    fPendingId: RawUtf8;
    fRevoked: integer;
    procedure OnGrantRevoked(const GrantId: RawUtf8);
    function Clock: TUnixTime;
    procedure OnAuthorize(Sender: TOAuth2Server;
      const Pending: TOAuth2PendingAuthorization;
      const Request: TOAuth2ServerRequest;
      var Response: TOAuth2ServerResponse);
    function NewServer(const Store: IOAuth2Store;
      AddClient: boolean = true): TOAuth2Server;
    function Call(Server: TOAuth2Server; const Method, Url: RawUtf8;
      const Body: RawUtf8 = ''; const ContentType: RawUtf8 = ''):
      TOAuth2ServerResponse;
    function NewTokens(Server: TOAuth2Server;
      out Token: TOAuth2TokenResponse): boolean;
    function Refresh(Server: TOAuth2Server; const RefreshToken: RawUtf8;
      out Token: TOAuth2TokenResponse): integer;
    // the IOAuth2Store contract, for any implementation
    procedure CheckContract(const Store: IOAuth2Store);
    procedure CheckPurge(const Store: IOAuth2Store);
    // the single-use operations raced by RACE_THREADS threads
    procedure CheckRaces(const Stores: array of IOAuth2Store);
    // a failed commit changes nothing, and a retry succeeds
    procedure CheckRollback(Store: TOAuth2FailingOrmStore);
    // ExtendGrant from RACE_THREADS threads over two stores
    procedure CheckExtendRace(const A, B: IOAuth2Store);
    // a failed claim of a revocation is notified by a retry, once
    procedure CheckRevokeNotified(Store: TOAuth2FailingOrmStore);
  published
    procedure MemoryStoreContract;
    procedure OrmStoreContract;
    procedure Rollback;
    procedure RevokeNotified;
    procedure ExtendAcrossStores;
    procedure ServerFlow;
    procedure Persistence;
    procedure Concurrency;
  end;

implementation

const
  ISSUER = 'https://as.example.com/';
  MCP = 'https://api.example.com/mcp';
  APP_CB = 'https://app.example.com/cb';
  VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  FORM_TYPE = 'application/x-www-form-urlencoded';
  T0 = 1700000000;
  RACE_THREADS = 8;

function QueryParam(const Url, Name: RawUtf8): RawUtf8;
begin
  result := OAuth2FormValue(copy(Url, PosExChar('?', Url) + 1, maxInt), Name);
end;

function NewClient(const Id: RawUtf8; Dynamic: boolean;
  CreatedAt: TUnixTime): TOAuth2ClientInfo;
begin
  result.ClientId := Id;
  result.SecretHash := OAuth2TokenHash('secret of ' + Id);
  result.AuthMethod := oamSecretBasic;
  result.GrantTypes := [ogtAuthorizationCode, ogtRefreshToken];
  result.RedirectUris := TRawUtf8DynArrayFrom([APP_CB, 'http://localhost/cb']);
  result.Scopes := nil;
  result.Name := 'Client ' + Id;
  result.IsDynamic := Dynamic;
  result.CreatedAt := CreatedAt;
  result.UsedAt := 0;
  result.DocumentFetchedAt := 0;
  result.DocumentExpiresAt := 0;
end;

function NewDocument(const Url, Name: RawUtf8;
  FetchedAt: TUnixTime): TOAuth2ClientInfo;
begin
  result := NewClient(Url, true, FetchedAt);
  result.SecretHash := '';
  result.AuthMethod := oamNone;
  result.Name := Name;
  result.DocumentFetchedAt := FetchedAt;
  result.DocumentExpiresAt := FetchedAt + 300;
end;

function NewPending(const Id: RawUtf8;
  ExpiresAt: TUnixTime): TOAuth2PendingAuthorization;
begin
  result.Id := Id;
  result.Issuer := ISSUER;
  result.ClientId := 'app';
  result.ClientIsDocument := true;
  result.ClientName := 'App';
  result.RedirectUri := APP_CB;
  result.State := 'xyz';
  result.CodeChallenge := OAuth2PkceChallenge(VERIFIER);
  result.Resource := MCP;
  result.Scopes := TRawUtf8DynArrayFrom(['read', 'write']);
  result.ExpiresAt := ExpiresAt;
end;

function NewCode(const Code: RawUtf8; ExpiresAt: TUnixTime): TOAuth2Code;
begin
  result.Hash := OAuth2TokenHash(Code);
  result.Issuer := ISSUER;
  result.ClientId := 'app';
  result.RedirectUri := APP_CB;
  result.CodeChallenge := OAuth2PkceChallenge(VERIFIER);
  result.Resource := MCP;
  result.Subject := 'alice';
  result.Scopes := TRawUtf8DynArrayFrom(['read']);
  result.ExpiresAt := ExpiresAt;
  result.GrantId := '';
end;

function NewGrant(const Id, ClientId: RawUtf8;
  ExpiresAt: TUnixTime): TOAuth2Grant;
begin
  result.Id := Id;
  result.Issuer := ISSUER;
  result.ClientId := ClientId;
  result.Subject := 'alice';
  result.Resource := MCP;
  result.Scopes := TRawUtf8DynArrayFrom(['read', 'write']);
  result.CreatedAt := T0 - 10;
  result.ExpiresAt := ExpiresAt;
  result.Revoked := false;
end;

function NewToken(const Token, GrantId: RawUtf8; Generation: integer;
  ExpiresAt: TUnixTime): TOAuth2RefreshToken;
begin
  result.Hash := OAuth2TokenHash(Token);
  result.GrantId := GrantId;
  result.Generation := Generation;
  result.ExpiresAt := ExpiresAt;
  result.UsedAt := 0;
end;


{ TOAuth2RaceThread }

type
  TOAuth2RaceKind = (
    orkConsume,
    orkRotate,
    orkTake,
    orkRevoke,
    orkExtend); // not single use: called by CheckExtendRace

  // the start line of a race: each contender increments Ready, then waits
  // for Go, which is set (by an interlocked write) once all are ready
  TOAuth2RaceGate = record
    Ready: integer;
    Go: cardinal;
  end;
  POAuth2RaceGate = ^TOAuth2RaceGate;

  // one contender of a race: waits for Gate.Go, then calls the store once
  TOAuth2RaceThread = class(TThread)
  protected
    fStore: IOAuth2Store;
    fKind: TOAuth2RaceKind;
    fTarget, fMine, fUsedBy: RawUtf8;
    fGate: POAuth2RaceGate;
    fWon, fFailed: boolean;
    procedure Execute; override;
  public
    constructor Create(const aStore: IOAuth2Store; aKind: TOAuth2RaceKind;
      const aTarget, aMine: RawUtf8; aGate: POAuth2RaceGate);
  end;

constructor TOAuth2RaceThread.Create(const aStore: IOAuth2Store;
  aKind: TOAuth2RaceKind; const aTarget, aMine: RawUtf8;
  aGate: POAuth2RaceGate);
begin
  fStore := aStore;
  fKind := aKind;
  fTarget := aTarget;
  fMine := aMine;
  fGate := aGate;
  inherited Create({suspended=}false);
end;

procedure TOAuth2RaceThread.Execute;
var
  t: TOAuth2RefreshToken;
  p: TOAuth2PendingAuthorization;
begin
  try
    LockedInc32(@fGate^.Ready);
    // an interlocked read: no stale value, and a full memory barrier
    while not LockedExc32(fGate^.Go, 1, 1) do
      SleepHiRes(0);
    case fKind of
      orkConsume:
        fWon := fStore.ConsumeCode(fTarget, fMine, T0 + 600, fUsedBy);
      orkRotate:
        begin
          t.Hash := fMine;
          t.GrantId := 'race-grant';
          t.Generation := 2;
          t.ExpiresAt := T0 + 600;
          t.UsedAt := 0;
          fWon := fStore.RotateRefreshToken(fTarget, T0, t);
        end;
      orkTake:
        fWon := fStore.TakePending(fTarget, p);
      orkRevoke:
        fWon := fStore.RevokeGrant(fTarget);
      orkExtend: // fMine is the new expiry
        fWon := fStore.ExtendGrant(fTarget, GetInt64(pointer(fMine)));
    end;
  except
    on Exception do
      fFailed := true;
  end;
end;


{ TOAuth2FailingOrmStore }

constructor TOAuth2FailingOrmStore.CreateInMemory;
begin
  fMemory := TRestServerFullMemory.CreateWithOwnModel(OAuth2OrmClasses);
  Create(fMemory.Orm);
end;

destructor TOAuth2FailingOrmStore.Destroy;
begin
  inherited Destroy;
  fMemory.Free; // after the store released its IRestOrm
end;

function TOAuth2FailingOrmStore.TransactionEnd(Success: boolean): boolean;
begin
  if Success and
     (FailCommits > 0) then
  begin
    dec(FailCommits);
    Success := false; // as a failed commit: rolled back
  end;
  result := inherited TransactionEnd(Success);
end;

function TOAuth2FailingOrmStore.Claim(const Target, Owner: RawUtf8;
  ExpiresAt: TUnixTime): boolean;
begin
  if FailClaims > 0 then
  begin
    dec(FailClaims);
    result := false; // as a database error
  end
  else
    result := inherited Claim(Target, Owner, ExpiresAt);
end;


{ TTestOAuth2Orm }

function TTestOAuth2Orm.Clock: TUnixTime;
begin
  result := fNow;
end;

procedure TTestOAuth2Orm.OnAuthorize(Sender: TOAuth2Server;
  const Pending: TOAuth2PendingAuthorization;
  const Request: TOAuth2ServerRequest; var Response: TOAuth2ServerResponse);
begin
  fPendingId := Pending.Id;
  Response.Status := HTTP_SUCCESS;
  Response.ContentType := 'text/html';
  Response.Body := 'login page';
end;

function TTestOAuth2Orm.NewServer(const Store: IOAuth2Store;
  AddClient: boolean): TOAuth2Server;
var
  s: TOAuth2ServerSettings;
begin
  s := OAuth2ServerSettings(ISSUER);
  s.Resources := TRawUtf8DynArrayFrom([MCP]);
  s.ScopesSupported := TRawUtf8DynArrayFrom(['read', 'write']);
  s.DefaultScopes := TRawUtf8DynArrayFrom(['read']);
  result := TOAuth2Server.Create(s,
    OAuth2JwtHS256('a test secret of at least 32 bytes long'), Store);
  result.Clock := Clock;
  result.OnAuthorize := OnAuthorize;
  if AddClient then
    result.AddClient('app', '', oamNone,
      [ogtAuthorizationCode, ogtRefreshToken], [APP_CB], [], 'App');
end;

function TTestOAuth2Orm.Call(Server: TOAuth2Server;
  const Method, Url, Body, ContentType: RawUtf8): TOAuth2ServerResponse;
begin
  Check(Server.Process(OAuth2ServerRequest(Method, Url, Body, ContentType,
    ''), result), Utf8ToString(Url));
end;

function TTestOAuth2Orm.NewTokens(Server: TOAuth2Server;
  out Token: TOAuth2TokenResponse): boolean;
var
  r: TOAuth2ServerResponse;
  form, desc: RawUtf8;
  replayed, unused: TOAuth2TokenResponse;
  pass: integer;
begin
  result := false;
  // the first grant is revoked by the replay of its code: the second is sound
  for pass := 1 to 2 do
  begin
    fPendingId := '';
    r := Call(Server, 'GET', '/oauth/authorize?' + OAuth2Form(['response_type',
      'code', 'client_id', 'app', 'redirect_uri', APP_CB, 'code_challenge',
      OAuth2PkceChallenge(VERIFIER), 'code_challenge_method', 'S256',
      'state', 'xyz']));
    if not CheckEqual(r.Status, HTTP_SUCCESS, 'authorize') then
      exit;
    form := QueryParam(Server.ApproveAuthorization(fPendingId, 'alice', 'read'),
      'code');
    if not Check(form <> '', 'approve') then
      exit;
    Check(Server.ApproveAuthorization(fPendingId, 'alice', 'read') = '',
      'single approval');
    form := OAuth2Form(['grant_type', 'authorization_code', 'client_id', 'app',
      'code', form, 'redirect_uri', APP_CB, 'code_verifier', VERIFIER]);
    r := Call(Server, 'POST', '/oauth/token', form, FORM_TYPE);
    if not CheckEqual(r.Status, HTTP_SUCCESS, 'exchange') or
       not Check(OAuth2ParseTokenJson(r.Body, Token, desc) = oeNone) then
      exit;
    if pass = 2 then
      break;
    // a replayed code is refused, and revokes what it gave
    replayed := Token;
    r := Call(Server, 'POST', '/oauth/token', form, FORM_TYPE);
    CheckEqual(r.Status, HTTP_BADREQUEST, 'code replay');
    CheckEqual(Refresh(Server, replayed.RefreshToken, unused),
      HTTP_BADREQUEST, 'the replay revoked the grant');
  end;
  result := true;
end;

function TTestOAuth2Orm.Refresh(Server: TOAuth2Server;
  const RefreshToken: RawUtf8; out Token: TOAuth2TokenResponse): integer;
var
  r: TOAuth2ServerResponse;
  desc: RawUtf8;
begin
  r := Call(Server, 'POST', '/oauth/token', OAuth2Form(['grant_type',
    'refresh_token', 'client_id', 'app', 'refresh_token', RefreshToken]),
    FORM_TYPE);
  result := r.Status;
  if result = HTTP_SUCCESS then
    Check(OAuth2ParseTokenJson(r.Body, Token, desc) = oeNone);
end;

procedure TTestOAuth2Orm.CheckContract(const Store: IOAuth2Store);
var
  c: TOAuth2ClientInfo;
  p: TOAuth2PendingAuthorization;
  k: TOAuth2Code;
  g: TOAuth2Grant;
  t, next: TOAuth2RefreshToken;
  h, used: RawUtf8;
  ids: TRawUtf8DynArray;
  pend: TOAuth2PendingAuthorization;
  code: TOAuth2Code;
  grants: TOAuth2GrantDynArray;
begin
  // clients
  Check(Store.AddClient(NewClient('app', false, T0)), 'add client');
  Check(not Store.AddClient(NewClient('app', true, T0)), 'duplicated client');
  Check(Store.GetClient('app', c));
  CheckEqual(c.ClientId, 'app');
  CheckEqual(c.SecretHash, OAuth2TokenHash('secret of app'));
  Check(c.AuthMethod = oamSecretBasic);
  Check(c.GrantTypes = [ogtAuthorizationCode, ogtRefreshToken]);
  CheckEqual(length(c.RedirectUris), 2);
  CheckEqual(c.RedirectUris[1], 'http://localhost/cb');
  Check(c.Scopes = nil);
  CheckEqual(c.Name, 'Client app');
  Check(not c.IsDynamic);
  CheckEqual(c.CreatedAt, T0);
  CheckEqual(c.UsedAt, 0);
  Check(not Store.GetClient('APP', c), 'case-sensitive');
  Store.TouchClient('APP', T0 + 7);
  Check(not Store.DeleteClient('APP'), 'case-sensitive delete');
  Check(Store.GetClient('app', c));
  CheckEqual(c.UsedAt, 0, 'case-sensitive touch');
  Check(not Store.GetClient('unknown', c));
  Store.TouchClient('app', T0 + 5);
  Check(Store.GetClient('app', c));
  CheckEqual(c.UsedAt, T0 + 5, 'touched');
  Check(Store.AddClient(NewClient('gone', true, T0)));
  Check(Store.DeleteClient('gone'));
  Check(not Store.DeleteClient('gone'), 'deleted once');
  Check(not Store.GetClient('gone', c));
  // metadata documents: added, then replaced but for CreatedAt and UsedAt
  Check(not Store.SaveDocument(NewClient('app', true, T0)), 'no document');
  Check(not Store.SaveDocument(NewDocument('', 'none', T0)), 'no client_id');
  Check(not Store.SaveDocument(NewDocument('app', 'doc', T0)), 'registered');
  Check(Store.GetClient('app', c));
  CheckEqual(c.Name, 'Client app', 'a registered client is left as it was');
  Check(Store.SaveDocument(NewDocument('https://a.example/id', 'v1', T0)));
  Check(not Store.GetClient('https://A.example/id', c), 'case-sensitive');
  Check(Store.GetClient('https://a.example/id', c));
  CheckEqual(c.Name, 'v1');
  CheckEqual(c.DocumentFetchedAt, T0);
  CheckEqual(c.DocumentExpiresAt, T0 + 300);
  Store.TouchClient('https://a.example/id', T0 + 7);
  Check(Store.SaveDocument(NewDocument('https://a.example/id', 'v2', T0 + 9)));
  Check(Store.GetClient('https://a.example/id', c));
  CheckEqual(c.Name, 'v2', 'replaced');
  CheckEqual(c.DocumentFetchedAt, T0 + 9);
  CheckEqual(c.CreatedAt, T0, 'CreatedAt kept');
  CheckEqual(c.UsedAt, T0 + 7, 'UsedAt kept');
  Check(not Store.AddClient(NewClient('https://a.example/id', false, T0)));
  Check(Store.DeleteClient('https://a.example/id'));
  // pending authorizations: retrieved, then taken once
  Check(Store.AddPending(NewPending('p1', T0 + 600)));
  Check(not Store.AddPending(NewPending('p1', T0 + 600)), 'duplicated pending');
  Check(Store.GetPending('p1', p));
  Check(Store.GetPending('p1', p), 'left in the store');
  CheckEqual(p.State, 'xyz');
  CheckEqual(p.Issuer, ISSUER);
  Check(p.ClientIsDocument);
  CheckEqual(p.Resource, MCP);
  CheckEqual(OAuth2ScopeJoin(p.Scopes), 'read write');
  CheckEqual(p.ExpiresAt, T0 + 600);
  Check(Store.TakePending('p1', p), 'take');
  CheckEqual(p.Id, 'p1');
  CheckEqual(p.ClientName, 'App');
  Check(not Store.TakePending('p1', p), 'taken once');
  Check(not Store.GetPending('p1', p), 'taken away');
  Check(not Store.TakePending('unknown', p));
  // codes: consumed once, kept with their grant
  h := OAuth2TokenHash('code1');
  Check(Store.AddCode(NewCode('code1', T0 + 60)));
  Check(not Store.AddCode(NewCode('code1', T0 + 60)), 'duplicated code');
  Check(Store.GetCode(h, k));
  CheckEqual(k.GrantId, '');
  CheckEqual(k.Issuer, ISSUER);
  CheckEqual(k.Subject, 'alice');
  CheckEqual(k.CodeChallenge, OAuth2PkceChallenge(VERIFIER));
  CheckEqual(OAuth2ScopeJoin(k.Scopes), 'read');
  Check(not Store.GetCode(OAuth2TokenHash('code2'), k));
  Check(Store.ConsumeCode(h, 'grant1', T0 + 3600, used), 'consume');
  CheckEqual(used, '', 'won');
  Check(Store.GetCode(h, k));
  CheckEqual(k.GrantId, 'grant1');
  CheckEqual(k.ExpiresAt, T0 + 3600, 'kept until');
  Check(not Store.ConsumeCode(h, 'grant2', T0 + 7200, used), 'consumed once');
  CheckEqual(used, 'grant1', 'the grant of the code, to be revoked');
  Check(Store.GetCode(h, k));
  CheckEqual(k.GrantId, 'grant1', 'first consumer');
  CheckEqual(k.ExpiresAt, T0 + 3600);
  Check(not Store.ConsumeCode(OAuth2TokenHash('code2'), 'grant2', T0, used),
    'unknown code');
  CheckEqual(used, '', 'no grant');
  // '' marks an unused code: never a consumer
  Check(Store.AddCode(NewCode('code3', T0 + 60)));
  Check(not Store.ConsumeCode(OAuth2TokenHash('code3'), '', T0 + 60, used),
    'no grant to bind');
  Check(Store.ConsumeCode(OAuth2TokenHash('code3'), 'grant3', T0 + 60, used),
    'still unused');
  // a deleted client takes its pending authorizations and unused codes along,
  // even if unknown - not its used codes, nor those of another client
  pend := NewPending('dp1', T0 + 600);
  pend.ClientId := 'del';
  Check(Store.AddPending(pend));
  pend.Id := 'dp2';
  pend.ClientId := 'DEL';
  Check(Store.AddPending(pend));
  code := NewCode('dc1', T0 + 60);
  code.ClientId := 'del';
  Check(Store.AddCode(code));
  code := NewCode('dc2', T0 + 60);
  code.ClientId := 'del';
  Check(Store.AddCode(code));
  Check(Store.ConsumeCode(OAuth2TokenHash('dc2'), 'dgrant', T0 + 600, used));
  code := NewCode('dc3', T0 + 60);
  code.ClientId := 'DEL';
  Check(Store.AddCode(code));
  Check(not Store.DeleteClient('del'), 'unknown client');
  Check(not Store.GetPending('dp1', p), 'pending deleted');
  Check(not Store.GetCode(OAuth2TokenHash('dc1'), k), 'unused code deleted');
  Check(Store.GetCode(OAuth2TokenHash('dc2'), k), 'used code kept');
  CheckEqual(k.GrantId, 'dgrant');
  Check(Store.GetPending('dp2', p), 'case-sensitive');
  Check(Store.GetCode(OAuth2TokenHash('dc3'), k), 'case-sensitive');
  Check(Store.GetCode(h, k), 'codes of other clients kept');
  Check(Store.TakePending('dp2', p));
  // grants: extended, revoked once and for all
  Check(Store.AddGrant(NewGrant('grant1', 'app', T0 + 100)));
  Check(not Store.AddGrant(NewGrant('grant1', 'app', T0 + 100)),
    'duplicated grant');
  Check(Store.GetGrant('grant1', g));
  CheckEqual(g.ClientId, 'app');
  CheckEqual(g.Issuer, ISSUER);
  CheckEqual(g.Subject, 'alice');
  grants := Store.SubjectGrants('alice');
  CheckEqual(length(grants), 1, 'grants of alice');
  if grants <> nil then
  begin
    CheckEqual(grants[0].Id, 'grant1');
    CheckEqual(grants[0].Issuer, ISSUER);
    CheckEqual(OAuth2ScopeJoin(grants[0].Scopes), 'read write');
  end;
  Check(Store.SubjectGrants('ALICE') = nil, 'case-sensitive');
  Check(Store.SubjectGrants('') = nil);
  CheckEqual(g.CreatedAt, T0 - 10);
  CheckEqual(OAuth2ScopeJoin(g.Scopes), 'read write');
  Check(not g.Revoked);
  Check(not Store.GetGrant('unknown', g));
  Check(Store.ExtendGrant('grant1', T0 + 50), 'known');
  Check(Store.GetGrant('grant1', g));
  CheckEqual(g.ExpiresAt, T0 + 100, 'never shortened');
  Check(Store.ExtendGrant('grant1', T0 + 200));
  Check(Store.GetGrant('grant1', g));
  CheckEqual(g.ExpiresAt, T0 + 200, 'extended');
  Check(not Store.ExtendGrant('unknown', T0 + 200));
  Check(Store.RevokeGrant('grant1'), 'revoke');
  Check(Store.SubjectGrants('alice') = nil, 'a revoked grant is not listed');
  Check(not Store.RevokeGrant('grant1'), 'revoked once');
  Check(not Store.RevokeGrant('unknown'));
  Check(Store.ExtendGrant('grant1', T0 + 300));
  Store.Purge(T0, 0);
  Check(Store.GetGrant('grant1', g));
  Check(g.Revoked, 'a revoked grant stays revoked');
  CheckEqual(g.ExpiresAt, T0 + 300);
  // the grants of a client, to revoke them: all but the revoked ones, exactly
  Check(Store.AddGrant(NewGrant('cg-1', 'cg-app', T0 + 100)));
  Check(Store.AddGrant(NewGrant('cg-2', 'cg-app', T0 - 100)));
  Check(Store.AddGrant(NewGrant('cg-3', 'cg-app', T0 + 100)));
  Check(Store.AddGrant(NewGrant('cg-other', 'cg-other', T0 + 100)));
  Check(Store.AddGrant(NewGrant('cg-case', 'CG-APP', T0 + 100)));
  Check(Store.RevokeGrant('cg-3'));
  ids := Store.ClientGrants('cg-app');
  CheckEqual(length(ids), 2, 'client grants');
  Check(FindRawUtf8(ids, 'cg-1') >= 0, 'live grant');
  Check(FindRawUtf8(ids, 'cg-2') >= 0, 'expired, not purged, not revoked');
  ids := Store.ClientGrants('CG-APP');
  CheckEqual(length(ids), 1, 'case-sensitive client grants');
  CheckEqual(ids[0], 'cg-case');
  CheckEqual(length(Store.ClientGrants('cg-')), 0, 'exact client');
  CheckEqual(length(Store.ClientGrants('cg-app%')), 0, 'no pattern');
  CheckEqual(length(Store.ClientGrants('unknown')), 0);
  CheckEqual(length(Store.ClientGrants('')), 0);
  Check(Store.RevokeGrant('cg-1'));
  Check(Store.RevokeGrant('cg-2'));
  CheckEqual(length(Store.ClientGrants('cg-app')), 0, 'all revoked');
  ids := Store.ClientGrants('cg-other');
  CheckEqual(length(ids), 1, 'another client');
  // refresh tokens: rotated once, all or nothing
  Check(Store.AddGrant(NewGrant('grant2', 'app', T0 + 1000)));
  h := OAuth2TokenHash('rt1');
  t := NewToken('rt1', 'grant2', 1, T0 + 1000);
  Check(Store.AddRefreshToken(t));
  Check(not Store.AddRefreshToken(t), 'duplicated token');
  CheckEqual(Store.LatestGeneration('grant2'), 1);
  CheckEqual(Store.LatestGeneration('unknown'), 0);
  next := NewToken('rt1', 'grant2', 2, T0 + 2000); // an existing hash
  Check(not Store.RotateRefreshToken(h, T0 + 10, next), 'not added');
  Check(Store.GetRefreshToken(h, t));
  CheckEqual(t.UsedAt, 0, 'nothing changed');
  CheckEqual(Store.LatestGeneration('grant2'), 1);
  next := NewToken('rt2', 'grant2', 2, T0 + 2000);
  Check(Store.RotateRefreshToken(h, T0 + 10, next), 'rotate');
  CheckEqual(Store.LatestGeneration('grant2'), 2, 'at once');
  Check(Store.GetRefreshToken(h, t));
  CheckEqual(t.UsedAt, T0 + 10, 'used');
  CheckEqual(t.Generation, 1);
  Check(Store.GetRefreshToken(next.Hash, t), 'successor stored');
  CheckEqual(t.GrantId, 'grant2');
  CheckEqual(t.Generation, 2);
  CheckEqual(t.ExpiresAt, T0 + 2000);
  CheckEqual(t.UsedAt, 0);
  next := NewToken('rt3', 'grant2', 2, T0 + 2000);
  Check(not Store.RotateRefreshToken(OAuth2TokenHash('rt1'), T0 + 20, next),
    'rotated once');
  Check(not Store.GetRefreshToken(next.Hash, t), 'loser not stored');
  CheckEqual(Store.LatestGeneration('grant2'), 2);
  Check(Store.GetRefreshToken(OAuth2TokenHash('rt1'), t));
  CheckEqual(t.UsedAt, T0 + 10, 'first rotation kept');
  Check(not Store.RotateRefreshToken(OAuth2TokenHash('unknown'), T0, next));
  Check(not Store.GetRefreshToken(OAuth2TokenHash('unknown'), t));
  CheckPurge(Store);
end;

procedure TTestOAuth2Orm.CheckPurge(const Store: IOAuth2Store);
var
  c: TOAuth2ClientInfo;
  p: TOAuth2PendingAuthorization;
  k: TOAuth2Code;
  g: TOAuth2Grant;
  t: TOAuth2RefreshToken;
  revoked: TOAuth2Grant;
  used: RawUtf8;
begin
  Check(Store.AddPending(NewPending('p-old', T0)));
  Check(Store.AddPending(NewPending('p-new', T0 + 100)));
  Check(Store.AddCode(NewCode('c-unused', T0)));
  Check(Store.AddCode(NewCode('c-unused-new', T0 + 60)));
  Check(Store.AddGrant(NewGrant('g-live', 'app', T0 + 1000)));
  Check(Store.AddGrant(NewGrant('g-dead', 'app', T0)));
  Check(Store.AddCode(NewCode('c-live', T0 - 60)));
  Check(Store.ConsumeCode(OAuth2TokenHash('c-live'), 'g-live', T0 - 1, used));
  Check(Store.AddCode(NewCode('c-dead', T0 - 60)));
  Check(Store.ConsumeCode(OAuth2TokenHash('c-dead'), 'g-dead', T0 - 1, used));
  Check(Store.AddCode(NewCode('c-orphan', T0 - 60)));
  Check(Store.ConsumeCode(OAuth2TokenHash('c-orphan'), 'g-none', T0 - 1, used));
  Check(Store.AddRefreshToken(NewToken('r-old', 'g-live', 1, T0)));
  Check(Store.AddRefreshToken(NewToken('r-new', 'g-live', 1, T0 + 100)));
  Check(Store.AddClient(NewClient('dyn-idle', true, T0 - 5000)));
  Check(Store.AddClient(NewClient('dyn-busy', true, T0 - 5000)));
  Check(Store.AddGrant(NewGrant('g-busy', 'dyn-busy', T0 + 1000)));
  Check(Store.AddClient(NewClient('dyn-revoked', true, T0 - 5000)));
  revoked := NewGrant('g-revoked', 'dyn-revoked', T0 + 1000);
  revoked.Revoked := true;
  Check(Store.AddGrant(revoked));
  Check(Store.AddClient(NewClient('dyn-used', true, T0 - 5000)));
  Store.TouchClient('dyn-used', T0 - 10);
  Check(Store.AddClient(NewClient('dyn-recent', true, T0)));
  Check(Store.AddClient(NewClient('static-idle', false, T0 - 5000)));
  Store.Purge(T0, T0 - 100);
  Check(not Store.GetPending('p-old', p), 'expired pending');
  Check(Store.GetPending('p-new', p), 'live pending');
  Check(not Store.GetCode(OAuth2TokenHash('c-unused'), k), 'expired code');
  Check(Store.GetCode(OAuth2TokenHash('c-unused-new'), k), 'live code');
  Check(Store.GetCode(OAuth2TokenHash('c-live'), k), 'kept with its grant');
  CheckEqual(k.GrantId, 'g-live');
  Check(not Store.GetCode(OAuth2TokenHash('c-dead'), k), 'grant expired');
  Check(not Store.GetCode(OAuth2TokenHash('c-orphan'), k), 'no grant');
  Check(not Store.GetRefreshToken(OAuth2TokenHash('r-old'), t), 'old token');
  Check(Store.GetRefreshToken(OAuth2TokenHash('r-new'), t), 'live token');
  Check(not Store.GetGrant('g-dead', g), 'expired grant');
  Check(Store.GetGrant('g-live', g), 'live grant');
  Check(not Store.GetClient('dyn-idle', c), 'idle dynamic client');
  Check(Store.GetClient('dyn-busy', c), 'client with a live grant');
  Check(not Store.GetClient('dyn-revoked', c), 'revoked grants only');
  Check(Store.GetClient('dyn-used', c), 'recently used client');
  Check(Store.GetClient('dyn-recent', c), 'recent client');
  Check(Store.GetClient('static-idle', c), 'static client');
  Check(Store.GetClient('app', c));
  // the used code follows the expiry of its grant, even extended - and a
  // revocation is notified once, even when its grant is extended afterwards
  Check(Store.RevokeGrant('g-live'), 'revoke');
  Check(Store.ExtendGrant('g-live', T0 + 2000));
  Store.Purge(T0 + 1500, 0);
  Check(Store.GetCode(OAuth2TokenHash('c-live'), k), 'extended grant');
  Check(not Store.RevokeGrant('g-live'), 'revoked once, even after a purge');
  Store.Purge(T0 + 2000, 0);
  Check(not Store.GetCode(OAuth2TokenHash('c-live'), k), 'grant expired');
  Check(not Store.GetGrant('g-live', g));
end;

procedure TTestOAuth2Orm.CheckRaces(const Stores: array of IOAuth2Store);
var
  threads: array[0 .. RACE_THREADS - 1] of TOAuth2RaceThread;
  gate: TOAuth2RaceGate;
  winner: RawUtf8;
  k: TOAuth2Code;
  t: TOAuth2RefreshToken;
  g: TOAuth2Grant;
  p: TOAuth2PendingAuthorization;
  kind: TOAuth2RaceKind;
  target: RawUtf8;
  usedby: array[0 .. RACE_THREADS - 1] of RawUtf8;
  i, j, won, stored: integer;
begin
  Check(Stores[0].AddCode(NewCode('race-code', T0 + 60)));
  Check(Stores[0].AddRefreshToken(NewToken('race-token', 'race-grant', 1,
    T0 + 600)));
  Check(Stores[0].AddPending(NewPending('race-pending', T0 + 600)));
  Check(Stores[0].AddGrant(NewGrant('race-grant', 'app', T0 + 600)));
  for kind := orkConsume to orkRevoke do
  begin
    case kind of
      orkConsume:
        target := OAuth2TokenHash('race-code');
      orkRotate:
        target := OAuth2TokenHash('race-token');
      orkTake:
        target := 'race-pending';
    else
      target := 'race-grant';
    end;
    gate.Ready := 0;
    gate.Go := 0;
    for i := 0 to high(threads) do
      threads[i] := TOAuth2RaceThread.Create(Stores[i mod length(Stores)],
        kind, target, OAuth2TokenHash(FormatUtf8('race-%', [i])), @gate);
    // all contenders started and waiting: they leave the line together
    while not LockedExc32(cardinal(gate.Ready),
                RACE_THREADS, RACE_THREADS) do
      SleepHiRes(0);
    Check(LockedExc32(gate.Go, 1, 0), 'go');
    won := 0;
    winner := '';
    for i := 0 to high(threads) do
    begin
      threads[i].WaitFor;
      Check(not threads[i].fFailed, 'no exception');
      if threads[i].fWon then
      begin
        inc(won);
        winner := threads[i].fMine;
      end;
      usedby[i] := threads[i].fUsedBy;
      threads[i].Free;
    end;
    CheckEqual(won, 1, 'exactly one winner');
    if kind = orkConsume then
      // every loser knows the grant of the winner, to revoke it
      for i := 0 to high(usedby) do
        if usedby[i] <> '' then
          CheckEqual(usedby[i], winner, 'grant of the winner')
        else
          Check(OAuth2TokenHash(FormatUtf8('race-%', [i])) = winner,
            'a loser knows the grant');
    for i := 0 to high(Stores) do
      case kind of
        orkConsume:
          begin
            Check(Stores[i].GetCode(target, k));
            CheckEqual(k.GrantId, winner, 'grant of the winner');
          end;
        orkRotate:
          begin
            CheckEqual(Stores[i].LatestGeneration('race-grant'), 2);
            Check(Stores[i].GetRefreshToken(target, t));
            CheckEqual(t.UsedAt, T0, 'used');
            stored := 0;
            for j := 0 to RACE_THREADS - 1 do
              if Stores[i].GetRefreshToken(
                   OAuth2TokenHash(FormatUtf8('race-%', [j])), t) then
              begin
                inc(stored);
                CheckEqual(t.Hash, winner, 'successor of the winner');
              end;
            CheckEqual(stored, 1, 'one successor');
          end;
        orkTake:
          Check(not Stores[i].GetPending(target, p), 'taken');
        orkRevoke:
          begin
            Check(Stores[i].GetGrant(target, g));
            Check(g.Revoked, 'revoked');
          end;
      end;
  end;
end;

procedure TTestOAuth2Orm.MemoryStoreContract;
var
  store: IOAuth2Store;
begin
  store := TOAuth2MemoryStore.Create;
  CheckContract(store);
end;

procedure TTestOAuth2Orm.OrmStoreContract;
var
  store: IOAuth2Store;
begin
  store := TOAuth2OrmStore.CreateSqlite3;
  CheckContract(store);
  // any IRestOrm: here the in-memory ORM, without SQL nor true transactions
  store := TOAuth2FailingOrmStore.CreateInMemory;
  CheckContract(store);
end;

procedure TTestOAuth2Orm.CheckRollback(Store: TOAuth2FailingOrmStore);
var
  istore: IOAuth2Store;
  k: TOAuth2Code;
  p: TOAuth2PendingAuthorization;
  t: TOAuth2RefreshToken;
  h, next, used: RawUtf8;

  function Claimed(const Target: RawUtf8): boolean;
  begin
    result := Store.Orm.OneFieldValue(TOrmOAuth2Claim, 'ID', 'Target=?',
      [Target]) <> '';
  end;

begin
  istore := Store;
  // ConsumeCode
  h := OAuth2TokenHash('rb-code');
  Check(istore.AddCode(NewCode('rb-code', T0 + 60)));
  Store.FailCommits := 1;
  Check(not istore.ConsumeCode(h, 'rb-grant', T0 + 600, used), 'commit failed');
  CheckEqual(used, '', 'not used: nothing to revoke');
  Check(istore.GetCode(h, k));
  CheckEqual(k.GrantId, '', 'code unchanged');
  CheckEqual(k.ExpiresAt, T0 + 60);
  Check(not Claimed('code:' + h), 'claim undone');
  Check(istore.ConsumeCode(h, 'rb-grant', T0 + 600, used), 'retry');
  Check(Claimed('code:' + h));
  // TakePending
  Check(istore.AddPending(NewPending('rb-pending', T0 + 60)));
  Store.FailCommits := 1;
  Check(not istore.TakePending('rb-pending', p), 'commit failed');
  Check(istore.GetPending('rb-pending', p), 'pending unchanged');
  Check(not Claimed('pending:rb-pending'), 'claim undone');
  Check(istore.TakePending('rb-pending', p), 'retry');
  Check(not istore.GetPending('rb-pending', p));
  // RotateRefreshToken
  h := OAuth2TokenHash('rb-token');
  next := OAuth2TokenHash('rb-next');
  Check(istore.AddRefreshToken(NewToken('rb-token', 'rb-grant', 1, T0 + 600)));
  Store.FailCommits := 1;
  Check(not istore.RotateRefreshToken(h, T0 + 1,
    NewToken('rb-next', 'rb-grant', 2, T0 + 900)), 'commit failed');
  Check(istore.GetRefreshToken(h, t));
  CheckEqual(t.UsedAt, 0, 'token unchanged');
  Check(not istore.GetRefreshToken(next, t), 'successor undone');
  CheckEqual(istore.LatestGeneration('rb-grant'), 1);
  Check(not Claimed('refresh:' + h), 'claim undone');
  Check(istore.RotateRefreshToken(h, T0 + 2,
    NewToken('rb-next', 'rb-grant', 2, T0 + 900)), 'retry');
  Check(istore.GetRefreshToken(next, t));
  CheckEqual(istore.LatestGeneration('rb-grant'), 2);
  // no transaction available, e.g. one of the application: nothing written
  h := OAuth2TokenHash('rb-code2');
  Check(istore.AddCode(NewCode('rb-code2', T0 + 60)));
  Store.TransactionWaitMS := 0;
  Check(Store.Orm.TransactionBegin(TOrmOAuth2Code, 2), 'application');
  try
    Check(not istore.ConsumeCode(h, 'rb-grant2', T0 + 600, used),
      'no transaction');
    CheckEqual(used, '');
  finally
    Store.Orm.Commit(2);
  end;
  Check(istore.GetCode(h, k));
  CheckEqual(k.GrantId, '', 'code unchanged');
  Check(not Claimed('code:' + h));
  Check(istore.ConsumeCode(h, 'rb-grant2', T0 + 600, used),
    'after the transaction');
end;

procedure TTestOAuth2Orm.Rollback;
begin
  // the commit fails after the claim and all the changes: the transaction
  // rolls them back, so that the claim of this call is no longer there
  CheckRollback(TOAuth2FailingOrmStore.CreateSqlite3);
  // without true transactions, the claim is still there: the store restores
  // the pending row, the code, the token and removes its successor
  CheckRollback(TOAuth2FailingOrmStore.CreateInMemory);
end;

procedure TTestOAuth2Orm.OnGrantRevoked(const GrantId: RawUtf8);
begin
  inc(fRevoked);
end;

procedure TTestOAuth2Orm.CheckRevokeNotified(Store: TOAuth2FailingOrmStore);
var
  istore: IOAuth2Store;
  server: TOAuth2Server;
  g: TOAuth2Grant;
begin
  istore := Store;
  // the store: the call which claims the revocation returns true
  Check(istore.AddGrant(NewGrant('rv-store', 'app', T0 + 600)));
  Store.FailClaims := 1;
  Check(not istore.RevokeGrant('rv-store'), 'claim failed');
  Check(istore.GetGrant('rv-store', g));
  Check(g.Revoked, 'revoked anyway');
  Check(istore.RevokeGrant('rv-store'), 'the retry claims it');
  Check(not istore.RevokeGrant('rv-store'), 'claimed once');
  // the server: OnGrantRevoked is called once, by the retry
  server := NewServer(istore);
  try
    server.OnGrantRevoked := OnGrantRevoked;
    fRevoked := 0;
    Check(istore.AddGrant(NewGrant('rv-server', 'app', T0 + 600)));
    Store.FailClaims := 1;
    Check(not server.RevokeGrant('rv-server'), 'claim failed');
    CheckEqual(fRevoked, 0);
    Check(not server.GrantActive('rv-server'), 'revoked anyway');
    Check(server.RevokeGrant('rv-server'), 'retry');
    CheckEqual(fRevoked, 1, 'notified by the retry');
    Check(not server.RevokeGrant('rv-server'));
    CheckEqual(fRevoked, 1, 'notified once');
  finally
    server.Free;
  end;
end;

procedure TTestOAuth2Orm.RevokeNotified;
begin
  CheckRevokeNotified(TOAuth2FailingOrmStore.CreateSqlite3);
  CheckRevokeNotified(TOAuth2FailingOrmStore.CreateInMemory);
end;

procedure TTestOAuth2Orm.CheckExtendRace(const A, B: IOAuth2Store);
var
  threads: array[0 .. RACE_THREADS - 1] of TOAuth2RaceThread;
  gate: TOAuth2RaceGate;
  store: IOAuth2Store;
  g: TOAuth2Grant;
  i: integer;
begin
  Check(A.AddGrant(NewGrant('ext-race', 'app', T0 + 100)));
  gate.Ready := 0;
  gate.Go := 0;
  // thread 0 asks for the latest expiry, the others for earlier ones
  for i := 0 to high(threads) do
  begin
    if odd(i) then
      store := B
    else
      store := A;
    threads[i] := TOAuth2RaceThread.Create(store, orkExtend, 'ext-race',
      Int64ToUtf8(T0 + 5000 - i * 10), @gate);
  end;
  while not LockedExc32(cardinal(gate.Ready),
                RACE_THREADS, RACE_THREADS) do
    SleepHiRes(0);
  Check(LockedExc32(gate.Go, 1, 0), 'go');
  for i := 0 to high(threads) do
  begin
    threads[i].WaitFor;
    Check(not threads[i].fFailed, 'no exception');
    Check(threads[i].fWon, 'known grant');
    threads[i].Free;
  end;
  Check(A.GetGrant('ext-race', g));
  CheckEqual(g.ExpiresAt, T0 + 5000, 'the latest expiry wins');
  Check(B.GetGrant('ext-race', g));
  CheckEqual(g.ExpiresAt, T0 + 5000, 'the latest expiry wins');
end;

procedure TTestOAuth2Orm.ExtendAcrossStores;
var
  fn: TFileName;
  sa: TOAuth2OrmStore;
  a, b: IOAuth2Store;
  g: TOAuth2Grant;
  c: TOAuth2ClientInfo;
  id: RawUtf8;
  i: integer;
begin
  // two stores on one file, as two processes
  fn := Executable.ProgramFilePath + 'oauth2-orm-extend.db3';
  DeleteFile(fn);
  sa := TOAuth2OrmStore.CreateSqlite3(fn);
  a := sa;
  b := TOAuth2OrmStore.CreateSqlite3(fn);
  try
    Check(a.AddGrant(NewGrant('ext', 'app', T0 + 100)));
    // the conditional UPDATE of ExtendGrant runs (no fallback) and is a no-op
    // when the expiry is not later
    Check(sa.Orm.ExecuteFmt('UPDATE % SET ExpiresAt=? WHERE Ident=? AND ' +
      'ExpiresAt<?', [TOrmOAuth2Grant.SqlTableName], [T0 + 1, 'ext', T0 + 1]),
      'sql');
    Check(a.GetGrant('ext', g));
    CheckEqual(g.ExpiresAt, T0 + 100);
    // the expiries in descending order, alternating the stores
    for i := 0 to 9 do
      if odd(i) then
        Check(b.ExtendGrant('ext', T0 + 1000 - i * 10))
      else
        Check(a.ExtendGrant('ext', T0 + 1000 - i * 10));
    Check(a.GetGrant('ext', g));
    CheckEqual(g.ExpiresAt, T0 + 1000, 'never shortened');
    Check(b.GetGrant('ext', g));
    CheckEqual(g.ExpiresAt, T0 + 1000, 'never shortened');
    // the same, at once, from RACE_THREADS threads over both stores
    CheckExtendRace(a, b);
    // the longest client_id accepted by TOAuth2Server, in every table
    SetLength(id, 512);
    FillChar(pointer(id)^, 512, ord('x'));
    Check(TOrmOAuth2Client.OrmProps.Fields.ByRawUtf8Name('ClientId').
      FieldWidth >= 512, 'client width');
    Check(TOrmOAuth2Pending.OrmProps.Fields.ByRawUtf8Name('ClientId').
      FieldWidth >= 512, 'pending width');
    Check(TOrmOAuth2Code.OrmProps.Fields.ByRawUtf8Name('ClientId').
      FieldWidth >= 512, 'code width');
    Check(TOrmOAuth2Grant.OrmProps.Fields.ByRawUtf8Name('ClientId').
      FieldWidth >= 512, 'grant width');
    Check(a.AddClient(NewClient(id, true, T0)));
    Check(b.GetClient(id, c));
    CheckEqual(c.ClientId, id);
    Check(a.AddGrant(NewGrant('long', id, T0 + 100)));
    Check(b.GetGrant('long', g));
    CheckEqual(g.ClientId, id);
  finally
    a := nil;
    b := nil;
  end;
  Check(DeleteFile(fn), 'file deleted');
end;

procedure TTestOAuth2Orm.ServerFlow;
var
  istore: IOAuth2Store;
  store: TOAuth2OrmStore;
  server: TOAuth2Server;
  t, t2, t3: TOAuth2TokenResponse;
  r: TOAuth2ServerResponse;
  rt: TOAuth2RefreshToken;
begin
  fNow := UnixTimeUtc;
  store := TOAuth2OrmStore.CreateSqlite3;
  istore := store;
  server := NewServer(istore);
  try
    // authorize, approve, exchange
    Check(NewTokens(server, t));
    // only hashes are stored
    CheckEqual(store.Orm.OneFieldValue(TOrmOAuth2RefreshToken, 'ID', 'Hash=?',
      [t.RefreshToken]), '', 'no raw token');
    Check(store.Orm.OneFieldValue(TOrmOAuth2RefreshToken, 'ID', 'Hash=?',
      [OAuth2TokenHash(t.RefreshToken)]) <> '', 'hash');
    // refresh: rotation
    CheckEqual(Refresh(server, t.RefreshToken, t2), HTTP_SUCCESS, 'refresh');
    Check(t2.RefreshToken <> t.RefreshToken, 'rotated');
    CheckEqual(t2.Scope, 'read');
    Check(store.GetRefreshToken(OAuth2TokenHash(t2.RefreshToken), rt));
    CheckEqual(rt.Generation, 2);
    Check(server.GrantActive(rt.GrantId));
    // revoke
    r := Call(server, 'POST', '/oauth/revoke', OAuth2Form(['token',
      t2.RefreshToken, 'token_type_hint', 'refresh_token', 'client_id', 'app']),
      FORM_TYPE);
    CheckEqual(r.Status, HTTP_SUCCESS, 'revoke');
    Check(not server.GrantActive(rt.GrantId), 'revoked');
    CheckEqual(Refresh(server, t2.RefreshToken, t3), HTTP_BADREQUEST,
      'refused after revocation');
    // the purge of the server reaches the ORM
    inc(fNow, 31 * SecsPerDay);
    server.Purge;
    Check(not store.GetRefreshToken(OAuth2TokenHash(t2.RefreshToken), rt),
      'purged');
  finally
    server.Free;
  end;
end;

procedure TTestOAuth2Orm.Persistence;
var
  fn: TFileName;
  store: IOAuth2Store;
  server: TOAuth2Server;
  t, t2, t3: TOAuth2TokenResponse;
begin
  fNow := UnixTimeUtc;
  fn := Executable.ProgramFilePath + 'oauth2-orm-persist.db3';
  DeleteFile(fn);
  try
    store := TOAuth2OrmStore.CreateSqlite3(fn);
    server := NewServer(store);
    try
      Check(NewTokens(server, t));
    finally
      server.Free;
      store := nil; // close the file
    end;
    inc(fNow, 60);
    store := TOAuth2OrmStore.CreateSqlite3(fn);
    server := NewServer(store, {addclient=}false);
    try
      CheckEqual(Refresh(server, t.RefreshToken, t2), HTTP_SUCCESS,
        'refresh after restart');
      Check(t2.RefreshToken <> t.RefreshToken);
      CheckEqual(Refresh(server, t.RefreshToken, t3), HTTP_BADREQUEST,
        'reuse detected after restart');
      CheckEqual(Refresh(server, t2.RefreshToken, t3), HTTP_BADREQUEST,
        'the reuse revoked the grant');
    finally
      server.Free;
      store := nil;
    end;
  finally
    Check(DeleteFile(fn), 'delete the database');
  end;
end;

procedure TTestOAuth2Orm.Concurrency;
var
  a, b: IOAuth2Store;
  fn: TFileName;
begin
  a := TOAuth2MemoryStore.Create;
  CheckRaces([a]);
  a := TOAuth2OrmStore.CreateSqlite3;
  CheckRaces([a]);
  a := TOAuth2FailingOrmStore.CreateInMemory;
  CheckRaces([a]);
  a := nil;
  // two connections on one file: as two processes sharing the database
  fn := Executable.ProgramFilePath + 'oauth2-orm-race.db3';
  DeleteFile(fn);
  try
    a := TOAuth2OrmStore.CreateSqlite3(fn);
    b := TOAuth2OrmStore.CreateSqlite3(fn);
    CheckRaces([a, b]);
  finally
    a := nil;
    b := nil;
    Check(DeleteFile(fn), 'delete the database');
  end;
end;


end.
