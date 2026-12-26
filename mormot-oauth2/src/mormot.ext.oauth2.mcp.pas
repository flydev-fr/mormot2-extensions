unit mormot.ext.oauth2.mcp;

// -----------------------------------------------------------------------------
// OAuth 2.1 bearer tokens for the MCP server of mormot2-ai
// - TOAuth2McpVerifier is an IMcpTokenVerifier checking the access tokens of
// TOAuth2Server, in the same process or by RFC 7662 introspection
// - this unit needs https://github.com/landrix/mormot2-ai - the other units of
// this extension do not: only add it to your project along with this library
// -----------------------------------------------------------------------------

{$I mormot.defines.inc}

interface

uses
  sysutils,
  mormot.core.base,
  mormot.core.os,
  mormot.core.unicode,
  mormot.core.text,
  mormot.core.json,
  mormot.core.datetime,
  mormot.ext.oauth2,
  mormot.ext.oauth2.client,
  mormot.ext.oauth2.server,
  mormot.ai.mcp;

type
  /// raised on a configuration error of TOAuth2McpVerifier
  EOAuth2Mcp = class(ESynException);

  /// event of TOAuth2McpVerifier.OnVerified, for each request with a valid token
  // - e.g. check that the user still exists, and set Context.UserName or Roles
  // - Token.Subject is the user, or Token.ClientId for a client_credentials
  // token; Token.GrantId and Jti are '' if the server did not send them
  // - return false to refuse the request, as with an invalid token
  TOnOAuth2McpVerified = function(const Token: TOAuth2AccessToken;
    var Context: TMcpAuthContext): boolean of object;

  /// an introspected token of the TOAuth2McpVerifier cache
  TOAuth2McpCacheEntry = record
    /// when this entry is no longer trusted
    ExpiresAt: TUnixTime;
    /// the verified token
    Token: TOAuth2AccessToken;
  end;
  /// the entries of the TOAuth2McpVerifier cache
  TOAuth2McpCacheEntryDynArray = array of TOAuth2McpCacheEntry;

  /// verifies the bearer tokens presented to a TMcpServer
  // - with an authorization server in the same process:
  // ! resource := oauth.NewResourceServer('https://example.com/mcp', ['tools']);
  // ! TOAuth2McpVerifier.Create(resource).Protect(mcp, ['tools']);
  // - or in another one, where this client may introspect the tokens:
  // ! TOAuth2McpVerifier.CreateIntrospection(client, 'https://example.com/mcp',
  // !   'https://auth.example.com').Protect(mcp, ['tools']);
  // - once protected, TMcpServer publishes the RFC 9728 metadata by itself: no
  // need of TOAuth2ResourceServer.Request for its URI
  // - thread-safe once its properties are set
  TOAuth2McpVerifier = class(TInterfacedObject, IMcpTokenVerifier)
  protected
    fResourceServer: TOAuth2ResourceServer;
    fClient: TOAuth2Client;
    fOwned: boolean;
    fResource, fIssuer: RawUtf8;
    fCacheSeconds: integer;
    fCache: TSynDictionary;
    fOnVerified: TOnOAuth2McpVerified;
    function Introspect(const aToken: RawUtf8;
      out aAccess: TOAuth2AccessToken): boolean;
  public
    /// verify the tokens with their signature and grant
    // - aResource is e.g. the result of TOAuth2Server.NewResourceServer(), and
    // is owned by this instance if aOwned is true
    constructor Create(aResource: TOAuth2ResourceServer;
      aOwned: boolean = false); reintroduce;
    /// verify the tokens by RFC 7662 introspection
    // - aClient has the credentials and the introspection endpoint of a
    // confidential client allowed by the authorization server, and is owned by
    // this instance if aOwned is true
    // - aResource is the expected audience, and aIssuer the expected issuer
    // - an active token is cached aCacheSeconds, so a revocation is seen after
    // this delay at most - 0 asks the server for every request
    // - if the server can't be asked, the request is refused
    constructor CreateIntrospection(aClient: TOAuth2Client;
      const aResource, aIssuer: RawUtf8; aCacheSeconds: integer = 10;
      aOwned: boolean = false);
    /// finalize the instance
    destructor Destroy; override;
    /// IMcpTokenVerifier implementation
    function VerifyToken(const aToken, aResource: RawUtf8;
      out aAuthCtx: TMcpAuthContext): TMcpTokenResult;
    /// protect a TMcpServer with this verifier, before it starts
    // - sets its TokenVerifier, AuthResource, AuthorizationServers and
    // ScopesSupported
    procedure Protect(aServer: TMcpServer; const aScopes: array of RawUtf8);
    /// the audience of the tokens, i.e. the canonical URI of the MCP server
    property Resource: RawUtf8
      read fResource;
    /// the issuer of the tokens
    property Issuer: RawUtf8
      read fIssuer;
    /// called for each request with a valid token, even from the cache
    property OnVerified: TOnOAuth2McpVerified
      read fOnVerified write fOnVerified;
  end;


implementation

const
  MCP_CACHE_MAX = 10000; // tokens


{ TOAuth2McpVerifier }

constructor TOAuth2McpVerifier.Create(aResource: TOAuth2ResourceServer;
  aOwned: boolean);
begin
  inherited Create;
  if aResource = nil then
    raise EOAuth2Mcp.CreateUtf8('%.Create: no resource server', [self]);
  fResourceServer := aResource;
  fOwned := aOwned;
  fResource := aResource.Resource;
  fIssuer := aResource.Issuer;
end;

constructor TOAuth2McpVerifier.CreateIntrospection(aClient: TOAuth2Client;
  const aResource, aIssuer: RawUtf8; aCacheSeconds: integer; aOwned: boolean);
begin
  inherited Create;
  if (aClient = nil) or
     (aResource = '') or
     (aIssuer = '') then
    raise EOAuth2Mcp.CreateUtf8('%.CreateIntrospection: a client, a resource ' +
      'and an issuer are required', [self]);
  fClient := aClient;
  fOwned := aOwned;
  fResource := aResource;
  fIssuer := aIssuer;
  fCacheSeconds := aCacheSeconds;
  if aCacheSeconds > 0 then
    fCache := TSynDictionary.Create(TypeInfo(TRawUtf8DynArray),
      TypeInfo(TOAuth2McpCacheEntryDynArray));
end;

destructor TOAuth2McpVerifier.Destroy;
begin
  fCache.Free;
  if fOwned then
  begin
    fResourceServer.Free;
    fClient.Free;
  end;
  inherited Destroy;
end;

function TOAuth2McpVerifier.Introspect(const aToken: RawUtf8;
  out aAccess: TOAuth2AccessToken): boolean;
var
  hash: RawUtf8;
  entry: TOAuth2McpCacheEntry;
  i: TOAuth2Introspection;
  now: TUnixTime;
begin
  now := UnixTimeUtc;
  if fCache <> nil then
  begin
    hash := OAuth2TokenHash(aToken); // never keep a token itself
    result := fCache.FindAndCopy(hash, entry) and
              (now < entry.ExpiresAt);
    if result then
    begin
      aAccess := entry.Token;
      exit;
    end;
  end;
  // raises EOAuth2 if the server can't answer: TMcpServer logs and refuses it
  // - now is before this request: the cache delay includes its duration
  i := fClient.Introspect(aToken, 'access_token');
  // "Bearer": a refresh token is also active, but is no access token
  result := i.Active and
            IdemPropNameU(i.TokenType, 'Bearer') and
            (i.Issuer = fIssuer) and
            (i.Subject <> '') and
            (FindRawUtf8(i.Audience, fResource) >= 0) and
            (UnixTimeUtc < i.ExpiresAt); // it may have expired meanwhile
  if not result then
  begin
    if fCache <> nil then
      fCache.Delete(hash);
    exit;
  end;
  result := OAuth2ScopeSplit(i.Scope, aAccess.Scopes);
  if not result then
    exit;
  aAccess.Issuer := i.Issuer;
  aAccess.Subject := i.Subject;
  aAccess.Audience := fResource;
  aAccess.ClientId := i.ClientId;
  aAccess.GrantId := '';
  aAccess.Jti := i.Jti;
  aAccess.IssuedAt := i.IssuedAt;
  aAccess.ExpiresAt := i.ExpiresAt;
  if fCache = nil then
    exit;
  entry.Token := aAccess;
  entry.ExpiresAt := now + fCacheSeconds;
  if entry.ExpiresAt > i.ExpiresAt then
    entry.ExpiresAt := i.ExpiresAt;
  if fCache.Count >= MCP_CACHE_MAX then
    fCache.DeleteAll; // simple and bounded: they are only asked again
  fCache.AddOrUpdate(hash, entry);
end;

function TOAuth2McpVerifier.VerifyToken(const aToken, aResource: RawUtf8;
  out aAuthCtx: TMcpAuthContext): TMcpTokenResult;
var
  access: TOAuth2AccessToken;
  ok: boolean;
begin
  Finalize(aAuthCtx);
  FillCharFast(aAuthCtx, SizeOf(aAuthCtx), 0);
  if aToken = '' then
  begin
    result := mtrMissing;
    exit;
  end;
  if aResource <> fResource then
  begin
    result := mtrWrongAudience;
    exit;
  end;
  result := mtrInvalid;
  if fResourceServer <> nil then
    ok := fResourceServer.Verify('Bearer ' + aToken, [], access) = oeNone
  else
    ok := Introspect(aToken, access);
  if not ok then
    exit;
  aAuthCtx.IsAuthenticated := true;
  aAuthCtx.UserID := access.Subject;
  aAuthCtx.Scopes := copy(access.Scopes);
  aAuthCtx.ExpiresUnix := access.ExpiresAt;
  aAuthCtx.Issuer := access.Issuer;
  if not Assigned(fOnVerified) or
     fOnVerified(access, aAuthCtx) then
    result := mtrValid
  else
  begin
    Finalize(aAuthCtx);
    FillCharFast(aAuthCtx, SizeOf(aAuthCtx), 0);
  end;
end;

procedure TOAuth2McpVerifier.Protect(aServer: TMcpServer;
  const aScopes: array of RawUtf8);
var
  me: IMcpTokenVerifier; // released here if any setter raises
begin
  me := self;
  aServer.AuthResource := fResource;
  aServer.AuthorizationServers := TRawUtf8DynArrayFrom([fIssuer]);
  aServer.ScopesSupported := TRawUtf8DynArrayFrom(aScopes);
  aServer.TokenVerifier := me;
end;


end.
