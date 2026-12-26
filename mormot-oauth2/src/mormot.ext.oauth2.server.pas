unit mormot.ext.oauth2.server;

// -----------------------------------------------------------------------------
// OAuth 2.1 authorization server, and resource server helpers - pure mORMot 2
// - authorization code flow with mandatory PKCE S256 (RFC 7636), refresh
// token rotation with reuse detection (RFC 9700), client authentication none,
// client_secret_basic or client_secret_post, RFC 7009 revocation, RFC 7662
// introspection, RFC 7591 dynamic client registration, RFC 8414 metadata,
// RFC 8707 resource indicators, RFC 9207 "iss" authorization response parameter
// - JWT access tokens signed by any mORMot TJwtAbstract (HS256 by default),
// verified on the resource side with the RFC 6750 / RFC 9728 challenge and
// the RFC 9728 protected resource metadata
// - transport agnostic (TOAuth2ServerRequest / TOAuth2ServerResponse), with a
// one-call glue for the OnRequest event of any mORMot 2 HTTP server
// - user authentication and consent are left to the application, through
// TOAuth2Server.OnAuthorize then ApproveAuthorization / DenyAuthorization
// -----------------------------------------------------------------------------

{$I mormot.defines.inc}

interface

uses
  sysutils,
  mormot.core.base,
  mormot.core.os,
  mormot.core.unicode,
  mormot.core.text,
  mormot.core.buffers,
  mormot.core.rtti,
  mormot.core.data,
  mormot.core.json,
  mormot.core.variants,
  mormot.core.log,
  mormot.crypt.jwt,
  mormot.net.http,
  mormot.ext.oauth2;


{ ************ Clients, authorizations, grants and their storage }

type
  /// raised on a configuration error of TOAuth2Server / TOAuth2ResourceServer
  EOAuth2Server = class(ESynException);

  /// how a client authenticates on the token and revocation endpoints
  TOAuth2AuthMethod = (
    oamNone,
    oamSecretBasic,
    oamSecretPost);

  /// the grant types a client may use on the token endpoint
  TOAuth2GrantType = (
    ogtAuthorizationCode,
    ogtRefreshToken,
    ogtClientCredentials);

  /// a set of grant types
  TOAuth2GrantTypes = set of TOAuth2GrantType;

const
  /// the RFC 7591 "token_endpoint_auth_method" text of each TOAuth2AuthMethod
  OAUTH2_AUTH_METHOD_TEXT: array[TOAuth2AuthMethod] of RawUtf8 = (
    'none',
    'client_secret_basic',
    'client_secret_post');

  /// the RFC 6749 "grant_type" text of each TOAuth2GrantType
  OAUTH2_GRANT_TYPE_TEXT: array[TOAuth2GrantType] of RawUtf8 = (
    'authorization_code',
    'refresh_token',
    'client_credentials');

  /// the private claim of an access token holding its grant identifier
  // - so that a revoked grant invalidates its access tokens at once
  OAUTH2_GRANT_CLAIM = 'gid';

  /// the RFC 9068 2.1 "typ" header of the JWT access tokens
  // - RFC 9068 4 / RFC 8725 3.11: TOAuth2ResourceServer and the introspection
  // endpoint refuse any other "typ" - compared case-insensitively, also as
  // 'application/at+jwt' - so that no other JWT signed with the same key, nor
  // a JWT without "typ", is ever taken for an access token
  OAUTH2_JWT_TYP = 'at+jwt';

type
  /// a client of the authorization server, as stored
  TOAuth2ClientInfo = record
    /// the public "client_id"
    ClientId: RawUtf8;
    /// OAuth2TokenHash() of the client secret, '' for a public client
    SecretHash: RawUtf8;
    /// how the client authenticates
    AuthMethod: TOAuth2AuthMethod;
    /// the grant types the client may use
    GrantTypes: TOAuth2GrantTypes;
    /// the registered redirect URIs, matched with OAuth2RedirectSame()
    RedirectUris: TRawUtf8DynArray;
    /// the scopes the client may obtain - nil for any supported scope
    Scopes: TRawUtf8DynArray;
    /// a human readable name, e.g. for a consent page
    Name: RawUtf8;
    /// true if the client was registered by RFC 7591 (anonymous) requests
    IsDynamic: boolean;
    /// when the client was registered
    CreatedAt: TUnixTime;
    /// when the client last obtained a code or a token, 0 if never
    UsedAt: TUnixTime;
    /// when its Client ID Metadata Document was last fetched, 0 for a client
    // registered by AddClient() or by RFC 7591
    DocumentFetchedAt: TUnixTime;
    /// until when its Client ID Metadata Document needs no new fetch
    DocumentExpiresAt: TUnixTime;
  end;
  /// a dynamic array of clients
  TOAuth2ClientInfoDynArray = array of TOAuth2ClientInfo;

  /// a validated authorization request, waiting for the application to
  // authenticate the user and collect its consent
  TOAuth2PendingAuthorization = record
    /// the opaque random handle of this request, for the application
    Id: RawUtf8;
    /// the issuer of the TOAuth2Server which received the request, the only
    // one to answer it when several servers share a store
    Issuer: RawUtf8;
    /// the client which asked
    // - the https URL of a Client ID Metadata Document, if ClientIsDocument:
    // show its OAuth2RedirectHost(ClientId) on the consent page, since it is
    // the only verified identity of this client
    ClientId: RawUtf8;
    /// true if ClientId is the URL of a Client ID Metadata Document
    ClientIsDocument: boolean;
    /// the client name, for the consent page
    // - chosen by the client itself (RFC 7591): HTML-escape it, and show the
    // OAuth2RedirectHost(RedirectUri) next to it, since another client may
    // register the very same name
    ClientName: RawUtf8;
    /// the validated redirect URI, where the code (or the error) will be sent
    RedirectUri: RawUtf8;
    /// the "state" of the client, echoed in the authorization response
    State: RawUtf8;
    /// the PKCE S256 code_challenge
    CodeChallenge: RawUtf8;
    /// the RFC 8707 resource, i.e. the audience of the future access tokens
    Resource: RawUtf8;
    /// the requested scopes, allowed for this client
    Scopes: TRawUtf8DynArray;
    /// after this time, the request is refused
    ExpiresAt: TUnixTime;
  end;
  /// a dynamic array of pending authorizations
  TOAuth2PendingAuthorizationDynArray = array of TOAuth2PendingAuthorization;

  /// an authorization code, as stored
  TOAuth2Code = record
    /// OAuth2TokenHash() of the code
    Hash: RawUtf8;
    /// the issuer of the TOAuth2Server which issued the code
    Issuer: RawUtf8;
    /// the client the code was issued to
    ClientId: RawUtf8;
    /// the redirect URI of the authorization request
    RedirectUri: RawUtf8;
    /// the PKCE S256 code_challenge of the authorization request
    CodeChallenge: RawUtf8;
    /// the RFC 8707 resource (access token audience)
    Resource: RawUtf8;
    /// the authenticated user, as given to ApproveAuthorization()
    Subject: RawUtf8;
    /// the granted scopes
    Scopes: TRawUtf8DynArray;
    /// the code is refused after this time - once used, the record is kept
    // until this time to detect a replay
    ExpiresAt: TUnixTime;
    /// the grant created by the exchange of this code, '' if unused
    GrantId: RawUtf8;
  end;
  /// a dynamic array of authorization codes
  TOAuth2CodeDynArray = array of TOAuth2Code;

  /// a grant: what a user (or a client itself) authorized, and the root of
  // its access and refresh tokens
  TOAuth2Grant = record
    /// the opaque random identifier, in the OAUTH2_GRANT_CLAIM of the tokens
    Id: RawUtf8;
    /// the issuer of the TOAuth2Server which created the grant, the only one
    // to refresh its tokens when several servers share a store
    Issuer: RawUtf8;
    /// the client which obtained the grant
    ClientId: RawUtf8;
    /// the user, or the client_id for client_credentials
    Subject: RawUtf8;
    /// the audience of the access tokens
    Resource: RawUtf8;
    /// the granted scopes
    Scopes: TRawUtf8DynArray;
    /// when the grant was created
    CreatedAt: TUnixTime;
    /// when its last token expires: the grant may be purged after this time
    ExpiresAt: TUnixTime;
    /// true once revoked: its tokens are refused
    Revoked: boolean;
  end;
  /// a dynamic array of grants
  TOAuth2GrantDynArray = array of TOAuth2Grant;

  /// a refresh token, as stored - each use rotates it
  TOAuth2RefreshToken = record
    /// OAuth2TokenHash() of the token
    Hash: RawUtf8;
    /// the grant of the token
    GrantId: RawUtf8;
    /// 1 for the first token of the grant, then incremented at each rotation
    Generation: integer;
    /// the token is refused after this time
    ExpiresAt: TUnixTime;
    /// when the token was rotated, 0 if still unused
    UsedAt: TUnixTime;
  end;
  /// a dynamic array of refresh tokens
  TOAuth2RefreshTokenDynArray = array of TOAuth2RefreshToken;

  /// the storage of TOAuth2Server
  // - every method shall be thread-safe; Consume*() and TakePending() shall be
  // atomic, since they enforce the single use of codes and refresh tokens
  // - only hashes of codes, refresh tokens and secrets are ever stored
  // - its GUID changes with its methods: a store compiled against another
  // version is never mistaken for this one
  IOAuth2Store = interface
    ['{8C1B6E0D-52A7-4F39-9D64-3E7A0F2B91C8}']
    /// add a new client - false if its ClientId already exists
    function AddClient(const Client: TOAuth2ClientInfo): boolean;
    /// add the client of a Client ID Metadata Document, or replace its content
    // - a stored client keeps its CreatedAt and UsedAt
    // - false, changing nothing, if ClientId is the one of a client without
    // document, i.e. with DocumentFetchedAt = 0: it is never overwritten
    function SaveDocument(const Client: TOAuth2ClientInfo): boolean;
    /// retrieve a client from its ClientId
    function GetClient(const ClientId: RawUtf8;
      out Client: TOAuth2ClientInfo): boolean;
    /// delete a client - false if unknown
    // - also deletes its pending authorizations and its unused codes, even if
    // the client is unknown: none of them is ever served to a client
    // registered again with the same ClientId
    // - its grants stay, and the used codes which detect their replay:
    // TOAuth2Server.DeleteClient() also revokes the grants
    function DeleteClient(const ClientId: RawUtf8): boolean;
    /// the Id of the grants of a client which are not revoked, expired or not
    // - as used by TOAuth2Server.DeleteClient()
    function ClientGrants(const ClientId: RawUtf8): TRawUtf8DynArray;
    /// the grants of a user which are not revoked, expired or not
    // - as used by TOAuth2Server.SubjectGrants()
    function SubjectGrants(const Subject: RawUtf8): TOAuth2GrantDynArray;
    /// set the UsedAt time of a client
    procedure TouchClient(const ClientId: RawUtf8; Now: TUnixTime);
    /// add a new pending authorization
    function AddPending(const Pending: TOAuth2PendingAuthorization): boolean;
    /// retrieve a pending authorization, leaving it in the store
    function GetPending(const Id: RawUtf8;
      out Pending: TOAuth2PendingAuthorization): boolean;
    /// retrieve and delete a pending authorization, atomically
    function TakePending(const Id: RawUtf8;
      out Pending: TOAuth2PendingAuthorization): boolean;
    /// add a new authorization code
    function AddCode(const Code: TOAuth2Code): boolean;
    /// retrieve an authorization code from its hash
    function GetCode(const Hash: RawUtf8; out Code: TOAuth2Code): boolean;
    /// mark a code as used by GrantId, keeping it until KeepUntil - false if
    // unknown or already used (atomic)
    // - on false, UsedBy is the GrantId the code is bound to, whether it was
    // used before or by a concurrent call which won, even in another process -
    // '' if unknown or not used, so that the caller revokes that grant (RFC
    // 6749 4.1.2): a replay which loses a race is a replay all the same
    // - Purge() keeps a used code beyond KeepUntil while its grant is not
    // expired, to detect its replay as long as the grant lives
    // - GrantId = '' is refused: it marks an unused code
    function ConsumeCode(const Hash, GrantId: RawUtf8; KeepUntil: TUnixTime;
      out UsedBy: RawUtf8): boolean;
    /// add a new grant
    function AddGrant(const Grant: TOAuth2Grant): boolean;
    /// retrieve a grant from its identifier
    function GetGrant(const Id: RawUtf8; out Grant: TOAuth2Grant): boolean;
    /// set the ExpiresAt time of a grant, if later than the current one
    function ExtendGrant(const Id: RawUtf8; ExpiresAt: TUnixTime): boolean;
    /// revoke a grant - false if unknown or already revoked
    function RevokeGrant(const Id: RawUtf8): boolean;
    /// add a new refresh token
    function AddRefreshToken(const Token: TOAuth2RefreshToken): boolean;
    /// retrieve a refresh token from its hash
    function GetRefreshToken(const Hash: RawUtf8;
      out Token: TOAuth2RefreshToken): boolean;
    /// set the UsedAt time of an unused refresh token and store its
    // Successor, in a single atomic step - false if unknown or already used
    // - a concurrent reader never sees the token used without its successor,
    // so LatestGeneration() is always the generation following a used token
    function RotateRefreshToken(const Hash: RawUtf8; Now: TUnixTime;
      const Successor: TOAuth2RefreshToken): boolean;
    /// the highest Generation of the refresh tokens of a grant, 0 if none
    function LatestGeneration(const GrantId: RawUtf8): integer;
    /// delete the pending authorizations, codes, refresh tokens and grants
    // whose ExpiresAt is reached - but a used code is kept while its grant is
    // not expired (its ExpiresAt may be extended by refreshes), and - if IdleClientsBefore > 0 - the dynamic
    // clients unused since IdleClientsBefore and without any live grant
    procedure Purge(Now, IdleClientsBefore: TUnixTime);
  end;

  /// thread-safe in-memory IOAuth2Store, for tests, demos and single
  // instance servers which accept to lose their grants on restart
  TOAuth2MemoryStore = class(TInterfacedObject, IOAuth2Store)
  protected
    fSafe: TOSLightLock;
    fClient: TOAuth2ClientInfoDynArray;
    fPending: TOAuth2PendingAuthorizationDynArray;
    fCode: TOAuth2CodeDynArray;
    fGrant: TOAuth2GrantDynArray;
    fToken: TOAuth2RefreshTokenDynArray;
    fClientCount, fPendingCount, fCodeCount, fGrantCount, fTokenCount: integer;
    fClients, fPendings, fCodes, fGrants, fTokens: TDynArrayHashed;
    function HasLiveGrant(const ClientId: RawUtf8; Now: TUnixTime): boolean;
    procedure PurgeCodes(Now: TUnixTime);
  public
    /// initialize the empty store
    constructor Create; virtual;
    /// finalize the store
    destructor Destroy; override;
    /// IOAuth2Store methods
    function AddClient(const Client: TOAuth2ClientInfo): boolean;
    function SaveDocument(const Client: TOAuth2ClientInfo): boolean;
    function GetClient(const ClientId: RawUtf8;
      out Client: TOAuth2ClientInfo): boolean;
    function DeleteClient(const ClientId: RawUtf8): boolean;
    function ClientGrants(const ClientId: RawUtf8): TRawUtf8DynArray;
    function SubjectGrants(const Subject: RawUtf8): TOAuth2GrantDynArray;
    procedure TouchClient(const ClientId: RawUtf8; Now: TUnixTime);
    function AddPending(const Pending: TOAuth2PendingAuthorization): boolean;
    function GetPending(const Id: RawUtf8;
      out Pending: TOAuth2PendingAuthorization): boolean;
    function TakePending(const Id: RawUtf8;
      out Pending: TOAuth2PendingAuthorization): boolean;
    function AddCode(const Code: TOAuth2Code): boolean;
    function GetCode(const Hash: RawUtf8; out Code: TOAuth2Code): boolean;
    function ConsumeCode(const Hash, GrantId: RawUtf8; KeepUntil: TUnixTime;
      out UsedBy: RawUtf8): boolean;
    function AddGrant(const Grant: TOAuth2Grant): boolean;
    function GetGrant(const Id: RawUtf8; out Grant: TOAuth2Grant): boolean;
    function ExtendGrant(const Id: RawUtf8; ExpiresAt: TUnixTime): boolean;
    function RevokeGrant(const Id: RawUtf8): boolean;
    function AddRefreshToken(const Token: TOAuth2RefreshToken): boolean;
    function GetRefreshToken(const Hash: RawUtf8;
      out Token: TOAuth2RefreshToken): boolean;
    function RotateRefreshToken(const Hash: RawUtf8; Now: TUnixTime;
      const Successor: TOAuth2RefreshToken): boolean;
    function LatestGeneration(const GrantId: RawUtf8): integer;
    procedure Purge(Now, IdleClientsBefore: TUnixTime);
  end;


{ ************ Transport-agnostic requests and responses }

type
  /// an HTTP request, as processed by TOAuth2Server
  TOAuth2ServerRequest = record
    /// 'GET', 'POST'...
    Method: RawUtf8;
    /// the URI path, without its query, e.g. '/oauth/token'
    Path: RawUtf8;
    /// the URI query, without its leading '?'
    Query: RawUtf8;
    /// the request headers, as CRLF separated 'Name: value' lines
    Headers: RawUtf8;
    /// the Content-Type of the body
    ContentType: RawUtf8;
    /// the request body
    Body: RawUtf8;
    /// the remote IP of the caller, if known
    RemoteIP: RawUtf8;
  end;

  /// an HTTP response, as returned by TOAuth2Server
  TOAuth2ServerResponse = record
    /// the HTTP status, e.g. 200, 302 or 400
    Status: integer;
    /// the Content-Type of the body, '' if none
    ContentType: RawUtf8;
    /// the response body
    Body: RawUtf8;
    /// the extra response headers, as CRLF separated 'Name: value' lines,
    // e.g. 'Location: ...' or 'Cache-Control: no-store'
    Headers: RawUtf8;
  end;

/// fill a TOAuth2ServerRequest from a method and an URL with its query
function OAuth2ServerRequest(const Method, Url: RawUtf8;
  const Body: RawUtf8 = ''; const ContentType: RawUtf8 = '';
  const Headers: RawUtf8 = ''): TOAuth2ServerRequest;

/// fill a TOAuth2ServerRequest from a mORMot HTTP server request context
function OAuth2RequestFromContext(
  Ctxt: THttpServerRequestAbstract): TOAuth2ServerRequest;

/// write a TOAuth2ServerResponse into a mORMot HTTP server request context
// - returns the HTTP status, to be returned by the OnRequest event
function OAuth2ResponseToContext(const Response: TOAuth2ServerResponse;
  Ctxt: THttpServerRequestAbstract): cardinal;

/// set a 302 redirection to Url, not stored by any cache
// - raise EOAuth2Server if Url contains a CR or LF character
procedure OAuth2Redirect(out Response: TOAuth2ServerResponse;
  const Url: RawUtf8);

/// set a JSON response, not stored by any cache
procedure OAuth2JsonResponse(out Response: TOAuth2ServerResponse;
  Status: integer; const Json: RawUtf8; const ExtraHeaders: RawUtf8 = '');


{ ************ Resource server: bearer verification and RFC 9728 metadata }

type
  /// an injectable clock, returning the current Unix time in seconds (UTC)
  TOnOAuth2Clock = function: TUnixTime of object;

  /// event checking if a grant is active (not revoked, not expired)
  TOnOAuth2GrantActive = function(const GrantId: RawUtf8): boolean of object;

  /// the content of a verified access token
  TOAuth2AccessToken = record
    /// the "iss" claim
    Issuer: RawUtf8;
    /// the "sub" claim: the user, or the client_id for client_credentials
    Subject: RawUtf8;
    /// the "aud" claim: the resource
    Audience: RawUtf8;
    /// the "client_id" claim
    ClientId: RawUtf8;
    /// the OAUTH2_GRANT_CLAIM claim
    GrantId: RawUtf8;
    /// the "jti" claim
    Jti: RawUtf8;
    /// the "scope" claim, split
    Scopes: TRawUtf8DynArray;
    /// the "iat" claim
    IssuedAt: TUnixTime;
    /// the "exp" claim
    ExpiresAt: TUnixTime;
  end;

  /// an entry of the TOAuth2ResourceServer grant cache
  TOAuth2GrantCacheEntry = record
    /// the grant identifier - the hash key
    GrantId: RawUtf8;
    /// when this entry is no longer trusted
    ExpiresAt: TUnixTime;
    /// the cached OnGrantActive answer
    Active: boolean;
  end;
  /// the entries of the TOAuth2ResourceServer grant cache
  TOAuth2GrantCacheEntryDynArray = array of TOAuth2GrantCacheEntry;

  /// a protected resource (RFC 6750 / RFC 9728) verifying the JWT access
  // tokens of a TOAuth2Server, e.g. for an MCP server
  // - thread-safe
  TOAuth2ResourceServer = class
  protected
    fJwt: TJwtAbstract;
    fOwnJwt: boolean;
    fIssuer, fResource, fMetadataPath, fMetadataUrl, fMetadata: RawUtf8;
    fScopesSupported: TRawUtf8DynArray;
    fClock: TOnOAuth2Clock;
    fOnGrantActive: TOnOAuth2GrantActive;
    fCacheSeconds: integer;
    fCacheSafe: TLightLock;
    fCache: TOAuth2GrantCacheEntryDynArray;
    fCacheCount: integer;
    fCacheHash: TDynArrayHashed;
    fCachePurge: TUnixTime;
    function GetNow: TUnixTime;
    function IsGrantActive(const GrantId: RawUtf8): boolean;
    procedure CacheGrant(const GrantId: RawUtf8; Active: boolean;
      Now: TUnixTime);
  public
    /// initialize the resource server
    // - aIssuer is the authorization server issuer, aResource the RFC 8707
    // resource identifier of this server (the "aud" of its tokens), e.g.
    // 'https://api.example.com/mcp' - without query nor fragment
    // - aJwt verifies the tokens (same algorithm and key as the authorization
    // server), owned if aOwnJwt is true
    // - aGrantCacheSeconds is how long the OnGrantActive answer of a grant is
    // cached (0 = no cache)
    constructor Create(const aIssuer, aResource: RawUtf8; aJwt: TJwtAbstract;
      const aScopesSupported: array of RawUtf8; aOwnJwt: boolean = false;
      aGrantCacheSeconds: integer = 10); reintroduce;
    /// finalize the instance
    destructor Destroy; override;
    /// verify an 'Authorization: Bearer ...' header value
    // - returns oeNone and fills aToken if the token is correctly signed with
    // the OAUTH2_JWT_TYP "typ" header, not expired, issued by the expected
    // issuer for this resource, of an active
    // grant (if OnGrantActive is set) and with all aRequiredScopes
    // - returns oeInvalidRequest if there is no bearer token, oeInvalidToken
    // or oeInsufficientScope
    function Verify(const aAuthorization: RawUtf8;
      const aRequiredScopes: array of RawUtf8;
      out aToken: TOAuth2AccessToken): TOAuth2Error;
    /// the RFC 6750 / RFC 9728 WWW-Authenticate value of a Verify() error,
    // e.g. 'Bearer resource_metadata="...", error="invalid_token", ...'
    function WwwAuthenticate(aError: TOAuth2Error;
      const aRequiredScopes: array of RawUtf8): RawUtf8;
    /// verify the bearer token of an HTTP request
    // - returns HTTP_SUCCESS and fills aToken if valid; else sets the 401/403
    // response with its WWW-Authenticate header into Ctxt and returns it
    function VerifyRequest(Ctxt: THttpServerRequestAbstract;
      const aRequiredScopes: array of RawUtf8;
      out aToken: TOAuth2AccessToken): cardinal;
    /// glue for an OnRequest event: serves the RFC 9728 metadata on GET
    // MetadataPath - returns HTTP_NOTFOUND for any other URI
    function Request(Ctxt: THttpServerRequestAbstract): cardinal;
    /// to be called when a grant is revoked: its tokens are refused at once
    // - may be assigned to TOAuth2Server.OnGrantRevoked
    procedure GrantRevoked(const aGrantId: RawUtf8);
    /// the RFC 9728 protected resource metadata, as JSON
    property Metadata: RawUtf8
      read fMetadata;
    /// the path of the metadata, e.g. '/.well-known/oauth-protected-resource/mcp'
    property MetadataPath: RawUtf8
      read fMetadataPath;
    /// the URL of the metadata, as published in WWW-Authenticate
    property MetadataUrl: RawUtf8
      read fMetadataUrl;
    /// the resource identifier
    property Resource: RawUtf8
      read fResource;
    /// the expected issuer of the tokens
    property Issuer: RawUtf8
      read fIssuer;
    /// the current time - UnixTimeUtc if not assigned
    property Clock: TOnOAuth2Clock
      read fClock write fClock;
    /// check that the grant of a token is still active - nil for none
    // - e.g. TOAuth2Server.GrantActive when in the same process
    property OnGrantActive: TOnOAuth2GrantActive
      read fOnGrantActive write fOnGrantActive;
  end;


{ ************ OAuth 2.1 authorization server }

type
  /// the settings of TOAuth2Server - see OAuth2ServerSettings() for defaults
  TOAuth2ServerSettings = record
    /// the public URL of the server, e.g. 'https://auth.example.com' - the
    // "iss" of its tokens and authorization responses
    // - https, or http on a loopback host (for tests and demos)
    Issuer: RawUtf8;
    /// the path of the endpoints, below the path of Issuer - default '/oauth'
    // for '/oauth/authorize', '/oauth/token', '/oauth/revoke', '/oauth/register'
    BasePath: RawUtf8;
    /// the RFC 8707 resources (access token audiences) served by this server
    // - a "resource" parameter must be one of them; when absent, Resources[0]
    // is the audience (or Issuer if Resources is nil)
    // - https (or http loopback) URLs without query nor fragment: resource
    // identifiers with a query (allowed by RFC 9728 2) are not supported
    Resources: TRawUtf8DynArray;
    /// the scopes this server knows, published in its metadata
    // - nil to accept any syntactically valid scope
    ScopesSupported: TRawUtf8DynArray;
    /// the scopes of a request without any "scope" parameter (restricted to
    // the scopes the client may obtain)
    DefaultScopes: TRawUtf8DynArray;
    /// lifetime of the access tokens - default 3600 (1 hour)
    AccessTokenSeconds: integer;
    /// lifetime of each refresh token - default 2592000 (30 days), renewed at
    // each rotation
    RefreshTokenSeconds: integer;
    /// lifetime of the authorization codes - default 60
    CodeSeconds: integer;
    /// time given to the user to log in and consent - default 600
    PendingSeconds: integer;
    /// a rotated refresh token presented again within these seconds, while
    // its successor was not used yet, is refused without revoking the grant
    // (two parallel refreshes of the same client) - default 0 (strict)
    RefreshReuseGraceSeconds: integer;
    /// enable the RFC 7591 dynamic client registration endpoint
    DynamicRegistration: boolean;
    /// the redirect URIs a dynamic client may register, as accepted by
    // OAuth2RedirectAllowed() - exact URIs, loopback URIs without port (any
    // port) or 'https://host/path/*' prefixes
    RedirectAllowlist: TRawUtf8DynArray;
    /// dynamic clients unused for this time, and without live grant, are
    // purged - default 2592000 (30 days), 0 to keep them
    DynamicClientIdleSeconds: integer;
    /// accept the client_credentials grant, for confidential clients
    // registered for it by AddClient() - default false
    ClientCredentials: boolean;
    /// the client_id of the confidential clients allowed to call the RFC 7662
    // introspection endpoint, e.g. resource servers running in another process
    // - nil (default) disables the endpoint, which is then absent from the
    // metadata and answers 404
    IntrospectionClients: TRawUtf8DynArray;
    /// how long the stored copy of a Client ID Metadata Document is still used
    // for new authorizations while its URL can't be fetched, since its last
    // fetch - default 604800 (7 days)
    // - the existing grants of the client don't depend on it
    ClientDocumentStaleSeconds: integer;
  end;

  /// the outcome of IOAuth2ClientResolver.Resolve
  // - ocdValid: the document was fetched and is valid
  // - ocdUnavailable: it can't be fetched now (network, HTTP status, limits):
  // the stored copy, if any, is still used for a while
  // - ocdInvalid: it was fetched, but does not describe a supported client
  // - ocdMismatch: it is the document of another client_id: the grants of this
  // client, if any, are revoked
  TOAuth2ClientDocumentResult = (
    ocdValid,
    ocdUnavailable,
    ocdInvalid,
    ocdMismatch);

  /// resolves a client_id which is the https URL of its own metadata
  // - i.e. OAuth Client ID Metadata Documents, as used by MCP clients
  // - implemented by TOAuth2ClientDocuments of mormot.ext.oauth2.clients
  IOAuth2ClientResolver = interface
    ['{B7E0F5C3-2D18-4A6E-8F41-6C95D3A07E12}']
    /// fetch and validate the document at the ClientId URL
    // - only called by the authorization endpoint, when there is no fresh copy
    // in the store: the token, revocation and introspection endpoints never
    // fetch anything
    // - the caller is not authenticated: RemoteIP is there to limit the fetches
    // - on ocdValid, fills Client.Name, RedirectUris and GrantTypes: the other
    // fields are set by the server - and CacheSeconds, how long this copy is
    // used without a new fetch
    // - Reason is for the logs: it may tell about the network of the server
    function Resolve(const ClientId, RemoteIP: RawUtf8;
      out Client: TOAuth2ClientInfo; out CacheSeconds: integer;
      out Reason: RawUtf8): TOAuth2ClientDocumentResult;
  end;

  TOAuth2Server = class;

  /// event of TOAuth2Server.OnAuthorize, called with a validated authorization
  // request: the application authenticates the user and collects its consent
  // - typically, Response is a page of the application (or a redirection to
  // it, e.g. with OAuth2Redirect(Response, '/login?id=' + Pending.Id)),
  // which later calls Sender.ApproveAuthorization(Pending.Id, ...) or
  // Sender.DenyAuthorization(Pending.Id) and redirects the browser to the
  // returned URL; an already known user may also be approved at once
  // - Request is the original HTTP request, e.g. to read a session cookie
  // - leaving Response.Status = 0 answers an error to the client
  // - called from the thread of each request, i.e. from several at once: any
  // state shared by the application needs its own lock
  TOnOAuth2Authorize = procedure(Sender: TOAuth2Server;
    const Pending: TOAuth2PendingAuthorization;
    const Request: TOAuth2ServerRequest;
    var Response: TOAuth2ServerResponse) of object;

  /// event notified when a grant is revoked
  TOnOAuth2GrantRevoked = procedure(const GrantId: RawUtf8) of object;

  /// event of TOAuth2Server.OnIntrospectAudience: may the introspection client
  // CallerId see the tokens whose audience (RFC 8707 resource) is Audience?
  TOnOAuth2IntrospectAudience = function(const CallerId,
    Audience: RawUtf8): boolean of object;

  /// OAuth 2.1 authorization server
  // - endpoints: RFC 8414 metadata, authorize (code flow with PKCE S256 only),
  // token (authorization_code, refresh_token, optional client_credentials),
  // RFC 7009 revoke, optional RFC 7662 introspect and optional RFC 7591
  // register
  // - transport agnostic: Process() takes a TOAuth2ServerRequest, Request()
  // is the glue for any mORMot 2 HTTP server
  // - thread-safe: its settings are read-only once created, the store is
  // thread-safe and TJwtAbstract.Compute/Verify are thread-safe
  // - several servers with their own Issuer may share a store: they share its
  // clients, but each one only accepts the pending authorizations, codes and
  // refresh tokens it created itself
  TOAuth2Server = class
  protected
    fSettings: TOAuth2ServerSettings;
    fStore: IOAuth2Store;
    fJwt: TJwtAbstract;
    fJwtHeader: RawUtf8;
    fClock: TOnOAuth2Clock;
    fOnAuthorize: TOnOAuth2Authorize;
    fOnGrantRevoked: TOnOAuth2GrantRevoked;
    fOnIntrospectAudience: TOnOAuth2IntrospectAudience;
    fClientResolver: IOAuth2ClientResolver;
    fLog: TSynLogClass;
    fIssuer: RawUtf8;
    fAuthorizePath, fTokenPath, fRevokePath, fRegisterPath,
      fIntrospectPath: RawUtf8;
    fMetadataPaths: TRawUtf8DynArray;
    fMetadata: RawUtf8;
    fNextPurge: TUnixTime;
    fPurgeSafe: TLightLock;
    function GetNow: TUnixTime;
    function GetSettings: TOAuth2ServerSettings;
    procedure ComputeMetadata;
    procedure SetClientResolver(const Value: IOAuth2ClientResolver);
    function ResolveClient(const ClientId, RemoteIP: RawUtf8;
      out Client: TOAuth2ClientInfo; out Error: TOAuth2Error;
      out Description: RawUtf8): boolean;
    function ResponseUrl(const RedirectUri, State: RawUtf8;
      const Params: array of RawUtf8): RawUtf8;
    function ErrorUrl(const RedirectUri, State: RawUtf8;
      Error: TOAuth2Error; const Description: RawUtf8): RawUtf8;
    function RedirectRegistered(const Client: TOAuth2ClientInfo;
      const Uri: RawUtf8): boolean;
    function ResolveResource(const Resource: RawUtf8;
      out Audience: RawUtf8): boolean;
    function ResolveScopes(const Client: TOAuth2ClientInfo;
      const Scope: RawUtf8; out Scopes: TRawUtf8DynArray): boolean;
    function AuthenticateClient(const Request: TOAuth2ServerRequest;
      const ClientId, ClientSecret: RawUtf8; out Client: TOAuth2ClientInfo;
      out Basic: boolean): boolean;
    function NewGrant(const Client: TOAuth2ClientInfo; const Subject,
      Resource: RawUtf8; const Scopes: TRawUtf8DynArray; Now,
      ExpiresAt: TUnixTime): TOAuth2Grant;
    function NewRefreshToken(const GrantId: RawUtf8; Generation: integer;
      Now: TUnixTime; out Stored: TOAuth2RefreshToken): RawUtf8; overload;
    function NewRefreshToken(const GrantId: RawUtf8; Generation: integer;
      Now: TUnixTime): RawUtf8; overload;
    function NewAccessToken(const Grant: TOAuth2Grant;
      const Scopes: TRawUtf8DynArray; Now: TUnixTime): RawUtf8;
    function TokenFromCode(const Client: TOAuth2ClientInfo;
      const Code, RedirectUri, Verifier, Resource: RawUtf8;
      out Token: TOAuth2TokenResponse; out Description: RawUtf8): TOAuth2Error;
    function TokenFromRefresh(const Client: TOAuth2ClientInfo;
      const Refresh, Scope, Resource: RawUtf8;
      out Token: TOAuth2TokenResponse; out Description: RawUtf8): TOAuth2Error;
    function TokenFromClient(const Client: TOAuth2ClientInfo;
      const Scope, Resource: RawUtf8;
      out Token: TOAuth2TokenResponse; out Description: RawUtf8): TOAuth2Error;
    function IntrospectAllowed(const CallerId, Audience: RawUtf8): boolean;
    function IntrospectAccess(const CallerId, Token: RawUtf8;
      Now: TUnixTime): RawUtf8;
    function IntrospectRefresh(const CallerId, Token: RawUtf8;
      Now: TUnixTime): RawUtf8;
  public
    /// initialize the server
    // - aJwt signs the access tokens and is owned by the server: create it
    // with no claim, e.g. OAuth2JwtHS256() - the server sets "iss", "sub",
    // "aud", "exp", "iat" and "jti" itself, following its Clock, and signs
    // them with the RFC 9068 OAUTH2_JWT_TYP header
    // - aStore is a TOAuth2MemoryStore if nil
    // - raise EOAuth2Server on invalid settings
    constructor Create(const aSettings: TOAuth2ServerSettings;
      aJwt: TJwtAbstract; const aStore: IOAuth2Store = nil); reintroduce;
    /// finalize the server, and its TJwtAbstract
    destructor Destroy; override;
    /// register a static client
    // - aSecret is required for oamSecretBasic/oamSecretPost, and must be ''
    // for oamNone (public client): only its hash is stored
    // - aRedirectUris are required for ogtAuthorizationCode: https, or http
    // on a loopback host - a loopback URI without port accepts any port
    // - aScopes are the scopes the client may obtain ([] for any)
    // - raise EOAuth2Server on invalid parameters or a duplicated aClientId
    procedure AddClient(const aClientId, aSecret: RawUtf8;
      aAuthMethod: TOAuth2AuthMethod; aGrantTypes: TOAuth2GrantTypes;
      const aRedirectUris, aScopes: array of RawUtf8;
      const aName: RawUtf8 = '');
    /// delete a client, static or dynamic, and revoke all its grants
    // - OnGrantRevoked is called for each grant: its access tokens are refused
    // at once, and its refresh tokens and codes give nothing more
    // - returns false if aClientId was unknown - its grants, if any, are
    // revoked all the same
    function DeleteClient(const aClientId: RawUtf8): boolean;
    /// process an HTTP request of one of the endpoints of this server
    // - returns false, leaving aResponse void, if aRequest.Path is not one of
    // the paths of this server, so that the caller may process it
    function Process(const aRequest: TOAuth2ServerRequest;
      out aResponse: TOAuth2ServerResponse): boolean;
    /// glue for the OnRequest event of any mORMot 2 HTTP server
    // - returns HTTP_NOTFOUND, without touching Ctxt, if the URI is not one of
    // this server: chain your own routes after this call, e.g.
    // ! result := fOAuth2.Request(Ctxt);
    // ! if result <> HTTP_NOTFOUND then
    // !   exit;
    function Request(Ctxt: THttpServerRequestAbstract): cardinal;
    /// the RFC 8414 metadata endpoint (GET)
    procedure MetadataEndpoint(const aRequest: TOAuth2ServerRequest;
      out aResponse: TOAuth2ServerResponse);
    /// the authorization endpoint (GET or POST): validates the request, then
    // calls OnAuthorize with a new pending authorization
    procedure AuthorizeEndpoint(const aRequest: TOAuth2ServerRequest;
      out aResponse: TOAuth2ServerResponse);
    /// the token endpoint (POST)
    procedure TokenEndpoint(const aRequest: TOAuth2ServerRequest;
      out aResponse: TOAuth2ServerResponse);
    /// the RFC 7009 revocation endpoint (POST)
    // - a refresh token or an access token revokes its whole grant
    procedure RevokeEndpoint(const aRequest: TOAuth2ServerRequest;
      out aResponse: TOAuth2ServerResponse);
    /// the RFC 7662 introspection endpoint (POST), if Settings.
    // IntrospectionClients is set
    // - the caller authenticates as on the token endpoint, and must be a
    // confidential client listed in Settings.IntrospectionClients
    // - an active access token answers "token_type":"Bearer", an active
    // refresh token has no "token_type"; any other token answers
    // {"active":false} only, whatever the reason
    // - RFC 7662 4: a token for a resource the caller may not see, as
    // decided by OnIntrospectAudience, is answered as inactive
    procedure IntrospectEndpoint(const aRequest: TOAuth2ServerRequest;
      out aResponse: TOAuth2ServerResponse);
    /// the RFC 7591 dynamic client registration endpoint (POST)
    procedure RegisterEndpoint(const aRequest: TOAuth2ServerRequest;
      out aResponse: TOAuth2ServerResponse);
    /// retrieve a pending authorization, e.g. to render a consent page
    // - false if unknown or expired
    function GetPendingAuthorization(const aId: RawUtf8;
      out aPending: TOAuth2PendingAuthorization): boolean;
    /// the user aSubject consented to aScope (space-delimited) for the pending
    // authorization aId: returns the URL to redirect the browser to, with the
    // code, the state and the RFC 9207 "iss"
    // - aScope must be a subset of the requested scopes, and not void if some
    // scopes were requested
    // - returns '' if aId is unknown, expired or already answered, if
    // aSubject is void or longer than 512 bytes, or if aScope is invalid (then
    // aId stays pending)
    function ApproveAuthorization(const aId, aSubject,
      aScope: RawUtf8): RawUtf8;
    /// the user refused, or could not log in: returns the URL to redirect the
    // browser to, with error=access_denied, the state and "iss"
    // - returns '' if aId is unknown, expired or already answered
    function DenyAuthorization(const aId: RawUtf8;
      const aDescription: RawUtf8 = ''): RawUtf8;
    /// true if the grant is known, not revoked and not expired
    // - may be assigned to TOAuth2ResourceServer.OnGrantActive
    function GrantActive(const aGrantId: RawUtf8): boolean;
    /// revoke a grant and therefore all its tokens, e.g. when a user
    // disconnects an application - false if unknown or already revoked
    function RevokeGrant(const aGrantId: RawUtf8): boolean;
    /// the live grants of a user, e.g. for a page of its connected applications
    // - i.e. neither revoked nor expired, of all the servers sharing the store:
    // see TOAuth2Grant.Issuer - Store.GetClient() gives the name of each client
    function SubjectGrants(const aSubject: RawUtf8): TOAuth2GrantDynArray;
    /// revoke a grant of a user, e.g. from a page of its connected applications
    // - false, revoking nothing, if the grant is not one of aSubject: aGrantId
    // may safely come from the browser
    function RevokeSubjectGrant(const aSubject, aGrantId: RawUtf8): boolean;
    /// delete the expired entries of the store
    // - also called by Process() at most once a minute
    procedure Purge;
    /// a new resource server verifying the access tokens of this server for
    // aResource (one of Settings.Resources)
    // - its OnGrantActive is GrantActive: assign its GrantRevoked method to
    // OnGrantRevoked for an immediate revocation
    // - the returned instance shares the TJwtAbstract of this server: free it
    // before this server
    function NewResourceServer(const aResource: RawUtf8;
      const aScopesSupported: array of RawUtf8): TOAuth2ResourceServer;
    /// the RFC 8414 metadata, as JSON
    property Metadata: RawUtf8
      read fMetadata;
    /// a copy of the settings, as normalized by the constructor
    property Settings: TOAuth2ServerSettings
      read GetSettings;
    /// the storage of this server
    property Store: IOAuth2Store
      read fStore;
    /// the TJwtAbstract signing the access tokens
    property Jwt: TJwtAbstract
      read fJwt;
    /// the issuer, without trailing '/'
    property Issuer: RawUtf8
      read fIssuer;
    /// the request paths of the endpoints
    property AuthorizePath: RawUtf8
      read fAuthorizePath;
    property TokenPath: RawUtf8
      read fTokenPath;
    property RevokePath: RawUtf8
      read fRevokePath;
    property RegisterPath: RawUtf8
      read fRegisterPath;
    property IntrospectPath: RawUtf8
      read fIntrospectPath;
    /// the paths of the RFC 8414 metadata document
    property MetadataPaths: TRawUtf8DynArray
      read fMetadataPaths;
    /// the current time - UnixTimeUtc if not assigned
    // - note that TJwtAbstract.Verify still checks "exp" and "iat" against
    // the system clock, in addition to this clock
    property Clock: TOnOAuth2Clock
      read fClock write fClock;
    /// called by the authorization endpoint for each valid request
    property OnAuthorize: TOnOAuth2Authorize
      read fOnAuthorize write fOnAuthorize;
    /// called once a grant is revoked (replay, reuse, revocation endpoint,
    // RevokeGrant or DeleteClient), e.g. TOAuth2ResourceServer.GrantRevoked
    property OnGrantRevoked: TOnOAuth2GrantRevoked
      read fOnGrantRevoked write fOnGrantRevoked;
    /// decide which audiences each client of Settings.IntrospectionClients
    // may introspect, e.g. only the resource served by that client
    // - nil (default) lets every introspection client see the tokens of all
    // Settings.Resources: assign it as soon as these clients serve different
    // resources (RFC 7662 4)
    property OnIntrospectAudience: TOnOAuth2IntrospectAudience
      read fOnIntrospectAudience write fOnIntrospectAudience;
    /// accept a client_id which is the https URL of its own metadata, e.g. with
    // a TOAuth2ClientDocuments of mormot.ext.oauth2.clients
    // - nil (default) refuses such clients, unless registered by AddClient()
    // - published as "client_id_metadata_document_supported" in the metadata:
    // to be set before the first request
    // - if Settings.RedirectAllowlist is not nil, the redirect URIs of these
    // clients must be in it, as for a dynamic registration
    property ClientResolver: IOAuth2ClientResolver
      read fClientResolver write SetClientResolver;
    /// the log class - TSynLog by default
    property Log: TSynLogClass
      read fLog write fLog;
  end;

/// TOAuth2ServerSettings with the default lifetimes and BasePath
function OAuth2ServerSettings(const Issuer: RawUtf8): TOAuth2ServerSettings;

/// a new HS256 TJwtAbstract with no claim, as expected by TOAuth2Server
// - Secret is used as HMAC key, and should have at least 256 bits of entropy;
// '' uses a random key, i.e. tokens which do not survive a restart
function OAuth2JwtHS256(const Secret: RawUtf8 = ''): TJwtAbstract;



implementation

uses
  mormot.core.datetime; // TValuePUtf8Char


{ ************ Shared helpers }

const
  OAUTH2_NO_STORE = 'Cache-Control: no-store'#13#10'Pragma: no-cache';
  OAUTH2_JSON = 'application/json; charset=utf-8';
  OAUTH2_STATE_MAX = 1024;
  OAUTH2_CLIENT_ID_MAX = 512; // also the longest URL of a client document
  OAUTH2_SUBJECT_MAX = 512;
  OAUTH2_REGISTER_MAX = 16384;
  OAUTH2_REDIRECT_URIS_MAX = 10;
  OAUTH2_CLIENT_NAME_MAX = 100;
  OAUTH2_PURGE_SECONDS = 60;
  OAUTH2_CLOCK_SKEW = 60;

type
  /// the parameters of the authorization, token and revocation endpoints
  TOAuth2Param = (
    opClientId,
    opClientSecret,
    opGrantType,
    opCode,
    opRedirectUri,
    opCodeVerifier,
    opRefreshToken,
    opScope,
    opResource,
    opResponseType,
    opState,
    opCodeChallenge,
    opCodeChallengeMethod,
    opToken,
    opTokenTypeHint);
  TOAuth2Params = array[TOAuth2Param] of RawUtf8;
  TOAuth2ParamSet = set of TOAuth2Param;

const
  OAUTH2_PARAM: array[TOAuth2Param] of RawUtf8 = (
    'client_id',
    'client_secret',
    'grant_type',
    'code',
    'redirect_uri',
    'code_verifier',
    'refresh_token',
    'scope',
    'resource',
    'response_type',
    'state',
    'code_challenge',
    'code_challenge_method',
    'token',
    'token_type_hint');

// decode the known parameters of a form or query in one pass
// - RFC 6749 3.1/3.2: a parameter sent twice is reported in Duplicated
procedure ParseParams(const Form: RawUtf8; out Values: TOAuth2Params;
  out Duplicated: TOAuth2ParamSet);
var
  p, e, eq: PtrInt;
  name: RawUtf8;
  i: TOAuth2Param;
  seen: TOAuth2ParamSet;
begin
  Duplicated := [];
  seen := [];
  p := 1;
  while p <= length(Form) do
  begin
    e := p;
    while (e <= length(Form)) and
          (Form[e] <> '&') do
      inc(e);
    eq := p;
    while (eq < e) and
          (Form[eq] <> '=') do
      inc(eq);
    if eq > p then
    begin
      name := OAuth2FormDecode(copy(Form, p, eq - p));
      for i := low(i) to high(i) do
        if OAUTH2_PARAM[i] = name then
        begin
          if i in seen then
            include(Duplicated, i)
          else
          begin
            include(seen, i);
            if eq < e then
              Values[i] := OAuth2FormDecode(copy(Form, eq + 1, e - eq - 1));
          end;
          break;
        end;
    end;
    p := e + 1;
  end;
end;

function IsS256Challenge(const Challenge: RawUtf8): boolean;
var
  i: PtrInt;
begin
  // base64url(sha256()) = 43 chars
  result := false;
  if length(Challenge) <> 43 then
    exit;
  for i := 1 to 43 do
    if not (Challenge[i] in ['A'..'Z', 'a'..'z', '0'..'9', '-', '_']) then
      exit;
  result := true;
end;

// the value of the Authorization header, '' if there is none
// - RFC 9110 5.3, 11.6.2: Authorization is not a list - sent twice, it is two
// credentials which another party may read in another order: false
function GetAuthorization(const Headers: RawUtf8; out Value: RawUtf8): boolean;
var
  p: PUtf8Char;
begin
  FindNameValue(Headers, 'AUTHORIZATION:', Value);
  p := FindNameValue(pointer(Headers), 'AUTHORIZATION:');
  result := (p = nil) or
            (FindNameValue(p, 'AUTHORIZATION:') = nil);
  if not result then
    Value := '';
end;

// split an absolute URL into its origin and its path without trailing '/'
function SplitUrl(const Url: RawUtf8; out Origin, Path: RawUtf8): boolean;
var
  p, i: PtrInt;
  authority, host, port: RawUtf8;
begin
  result := false;
  p := PosEx('://', Url);
  if (p = 0) or
     (PosExChar('?', Url) > 0) or
     (PosExChar('#', Url) > 0) or
     OAuth2HasControlChar(Url) or
     (PosExChar(' ', Url) > 0) then
    exit;
  p := PosEx('/', Url, p + 3);
  if p = 0 then
  begin
    Origin := Url;
    Path := '';
  end
  else
  begin
    Origin := copy(Url, 1, p - 1);
    Path := copy(Url, p, maxInt);
    while (Path <> '') and
          (Path[length(Path)] = '/') do
      SetLength(Path, length(Path) - 1);
  end;
  // the whole host is compared, and the port is checked separately
  if IdemPChar(pointer(Origin), 'HTTPS://') then
    authority := copy(Origin, 9, maxInt)
  else if IdemPChar(pointer(Origin), 'HTTP://') then
    authority := copy(Origin, 8, maxInt)
  else
    exit;
  if (authority = '') or
     (PosExChar('@', authority) > 0) then
    exit;
  if authority[1] = '[' then
  begin
    p := PosExChar(']', authority) + 1; // IPv6 literal
    if p = 1 then
      exit;
  end
  else
    p := PosExChar(':', authority);
  if p <= 1 then
    p := length(authority) + 1;
  host := copy(authority, 1, p - 1);
  port := copy(authority, p, maxInt);
  if port <> '' then
  begin
    if (port[1] <> ':') or
       (length(port) < 2) or
       (length(port) > 6) then
      exit;
    for i := 2 to length(port) do
      if not (port[i] in ['0'..'9']) then
        exit;
    i := Utf8ToInteger(copy(port, 2, 5), 0);
    if (i < 1) or
       (i > 65535) then
      exit;
  end;
  if (host = '') or
     (PosExChar(':', host) > 0) and
     (host[1] <> '[') then
    exit;
  result := IdemPChar(pointer(Origin), 'HTTPS://') or
            IdemPropNameU(host, 'localhost') or
            (host = '127.0.0.1') or
            (host = '[::1]');
end;

function ToDynArray(const Values: array of RawUtf8): TRawUtf8DynArray;
var
  i: PtrInt;
begin
  result := nil;
  for i := 0 to high(Values) do
    AddRawUtf8(result, Values[i], {nodup=}true);
end;

function ScopesJson(const Scopes: TRawUtf8DynArray): variant;
begin
  TDocVariantData(result).InitArrayFrom(Scopes, JSON_FAST);
end;

type
  // TJwtAbstract.Compute/Verify only know their own "typ":"JWT" header: its
  // protected methods sign and verify the RFC 9068 one, without changing it
  TJwtAbstractAccess = class(TJwtAbstract);

// the base64url header of the access tokens signed by Jwt, with its '.'
function AccessTokenHeader(Jwt: TJwtAbstract): RawUtf8;
begin
  result := BinToBase64Uri(FormatUtf8('{"alg":"%","typ":"%"}',
    [Jwt.Algorithm, OAUTH2_JWT_TYP])) + '.';
end;

// RFC 9068 2.1, 4 / RFC 8725 3.11: verify an access token as Jwt.Verify() does,
// but with an "alg" of Jwt and a "typ" of OAUTH2_JWT_TYP in its header
function VerifyAccessToken(Jwt: TJwtAbstract; const Token: RawUtf8;
  out Content: TJwtContent): boolean;
var
  h, p, i, j: PtrInt;
  head: TDocVariantData;
  bin: RawByteString;
  alg, typ: RawUtf8;
  signed: TValuePUtf8Char;
  eoo: AnsiChar;
begin
  result := false;
  RecordZero(@Content, TypeInfo(TJwtContent));
  Content.result := jwtWrongFormat;
  if length(Token) > JWT_MAXSIZE then
    exit;
  h := PosExChar('.', Token);
  if h <= 1 then
    exit;
  p := PosEx('.', Token, h + 1);
  if p = 0 then
    exit;
  // the header: a JSON object with unique, case-sensitive names, no "crit"
  // (RFC 7515 4.1.11) - its "typ" is case-insensitive (RFC 7515 4.1.9)
  Content.result := jwtInvalidAlgorithm;
  if not Base64uriToBin(pointer(Token), h - 1, bin) or
     (bin = '') or
     (StrLen(pointer(bin)) <> length(bin)) or // no #0 within
     (head.InitJsonInPlace(pointer(bin), JSON_FAST +
       [dvoNameCaseSensitive], @eoo) = nil) or
     (eoo <> #0) or // nothing after the object
     not head.IsObject then
    exit;
  for i := 0 to head.Count - 2 do
    for j := i + 1 to head.Count - 1 do
      if head.Names[i] = head.Names[j] then
        exit;
  if not OAuth2JsonText(head, 'alg', alg) or
     (alg <> Jwt.Algorithm) or
     not OAuth2JsonText(head, 'typ', typ) or
     not (IdemPropNameU(typ, OAUTH2_JWT_TYP) or
          IdemPropNameU(typ, 'application/' + OAUTH2_JWT_TYP)) or
     (head.GetValueIndex('crit') >= 0) then
    exit;
  // the signature of the header and payload, as sent
  Content.result := jwtInvalidSignature;
  if not Base64uriToBin(PAnsiChar(pointer(Token)) + p, length(Token) - p, bin) then
    exit;
  signed.Text := pointer(Token);
  signed.Len := p - 1;
  if TJwtAbstractAccess(Jwt).CheckSignature(@signed, bin) <> jwtValid then
    exit;
  // the payload, then "exp", "nbf" and "iat" against the system clock
  Content.result := jwtInvalidPayload;
  if not Base64uriToBin(PAnsiChar(pointer(Token)) + h, p - h - 1, bin) or
     (bin = '') then
    exit;
  TJwtAbstractAccess(Jwt).ParsePayload(pointer(bin), Content, []); // in place
  result := (Content.result = jwtValid) and
            TJwtAbstractAccess(Jwt).CheckAgainstActualTimestamp(Content);
end;

// verify the header, the signature and the registered claims of an access token
function DecodeAccessToken(Jwt: TJwtAbstract; const Token, Issuer: RawUtf8;
  Now: TUnixTime; out Access: TOAuth2AccessToken): boolean;
var
  jwtc: TJwtContent;
  scope: RawUtf8;
begin
  result := false;
  if (Jwt = nil) or
     (Token = '') or
     not VerifyAccessToken(Jwt, Token, jwtc) then
    exit;
  Access.Issuer := jwtc.reg[jrcIssuer];
  Access.Subject := jwtc.reg[jrcSubject];
  Access.Audience := jwtc.reg[jrcAudience];
  Access.Jti := jwtc.reg[jrcJwtID];
  Access.ExpiresAt := GetInt64(pointer(jwtc.reg[jrcExpirationTime]));
  Access.IssuedAt := GetInt64(pointer(jwtc.reg[jrcIssuedAt]));
  jwtc.data.GetAsRawUtf8('client_id', Access.ClientId);
  jwtc.data.GetAsRawUtf8(OAUTH2_GRANT_CLAIM, Access.GrantId);
  jwtc.data.GetAsRawUtf8('scope', scope);
  // RFC 9068 2.2: iss, exp, aud, sub, client_id, iat and jti are required
  if (Access.Issuer <> Issuer) or
     (Access.Subject = '') or
     (Access.Audience = '') or
     (Access.ClientId = '') or
     (Access.GrantId = '') or
     (Access.Jti = '') or
     (Access.ExpiresAt <= Now) or
     (Access.IssuedAt <= 0) or
     (Access.IssuedAt > Now + OAUTH2_CLOCK_SKEW) or
     not OAuth2ScopeSplit(scope, Access.Scopes) then
    exit;
  result := true;
end;

// the RFC 7662 2.2 response of an active token, without its void members
function IntrospectionJson(const Scopes: TRawUtf8DynArray; const ClientId,
  Subject, Audience, Issuer, TokenType, Jti: RawUtf8;
  ExpiresAt, IssuedAt: TUnixTime): RawUtf8;
var
  doc: TDocVariantData;

  procedure Add(const Name, Value: RawUtf8);
  begin
    if Value <> '' then
      doc.AddValue(Name, RawUtf8ToVariant(Value));
  end;

begin
  doc.InitFast;
  doc.AddValue('active', true);
  Add('scope', OAuth2ScopeJoin(Scopes));
  Add('client_id', ClientId);
  Add('sub', Subject);
  Add('aud', Audience);
  Add('iss', Issuer);
  if ExpiresAt > 0 then
    doc.AddValue('exp', ExpiresAt);
  if IssuedAt > 0 then
    doc.AddValue('iat', IssuedAt);
  Add('token_type', TokenType);
  Add('jti', Jti);
  result := doc.ToJson;
end;


{ ************ Transport-agnostic requests and responses }

function OAuth2ServerRequest(const Method, Url, Body, ContentType,
  Headers: RawUtf8): TOAuth2ServerRequest;
var
  q: PtrInt;
begin
  result.Method := Method;
  q := PosExChar('?', Url);
  if q = 0 then
  begin
    result.Path := Url;
    result.Query := '';
  end
  else
  begin
    result.Path := copy(Url, 1, q - 1);
    result.Query := copy(Url, q + 1, maxInt);
  end;
  result.Headers := Headers;
  result.ContentType := ContentType;
  result.Body := Body;
  result.RemoteIP := '';
end;

function OAuth2RequestFromContext(
  Ctxt: THttpServerRequestAbstract): TOAuth2ServerRequest;
begin
  result := OAuth2ServerRequest(Ctxt.Method, Ctxt.Url, '', Ctxt.InContentType,
    Ctxt.InHeaders);
  FastSetString(result.Body, pointer(Ctxt.InContent), length(Ctxt.InContent));
  result.RemoteIP := Ctxt.RemoteIP;
end;

function OAuth2ResponseToContext(const Response: TOAuth2ServerResponse;
  Ctxt: THttpServerRequestAbstract): cardinal;
begin
  Ctxt.OutContent := Response.Body;
  Ctxt.OutContentType := Response.ContentType;
  if Response.Headers <> '' then
    if Ctxt.OutCustomHeaders = '' then
      Ctxt.OutCustomHeaders := Response.Headers
    else
      Ctxt.OutCustomHeaders := Ctxt.OutCustomHeaders + #13#10 + Response.Headers;
  result := Response.Status;
end;

procedure OAuth2Redirect(out Response: TOAuth2ServerResponse;
  const Url: RawUtf8);
begin
  if (PosExChar(#13, Url) > 0) or
     (PosExChar(#10, Url) > 0) then
    raise EOAuth2Server.Create('OAuth2Redirect: invalid URL');
  Response.Status := HTTP_FOUND;
  Response.ContentType := '';
  Response.Body := '';
  Response.Headers := 'Location: ' + Url + #13#10 + OAUTH2_NO_STORE;
end;

procedure OAuth2JsonResponse(out Response: TOAuth2ServerResponse;
  Status: integer; const Json, ExtraHeaders: RawUtf8);
begin
  Response.Status := Status;
  Response.ContentType := OAUTH2_JSON;
  Response.Body := Json;
  if ExtraHeaders = '' then
    Response.Headers := OAUTH2_NO_STORE
  else
    Response.Headers := OAUTH2_NO_STORE + #13#10 + ExtraHeaders;
end;

procedure ErrorResponse(out Response: TOAuth2ServerResponse;
  Error: TOAuth2Error; const Description: RawUtf8;
  const ExtraHeaders: RawUtf8 = '');
begin
  OAuth2JsonResponse(Response, OAUTH2_ERROR_STATUS[Error],
    OAuth2ErrorJson(Error, Description), ExtraHeaders);
end;

// RFC 6749 5.2: a 401, with a challenge if the client used HTTP Basic
procedure InvalidClient(out Response: TOAuth2ServerResponse; Basic: boolean);
begin
  if Basic then
    ErrorResponse(Response, oeInvalidClient, 'client authentication failed',
      'WWW-Authenticate: Basic realm="oauth2"')
  else
    ErrorResponse(Response, oeInvalidClient, 'client authentication failed');
end;

procedure NotAllowed(out Response: TOAuth2ServerResponse;
  const Allow: RawUtf8);
begin
  OAuth2JsonResponse(Response, HTTP_NOTALLOWED,
    OAuth2ErrorJson(oeInvalidRequest, Allow + ' is required'),
    'Allow: ' + Allow);
end;

function IsForm(const Request: TOAuth2ServerRequest): boolean;
begin
  result := IdemPChar(pointer(Request.ContentType),
    'APPLICATION/X-WWW-FORM-URLENCODED');
end;


{ ************ TOAuth2MemoryStore }

type
  // to compute the offset of the ExpiresAt fields
  PPending = ^TOAuth2PendingAuthorization;
  PCode = ^TOAuth2Code;
  PToken = ^TOAuth2RefreshToken;
  PGrant = ^TOAuth2Grant;
  PGrantCacheEntry = ^TOAuth2GrantCacheEntry;

// delete the items whose TUnixTime at ExpiresOffset is reached
procedure PurgeExpired(var Hashed: TDynArrayHashed; ExpiresOffset: PtrInt;
  Now: TUnixTime);
var
  da: PDynArray;
  i: PtrInt;
  deleted: boolean;
begin
  da := Hashed.DynArray;
  deleted := false;
  for i := da^.Count - 1 downto 0 do
    if PUnixTime(PAnsiChar(da^.ItemPtr(i)) + ExpiresOffset)^ <= Now then
    begin
      da^.Delete(i);
      deleted := true;
    end;
  if deleted then
    Hashed.ForceReHash;
end;

constructor TOAuth2MemoryStore.Create;
begin
  inherited Create;
  fSafe.Init;
  // the first field of each record is its RawUtf8 key
  fClients.InitSpecific(TypeInfo(TOAuth2ClientInfoDynArray), fClient,
    ptRawUtf8, @fClientCount);
  fPendings.InitSpecific(TypeInfo(TOAuth2PendingAuthorizationDynArray),
    fPending, ptRawUtf8, @fPendingCount);
  fCodes.InitSpecific(TypeInfo(TOAuth2CodeDynArray), fCode,
    ptRawUtf8, @fCodeCount);
  fGrants.InitSpecific(TypeInfo(TOAuth2GrantDynArray), fGrant,
    ptRawUtf8, @fGrantCount);
  fTokens.InitSpecific(TypeInfo(TOAuth2RefreshTokenDynArray), fToken,
    ptRawUtf8, @fTokenCount);
end;

destructor TOAuth2MemoryStore.Destroy;
begin
  inherited Destroy;
  fSafe.Done;
end;

function TOAuth2MemoryStore.AddClient(const Client: TOAuth2ClientInfo): boolean;
var
  i: PtrInt;
begin
  fSafe.Lock;
  try
    i := fClients.FindHashedForAdding(Client.ClientId, result);
    if result then
      fClient[i] := Client;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.SaveDocument(
  const Client: TOAuth2ClientInfo): boolean;
var
  i: PtrInt;
  added: boolean;
  created, used: TUnixTime;
begin
  result := false;
  if (Client.ClientId = '') or
     (Client.DocumentFetchedAt = 0) then
    exit;
  fSafe.Lock;
  try
    i := fClients.FindHashedForAdding(Client.ClientId, added);
    if added then
      fClient[i] := Client
    else
    begin
      if fClient[i].DocumentFetchedAt = 0 then
        exit;
      created := fClient[i].CreatedAt;
      used := fClient[i].UsedAt;
      fClient[i] := Client;
      fClient[i].CreatedAt := created;
      fClient[i].UsedAt := used;
    end;
    result := true;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.GetClient(const ClientId: RawUtf8;
  out Client: TOAuth2ClientInfo): boolean;
var
  i: PtrInt;
begin
  fSafe.Lock;
  try
    i := fClients.FindHashed(ClientId);
    result := i >= 0;
    if result then
      Client := fClient[i];
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.DeleteClient(const ClientId: RawUtf8): boolean;
var
  i: PtrInt;
  deleted: boolean;
begin
  fSafe.Lock;
  try
    result := fClients.FindHashedAndDelete(ClientId) >= 0;
    // its pending authorizations and unused codes: never for a client
    // registered again with the same identifier
    deleted := false;
    for i := fPendingCount - 1 downto 0 do
      if fPending[i].ClientId = ClientId then
      begin
        fPendings.DynArray^.Delete(i);
        deleted := true;
      end;
    if deleted then
      fPendings.ForceReHash;
    deleted := false;
    for i := fCodeCount - 1 downto 0 do
      if (fCode[i].ClientId = ClientId) and
         (fCode[i].GrantId = '') then
      begin
        fCodes.DynArray^.Delete(i);
        deleted := true;
      end;
    if deleted then
      fCodes.ForceReHash;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.ClientGrants(
  const ClientId: RawUtf8): TRawUtf8DynArray;
var
  i: PtrInt;
begin
  result := nil;
  if ClientId = '' then
    exit;
  fSafe.Lock;
  try
    for i := 0 to fGrantCount - 1 do
      if (fGrant[i].ClientId = ClientId) and
         not fGrant[i].Revoked then
        AddRawUtf8(result, fGrant[i].Id);
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.SubjectGrants(
  const Subject: RawUtf8): TOAuth2GrantDynArray;
var
  i, n: PtrInt;
begin
  result := nil;
  if Subject = '' then
    exit;
  n := 0;
  fSafe.Lock;
  try
    for i := 0 to fGrantCount - 1 do
      if (fGrant[i].Subject = Subject) and
         not fGrant[i].Revoked then
      begin
        if n = length(result) then
          SetLength(result, NextGrow(n));
        result[n] := fGrant[i];
        inc(n);
      end;
  finally
    fSafe.UnLock;
  end;
  SetLength(result, n);
end;

procedure TOAuth2MemoryStore.TouchClient(const ClientId: RawUtf8;
  Now: TUnixTime);
var
  i: PtrInt;
begin
  fSafe.Lock;
  try
    i := fClients.FindHashed(ClientId);
    if i >= 0 then
      fClient[i].UsedAt := Now;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.AddPending(
  const Pending: TOAuth2PendingAuthorization): boolean;
var
  i: PtrInt;
begin
  fSafe.Lock;
  try
    i := fPendings.FindHashedForAdding(Pending.Id, result);
    if result then
      fPending[i] := Pending;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.GetPending(const Id: RawUtf8;
  out Pending: TOAuth2PendingAuthorization): boolean;
var
  i: PtrInt;
begin
  fSafe.Lock;
  try
    i := fPendings.FindHashed(Id);
    result := i >= 0;
    if result then
      Pending := fPending[i];
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.TakePending(const Id: RawUtf8;
  out Pending: TOAuth2PendingAuthorization): boolean;
begin
  fSafe.Lock;
  try
    result := fPendings.FindHashedAndDelete(Id, @Pending) >= 0;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.AddCode(const Code: TOAuth2Code): boolean;
var
  i: PtrInt;
begin
  fSafe.Lock;
  try
    i := fCodes.FindHashedForAdding(Code.Hash, result);
    if result then
      fCode[i] := Code;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.GetCode(const Hash: RawUtf8;
  out Code: TOAuth2Code): boolean;
var
  i: PtrInt;
begin
  fSafe.Lock;
  try
    i := fCodes.FindHashed(Hash);
    result := i >= 0;
    if result then
      Code := fCode[i];
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.ConsumeCode(const Hash, GrantId: RawUtf8;
  KeepUntil: TUnixTime; out UsedBy: RawUtf8): boolean;
var
  i: PtrInt;
begin
  result := false;
  if GrantId = '' then
    exit; // '' is an unused code
  fSafe.Lock;
  try
    i := fCodes.FindHashed(Hash);
    if i < 0 then
      exit;
    UsedBy := fCode[i].GrantId;
    if UsedBy <> '' then
      exit;
    fCode[i].GrantId := GrantId;
    fCode[i].ExpiresAt := KeepUntil;
    result := true;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.AddGrant(const Grant: TOAuth2Grant): boolean;
var
  i: PtrInt;
begin
  fSafe.Lock;
  try
    i := fGrants.FindHashedForAdding(Grant.Id, result);
    if result then
      fGrant[i] := Grant;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.GetGrant(const Id: RawUtf8;
  out Grant: TOAuth2Grant): boolean;
var
  i: PtrInt;
begin
  fSafe.Lock;
  try
    i := fGrants.FindHashed(Id);
    result := i >= 0;
    if result then
      Grant := fGrant[i];
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.ExtendGrant(const Id: RawUtf8;
  ExpiresAt: TUnixTime): boolean;
var
  i: PtrInt;
begin
  fSafe.Lock;
  try
    i := fGrants.FindHashed(Id);
    result := i >= 0;
    if result and
       (fGrant[i].ExpiresAt < ExpiresAt) then
      fGrant[i].ExpiresAt := ExpiresAt;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.RevokeGrant(const Id: RawUtf8): boolean;
var
  i: PtrInt;
begin
  fSafe.Lock;
  try
    i := fGrants.FindHashed(Id);
    result := (i >= 0) and
              not fGrant[i].Revoked;
    if result then
      fGrant[i].Revoked := true;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.AddRefreshToken(
  const Token: TOAuth2RefreshToken): boolean;
var
  i: PtrInt;
begin
  fSafe.Lock;
  try
    i := fTokens.FindHashedForAdding(Token.Hash, result);
    if result then
      fToken[i] := Token;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.GetRefreshToken(const Hash: RawUtf8;
  out Token: TOAuth2RefreshToken): boolean;
var
  i: PtrInt;
begin
  fSafe.Lock;
  try
    i := fTokens.FindHashed(Hash);
    result := i >= 0;
    if result then
      Token := fToken[i];
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.RotateRefreshToken(const Hash: RawUtf8;
  Now: TUnixTime; const Successor: TOAuth2RefreshToken): boolean;
var
  i: PtrInt;
  added: boolean;
begin
  result := false;
  fSafe.Lock;
  try
    i := fTokens.FindHashed(Hash);
    if (i < 0) or
       (fToken[i].UsedAt <> 0) then
      exit;
    // check the successor first: nothing is changed if it can't be added
    if fTokens.FindHashed(Successor.Hash) >= 0 then
      exit;
    fToken[i].UsedAt := Now;
    i := fTokens.FindHashedForAdding(Successor.Hash, added);
    fToken[i] := Successor;
    result := true;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2MemoryStore.LatestGeneration(const GrantId: RawUtf8): integer;
var
  i: PtrInt;
begin
  result := 0;
  fSafe.Lock;
  try
    for i := 0 to fTokenCount - 1 do
      if (fToken[i].GrantId = GrantId) and
         (fToken[i].Generation > result) then
        result := fToken[i].Generation;
  finally
    fSafe.UnLock;
  end;
end;

procedure TOAuth2MemoryStore.PurgeCodes(Now: TUnixTime);
var
  i, g: PtrInt;
  deleted: boolean;
begin
  // a used code is kept as long as its grant, even extended by refreshes,
  // to detect its replay - called within fSafe.Lock
  deleted := false;
  for i := fCodeCount - 1 downto 0 do
    if fCode[i].ExpiresAt <= Now then
    begin
      if fCode[i].GrantId <> '' then
      begin
        g := fGrants.FindHashed(fCode[i].GrantId);
        if (g >= 0) and
           (fGrant[g].ExpiresAt > Now) then
          continue;
      end;
      fCodes.DynArray^.Delete(i);
      deleted := true;
    end;
  if deleted then
    fCodes.ForceReHash;
end;

function TOAuth2MemoryStore.HasLiveGrant(const ClientId: RawUtf8;
  Now: TUnixTime): boolean;
var
  i: PtrInt;
begin
  result := true;
  for i := 0 to fGrantCount - 1 do
    if (fGrant[i].ClientId = ClientId) and
       not fGrant[i].Revoked and
       (fGrant[i].ExpiresAt > Now) then
      exit;
  result := false;
end;

procedure TOAuth2MemoryStore.Purge(Now, IdleClientsBefore: TUnixTime);
var
  i: PtrInt;
  last: TUnixTime;
  deleted: boolean;
begin
  fSafe.Lock;
  try
    PurgeExpired(fPendings, PtrInt(@PPending(nil)^.ExpiresAt), Now);
    PurgeCodes(Now);
    PurgeExpired(fTokens, PtrInt(@PToken(nil)^.ExpiresAt), Now);
    PurgeExpired(fGrants, PtrInt(@PGrant(nil)^.ExpiresAt), Now);
    if IdleClientsBefore <= 0 then
      exit;
    deleted := false;
    for i := fClientCount - 1 downto 0 do
      if fClient[i].IsDynamic then
      begin
        last := fClient[i].UsedAt;
        if last < fClient[i].CreatedAt then
          last := fClient[i].CreatedAt;
        if (last < IdleClientsBefore) and
           not HasLiveGrant(fClient[i].ClientId, Now) then
        begin
          fClients.DynArray^.Delete(i);
          deleted := true;
        end;
      end;
    if deleted then
      fClients.ForceReHash;
  finally
    fSafe.UnLock;
  end;
end;


{ ************ TOAuth2Server }

function OAuth2ServerSettings(const Issuer: RawUtf8): TOAuth2ServerSettings;
begin
  result.Issuer := Issuer;
  result.BasePath := '/oauth';
  result.Resources := nil;
  result.ScopesSupported := nil;
  result.DefaultScopes := nil;
  result.AccessTokenSeconds := 3600;
  result.RefreshTokenSeconds := 30 * SecsPerDay;
  result.CodeSeconds := 60;
  result.PendingSeconds := 600;
  result.RefreshReuseGraceSeconds := 0;
  result.DynamicRegistration := false;
  result.RedirectAllowlist := nil;
  result.DynamicClientIdleSeconds := 30 * SecsPerDay;
  result.ClientCredentials := false;
  result.IntrospectionClients := nil;
  result.ClientDocumentStaleSeconds := 7 * SecsPerDay;
end;

// a deep copy: dynamic arrays are shared by reference on assignment
procedure CopySettings(const Source: TOAuth2ServerSettings;
  out Dest: TOAuth2ServerSettings);
begin
  Dest := Source;
  Dest.Resources := copy(Source.Resources);
  Dest.ScopesSupported := copy(Source.ScopesSupported);
  Dest.DefaultScopes := copy(Source.DefaultScopes);
  Dest.RedirectAllowlist := copy(Source.RedirectAllowlist);
  Dest.IntrospectionClients := copy(Source.IntrospectionClients);
end;

function OAuth2JwtHS256(const Secret: RawUtf8): TJwtAbstract;
var
  key: RawUtf8;
begin
  key := Secret;
  if key = '' then
    key := OAuth2RandomToken(32);
  result := TJwtHS256.Create(key, 0, [], []);
end;

constructor TOAuth2Server.Create(const aSettings: TOAuth2ServerSettings;
  aJwt: TJwtAbstract; const aStore: IOAuth2Store);

  procedure Invalid(const Msg: RawUtf8);
  begin
    raise EOAuth2Server.CreateUtf8('%.Create: %', [self, Msg]);
  end;

var
  origin, path: RawUtf8;
  i, j: PtrInt;
  s, openid: TRawUtf8DynArray;
begin
  inherited Create;
  fJwt := aJwt; // owned, even if we raise below
  CopySettings(aSettings, fSettings); // never share the caller arrays
  fPurgeSafe.Init;
  fLog := TSynLog;
  if fJwt = nil then
    Invalid('no TJwtAbstract');
  if fJwt.Claims <> [] then
    Invalid('the TJwtAbstract must have no claim');
  if IdemPropNameU(fJwt.Algorithm, 'none') then
    Invalid('the "none" JWT algorithm is not allowed');
  fJwt.Options := fJwt.Options + [joAllowUnexpectedClaims];
  fJwtHeader := AccessTokenHeader(fJwt);
  // the issuer and the paths of the endpoints
  fIssuer := fSettings.Issuer;
  while (fIssuer <> '') and
        (fIssuer[length(fIssuer)] = '/') do
    SetLength(fIssuer, length(fIssuer) - 1);
  if not SplitUrl(fIssuer, origin, path) then
    Invalid('Issuer must be an https (or http loopback) URL');
  fSettings.Issuer := fIssuer;
  if fSettings.BasePath = '' then
    fSettings.BasePath := '/oauth';
  if (fSettings.BasePath[1] <> '/') or
     (fSettings.BasePath[length(fSettings.BasePath)] = '/') then
    Invalid('BasePath must start with / and not end with /');
  fAuthorizePath := path + fSettings.BasePath + '/authorize';
  fTokenPath := path + fSettings.BasePath + '/token';
  fRevokePath := path + fSettings.BasePath + '/revoke';
  fRegisterPath := path + fSettings.BasePath + '/register';
  fIntrospectPath := path + fSettings.BasePath + '/introspect';
  OAuth2WellKnownPaths(path, fMetadataPaths, openid);
  // the resources, and the path-inserted metadata forms of their paths
  for i := 0 to high(fSettings.Resources) do
  begin
    if not SplitUrl(fSettings.Resources[i], origin, path) then
      Invalid('invalid resource ' + fSettings.Resources[i]);
    OAuth2WellKnownPaths(path, s, openid);
    for j := 0 to high(s) do
      AddRawUtf8(fMetadataPaths, s[j], {nodup=}true);
  end;
  for i := 0 to high(fSettings.ScopesSupported) do
    if not OAuth2ScopeSplit(fSettings.ScopesSupported[i], s) or
       (length(s) <> 1) then
      Invalid('invalid scope ' + fSettings.ScopesSupported[i]);
  if (fSettings.ScopesSupported <> nil) and
     not OAuth2ScopeSubset(fSettings.DefaultScopes,
       fSettings.ScopesSupported) then
    Invalid('DefaultScopes must be in ScopesSupported');
  for i := 0 to high(fSettings.RedirectAllowlist) do
    if OAuth2RedirectEntryError(fSettings.RedirectAllowlist[i]) <> '' then
      Invalid('invalid RedirectAllowlist entry ' +
        fSettings.RedirectAllowlist[i]);
  for i := 0 to high(fSettings.IntrospectionClients) do
    if (fSettings.IntrospectionClients[i] = '') or
       (length(fSettings.IntrospectionClients[i]) > OAUTH2_CLIENT_ID_MAX) or
       OAuth2HasControlChar(fSettings.IntrospectionClients[i]) then
      Invalid('invalid IntrospectionClients entry');
  if fSettings.AccessTokenSeconds <= 0 then
    fSettings.AccessTokenSeconds := 3600;
  if fSettings.RefreshTokenSeconds <= 0 then
    fSettings.RefreshTokenSeconds := 30 * SecsPerDay;
  if fSettings.CodeSeconds <= 0 then
    fSettings.CodeSeconds := 60;
  if fSettings.PendingSeconds <= 0 then
    fSettings.PendingSeconds := 600;
  if fSettings.RefreshReuseGraceSeconds < 0 then
    fSettings.RefreshReuseGraceSeconds := 0;
  if fSettings.DynamicClientIdleSeconds < 0 then
    fSettings.DynamicClientIdleSeconds := 0;
  if fSettings.ClientDocumentStaleSeconds < 0 then
    fSettings.ClientDocumentStaleSeconds := 0;
  fStore := aStore;
  if fStore = nil then
    fStore := TOAuth2MemoryStore.Create;
  ComputeMetadata;
end;

destructor TOAuth2Server.Destroy;
begin
  fStore := nil;
  fJwt.Free;
  inherited Destroy;
end;

function TOAuth2Server.GetSettings: TOAuth2ServerSettings;
begin
  CopySettings(fSettings, result);
end;

function TOAuth2Server.GetNow: TUnixTime;
begin
  if Assigned(fClock) then
    result := fClock
  else
    result := UnixTimeUtc;
end;

procedure TOAuth2Server.ComputeMetadata;
var
  doc: TDocVariantData;
  grants, methods: TRawUtf8DynArray;
begin
  doc.InitFast;
  doc.AddValue('issuer', RawUtf8ToVariant(fIssuer));
  doc.AddValue('authorization_endpoint',
    RawUtf8ToVariant(fIssuer + fSettings.BasePath + '/authorize'));
  doc.AddValue('token_endpoint',
    RawUtf8ToVariant(fIssuer + fSettings.BasePath + '/token'));
  doc.AddValue('revocation_endpoint',
    RawUtf8ToVariant(fIssuer + fSettings.BasePath + '/revoke'));
  if fSettings.DynamicRegistration then
    doc.AddValue('registration_endpoint',
      RawUtf8ToVariant(fIssuer + fSettings.BasePath + '/register'));
  doc.AddValue('response_types_supported', _ArrFast(['code']));
  doc.AddValue('response_modes_supported', _ArrFast(['query']));
  grants := ToDynArray([OAUTH2_GRANT_TYPE_TEXT[ogtAuthorizationCode],
    OAUTH2_GRANT_TYPE_TEXT[ogtRefreshToken]]);
  if fSettings.ClientCredentials then
    AddRawUtf8(grants, OAUTH2_GRANT_TYPE_TEXT[ogtClientCredentials]);
  doc.AddValue('grant_types_supported', ScopesJson(grants));
  methods := ToDynArray([OAUTH2_AUTH_METHOD_TEXT[oamNone],
    OAUTH2_AUTH_METHOD_TEXT[oamSecretBasic],
    OAUTH2_AUTH_METHOD_TEXT[oamSecretPost]]);
  doc.AddValue('token_endpoint_auth_methods_supported', ScopesJson(methods));
  doc.AddValue('revocation_endpoint_auth_methods_supported',
    ScopesJson(methods));
  if fSettings.IntrospectionClients <> nil then
  begin
    // RFC 7662 2.1: only confidential clients may introspect
    doc.AddValue('introspection_endpoint',
      RawUtf8ToVariant(fIssuer + fSettings.BasePath + '/introspect'));
    doc.AddValue('introspection_endpoint_auth_methods_supported',
      _ArrFast([OAUTH2_AUTH_METHOD_TEXT[oamSecretBasic],
                OAUTH2_AUTH_METHOD_TEXT[oamSecretPost]]));
  end;
  doc.AddValue('code_challenge_methods_supported',
    _ArrFast([OAUTH2_PKCE_S256]));
  if fSettings.ScopesSupported <> nil then
    doc.AddValue('scopes_supported', ScopesJson(fSettings.ScopesSupported));
  doc.AddValue('authorization_response_iss_parameter_supported', true);
  if fClientResolver <> nil then
    doc.AddValue('client_id_metadata_document_supported', true);
  fMetadata := doc.ToJson;
end;

procedure TOAuth2Server.SetClientResolver(const Value: IOAuth2ClientResolver);
begin
  fClientResolver := Value;
  ComputeMetadata;
end;

procedure TOAuth2Server.AddClient(const aClientId, aSecret: RawUtf8;
  aAuthMethod: TOAuth2AuthMethod; aGrantTypes: TOAuth2GrantTypes;
  const aRedirectUris, aScopes: array of RawUtf8; const aName: RawUtf8);

  procedure Invalid(const Msg: RawUtf8);
  begin
    raise EOAuth2Server.CreateUtf8('%.AddClient(%): %', [self, aClientId, Msg]);
  end;

var
  c: TOAuth2ClientInfo;
  i: PtrInt;
  s: TRawUtf8DynArray;
begin
  if (aClientId = '') or
     (length(aClientId) > OAUTH2_CLIENT_ID_MAX) or
     OAuth2HasControlChar(aClientId) then
    Invalid('invalid client_id');
  if (aAuthMethod = oamNone) <> (aSecret = '') then
    Invalid('a secret is required by a confidential client only');
  if aGrantTypes = [] then
    Invalid('no grant type');
  if (ogtClientCredentials in aGrantTypes) and
     (aAuthMethod = oamNone) then
    Invalid('client_credentials requires a confidential client');
  if (ogtAuthorizationCode in aGrantTypes) <> (length(aRedirectUris) > 0) then
    Invalid('redirect URIs are required by authorization_code only');
  for i := 0 to high(aRedirectUris) do
    if OAuth2RedirectUriError(aRedirectUris[i]) <> '' then
      Invalid('invalid redirect URI ' + aRedirectUris[i]);
  for i := 0 to high(aScopes) do
    if not OAuth2ScopeSplit(aScopes[i], s) or
       (length(s) <> 1) or
       ((fSettings.ScopesSupported <> nil) and
        (FindRawUtf8(fSettings.ScopesSupported, aScopes[i]) < 0)) then
      Invalid('invalid or unsupported scope ' + aScopes[i]);
  c.ClientId := aClientId;
  if aSecret = '' then
    c.SecretHash := ''
  else
    c.SecretHash := OAuth2TokenHash(aSecret);
  c.AuthMethod := aAuthMethod;
  c.GrantTypes := aGrantTypes;
  c.RedirectUris := ToDynArray(aRedirectUris);
  c.Scopes := ToDynArray(aScopes);
  c.Name := aName;
  c.IsDynamic := false;
  c.CreatedAt := GetNow;
  c.UsedAt := 0;
  c.DocumentFetchedAt := 0;
  c.DocumentExpiresAt := 0;
  if not fStore.AddClient(c) then
    Invalid('duplicated client_id');
end;

function TOAuth2Server.DeleteClient(const aClientId: RawUtf8): boolean;
var
  grants: TRawUtf8DynArray;
  i, revoked: PtrInt;
begin
  // deleted first: the client obtains no new grant, nor refreshes any - and
  // NewGrant() checks the client again once its grant is stored
  result := fStore.DeleteClient(aClientId);
  grants := fStore.ClientGrants(aClientId);
  revoked := 0;
  for i := 0 to high(grants) do
    if RevokeGrant(grants[i]) then // notified, as any revocation
      inc(revoked);
  if revoked < length(grants) then
    fLog.Add.Log(sllWarning, 'OAuth2: client % deleted, but only % of % ' +
      'grant(s) revoked', [aClientId, revoked, length(grants)], self)
  else if result or
          (grants <> nil) then
    fLog.Add.Log(sllInfo, 'OAuth2: client % deleted, % grant(s) revoked',
      [aClientId, revoked], self);
end;

function TOAuth2Server.Process(const aRequest: TOAuth2ServerRequest;
  out aResponse: TOAuth2ServerResponse): boolean;
var
  now: TUnixTime;
begin
  result := true;
  try
    if aRequest.Path = fTokenPath then
      TokenEndpoint(aRequest, aResponse)
    else if aRequest.Path = fAuthorizePath then
      AuthorizeEndpoint(aRequest, aResponse)
    else if aRequest.Path = fRevokePath then
      RevokeEndpoint(aRequest, aResponse)
    else if fSettings.DynamicRegistration and
            (aRequest.Path = fRegisterPath) then
      RegisterEndpoint(aRequest, aResponse)
    else if (fSettings.IntrospectionClients <> nil) and
            (aRequest.Path = fIntrospectPath) then
      IntrospectEndpoint(aRequest, aResponse)
    else if FindRawUtf8(fMetadataPaths, aRequest.Path) >= 0 then
      MetadataEndpoint(aRequest, aResponse)
    else
      result := false;
  except
    on E: Exception do
    begin
      fLog.Add.Log(sllError, 'OAuth2 % % raised %',
        [aRequest.Method, aRequest.Path, E.ClassType], self);
      ErrorResponse(aResponse, oeServerError, 'internal error');
    end;
  end;
  if not result then
    exit;
  // purge the expired entries at most once a minute, by a single thread,
  // without ever failing the request
  now := GetNow;
  if (now >= fNextPurge) and
     fPurgeSafe.TryLock then
    try
      if now >= fNextPurge then
      begin
        fNextPurge := now + OAUTH2_PURGE_SECONDS;
        try
          Purge;
        except
          on E: Exception do
            fLog.Add.Log(sllError, 'OAuth2 purge raised %', [E.ClassType], self);
        end;
      end;
    finally
      fPurgeSafe.UnLock;
    end;
end;

function TOAuth2Server.Request(Ctxt: THttpServerRequestAbstract): cardinal;
var
  resp: TOAuth2ServerResponse;
begin
  if Process(OAuth2RequestFromContext(Ctxt), resp) then
    result := OAuth2ResponseToContext(resp, Ctxt)
  else
    result := HTTP_NOTFOUND;
end;

procedure TOAuth2Server.MetadataEndpoint(const aRequest: TOAuth2ServerRequest;
  out aResponse: TOAuth2ServerResponse);
begin
  if aRequest.Method <> 'GET' then
    NotAllowed(aResponse, 'GET')
  else
  begin
    aResponse.Status := HTTP_SUCCESS;
    aResponse.ContentType := OAUTH2_JSON;
    aResponse.Body := fMetadata;
    aResponse.Headers := '';
  end;
end;

function TOAuth2Server.ResponseUrl(const RedirectUri, State: RawUtf8;
  const Params: array of RawUtf8): RawUtf8;
begin
  // RFC 9207: every authorization response names its issuer
  result := OAuth2AppendQuery(RedirectUri, OAuth2Form(Params));
  result := OAuth2AppendQuery(result,
    OAuth2Form(['state', State, 'iss', fIssuer]));
end;

function TOAuth2Server.ErrorUrl(const RedirectUri, State: RawUtf8;
  Error: TOAuth2Error; const Description: RawUtf8): RawUtf8;
begin
  result := ResponseUrl(RedirectUri, State, ['error', OAUTH2_ERROR_TEXT[Error],
    'error_description', Description]);
end;

function TOAuth2Server.RedirectRegistered(const Client: TOAuth2ClientInfo;
  const Uri: RawUtf8): boolean;
var
  i: PtrInt;
begin
  result := false;
  if OAuth2RedirectUriError(Uri) <> '' then
    exit;
  for i := 0 to high(Client.RedirectUris) do
    if OAuth2RedirectSame(Client.RedirectUris[i], Uri) then
    begin
      // a dynamic client follows the current allowlist - which is optional for
      // a metadata document, published by the owner of its host
      result := not Client.IsDynamic or
                ((Client.DocumentFetchedAt <> 0) and
                 (fSettings.RedirectAllowlist = nil)) or
                OAuth2RedirectAllowed(fSettings.RedirectAllowlist, Uri);
      exit;
    end;
end;

function TOAuth2Server.ResolveResource(const Resource: RawUtf8;
  out Audience: RawUtf8): boolean;
begin
  result := true;
  if Resource <> '' then
  begin
    Audience := Resource;
    result := FindRawUtf8(fSettings.Resources, Resource) >= 0;
  end
  else if fSettings.Resources <> nil then
    Audience := fSettings.Resources[0]
  else
    Audience := fIssuer;
end;

function TOAuth2Server.ResolveScopes(const Client: TOAuth2ClientInfo;
  const Scope: RawUtf8; out Scopes: TRawUtf8DynArray): boolean;
var
  i: PtrInt;
begin
  if Scope = '' then
  begin
    // the default scopes the client may obtain
    for i := 0 to high(fSettings.DefaultScopes) do
      if (Client.Scopes = nil) or
         (FindRawUtf8(Client.Scopes, fSettings.DefaultScopes[i]) >= 0) then
        AddRawUtf8(Scopes, fSettings.DefaultScopes[i]);
    result := true;
  end
  else
    result := OAuth2ScopeSplit(Scope, Scopes) and
              ((fSettings.ScopesSupported = nil) or
               OAuth2ScopeSubset(Scopes, fSettings.ScopesSupported)) and
              ((Client.Scopes = nil) or
               OAuth2ScopeSubset(Scopes, Client.Scopes));
end;

function TOAuth2Server.ResolveClient(const ClientId, RemoteIP: RawUtf8;
  out Client: TOAuth2ClientInfo; out Error: TOAuth2Error;
  out Description: RawUtf8): boolean;
var
  doc, latest: TOAuth2ClientInfo;
  stored: boolean;
  seconds: integer;
  now: TUnixTime;
  reason: RawUtf8;
  outcome: TOAuth2ClientDocumentResult;
begin
  Error := oeInvalidRequest;
  Description := 'unknown or invalid client_id';
  stored := fStore.GetClient(ClientId, Client);
  result := stored and
            (Client.DocumentFetchedAt = 0);
  if result or // a registered client, even if its client_id is an URL
     (fClientResolver = nil) or
     (copy(ClientId, 1, 8) <> 'https://') then
    exit;
  now := GetNow;
  result := stored and
            (now < Client.DocumentExpiresAt);
  if result then
    exit;
  // the reason is only logged: it would tell the caller about our network
  outcome := fClientResolver.Resolve(ClientId, RemoteIP, doc, seconds, reason);
  // another request may have changed this client meanwhile
  if fStore.GetClient(ClientId, latest) then
  begin
    stored := true;
    Client := latest; // e.g. found invalid: no stale copy any more
    if (latest.DocumentFetchedAt = 0) or
       (latest.DocumentFetchedAt > now) then
    begin
      // registered, or fetched later: never replaced by our older answer
      result := (latest.DocumentFetchedAt = 0) or
                (now < latest.DocumentExpiresAt);
      exit;
    end;
  end
  else if stored then
  begin
    // deleted: never restored by our answer, maybe older than this deletion
    Error := oeTemporarilyUnavailable;
    Description := 'the client metadata document is unavailable';
    exit;
  end;
  case outcome of
    ocdValid:
      begin
        doc.ClientId := ClientId;
        doc.SecretHash := '';
        doc.AuthMethod := oamNone; // no secret may be published
        doc.GrantTypes := doc.GrantTypes *
          [ogtAuthorizationCode, ogtRefreshToken];
        doc.Scopes := nil;
        doc.IsDynamic := true; // so purged once idle
        doc.CreatedAt := now;
        doc.UsedAt := 0;
        doc.DocumentFetchedAt := now;
        doc.DocumentExpiresAt := now + seconds;
        result := fStore.SaveDocument(doc) and
                  fStore.GetClient(ClientId, Client);
        fLog.Add.Log(sllInfo, 'OAuth2: metadata document of client % fetched ' +
          'for % seconds', [ClientId, seconds], self);
      end;
    ocdUnavailable:
      begin
        result := stored and
          (now - Client.DocumentFetchedAt <= fSettings.ClientDocumentStaleSeconds);
        fLog.Add.Log(sllWarning, 'OAuth2: metadata document of client % ' +
          'unavailable (%) - stored copy used: %',
          [ClientId, reason, BOOL_STR[result]], self);
        Error := oeTemporarilyUnavailable;
        Description := 'the client metadata document is unavailable';
      end;
  else
    begin
      // ocdInvalid, ocdMismatch: no new authorization, even from the old copy
      fLog.Add.Log(sllWarning, 'OAuth2: metadata document of client % ' +
        'refused: %', [ClientId, reason], self);
      Description := 'invalid client metadata document';
      if not stored then
        exit;
      if outcome = ocdMismatch then
        DeleteClient(ClientId) // its URL now belongs to someone else
      else
      begin
        // too old for a later ocdUnavailable - the existing grants stay
        Client.DocumentFetchedAt := 1;
        Client.DocumentExpiresAt := 1;
        fStore.SaveDocument(Client);
      end;
    end;
  end;
end;

procedure TOAuth2Server.AuthorizeEndpoint(const aRequest: TOAuth2ServerRequest;
  out aResponse: TOAuth2ServerResponse);
var
  p: TOAuth2Params;
  dup: TOAuth2ParamSet;
  client: TOAuth2ClientInfo;
  pending: TOAuth2PendingAuthorization;
  err: TOAuth2Error;
  desc, state, audience: RawUtf8;
  scopes: TRawUtf8DynArray;
begin
  if aRequest.Method = 'GET' then
    ParseParams(aRequest.Query, p, dup)
  else if aRequest.Method = 'POST' then
    if IsForm(aRequest) then
      ParseParams(aRequest.Body, p, dup)
    else
    begin
      ErrorResponse(aResponse, oeInvalidRequest,
        'the body must be application/x-www-form-urlencoded');
      exit;
    end
  else
  begin
    NotAllowed(aResponse, 'GET, POST');
    exit;
  end;
  // RFC 6749 4.1.2.1: never redirect before the client and its redirect
  // URI are validated
  if ([opClientId, opRedirectUri] * dup <> []) or
     (p[opClientId] = '') or
     (length(p[opClientId]) > OAUTH2_CLIENT_ID_MAX) then
  begin
    ErrorResponse(aResponse, oeInvalidRequest, 'unknown or invalid client_id');
    exit;
  end;
  if not ResolveClient(p[opClientId], aRequest.RemoteIP, client, err, desc) then
  begin
    ErrorResponse(aResponse, err, desc);
    exit;
  end;
  if not RedirectRegistered(client, p[opRedirectUri]) then
  begin
    ErrorResponse(aResponse, oeInvalidRequest,
      'redirect_uri is missing or not registered for this client');
    exit;
  end;
  // the errors of the client are now redirected
  err := oeNone;
  desc := '';
  state := p[opState];
  if length(state) > OAUTH2_STATE_MAX then
  begin
    state := '';
    err := oeInvalidRequest;
    desc := 'state is too long';
  end
  else if OAuth2HasControlChar(state) then
  begin
    // RFC 6749 A.5: not a state - and a store may not keep it as it is
    state := '';
    err := oeInvalidRequest;
    desc := 'invalid state';
  end
  else if opResource in dup then
  begin
    err := oeInvalidTarget;
    desc := 'a single resource is accepted';
  end
  else if dup <> [] then
  begin
    err := oeInvalidRequest;
    desc := 'a parameter is repeated';
  end
  else if p[opResponseType] <> 'code' then
  begin
    err := oeUnsupportedResponseType;
    desc := 'only response_type=code is supported';
  end
  else if not (ogtAuthorizationCode in client.GrantTypes) then
  begin
    err := oeUnauthorizedClient;
    desc := 'the client is not registered for authorization_code';
  end
  else if p[opCodeChallengeMethod] <> OAUTH2_PKCE_S256 then
  begin
    err := oeInvalidRequest;
    desc := 'PKCE is required with code_challenge_method=S256';
  end
  else if not IsS256Challenge(p[opCodeChallenge]) then
  begin
    err := oeInvalidRequest;
    desc := 'invalid code_challenge';
  end
  else if not ResolveResource(p[opResource], audience) then
  begin
    err := oeInvalidTarget;
    desc := 'unknown resource';
  end
  else if not ResolveScopes(client, p[opScope], scopes) then
  begin
    err := oeInvalidScope;
    desc := 'invalid, unknown or not allowed scope';
  end;
  if err <> oeNone then
  begin
    OAuth2Redirect(aResponse, ErrorUrl(p[opRedirectUri], state, err, desc));
    exit;
  end;
  // a pending authorization, for the application to log in and consent
  pending.Id := OAuth2RandomToken;
  pending.Issuer := fIssuer;
  pending.ClientId := client.ClientId;
  pending.ClientIsDocument := client.DocumentFetchedAt <> 0;
  pending.ClientName := client.Name;
  pending.RedirectUri := p[opRedirectUri];
  pending.State := state;
  pending.CodeChallenge := p[opCodeChallenge];
  pending.Resource := audience;
  pending.Scopes := scopes;
  pending.ExpiresAt := GetNow + fSettings.PendingSeconds;
  if not fStore.AddPending(pending) then
    raise EOAuth2Server.CreateUtf8('%: pending not stored', [self]);
  aResponse.Status := 0;
  if Assigned(fOnAuthorize) then
    fOnAuthorize(self, pending, aRequest, aResponse);
  if aResponse.Status = 0 then
    OAuth2Redirect(aResponse, ErrorUrl(pending.RedirectUri, state,
      oeServerError, 'no user authentication'));
end;

function TOAuth2Server.GetPendingAuthorization(const aId: RawUtf8;
  out aPending: TOAuth2PendingAuthorization): boolean;
begin
  result := (aId <> '') and
            fStore.GetPending(aId, aPending) and
            (aPending.Issuer = fIssuer) and
            (GetNow < aPending.ExpiresAt);
end;

function TOAuth2Server.ApproveAuthorization(const aId, aSubject,
  aScope: RawUtf8): RawUtf8;
var
  p: TOAuth2PendingAuthorization;
  granted: TRawUtf8DynArray;
  c: TOAuth2Code;
  code: RawUtf8;
  now: TUnixTime;
begin
  result := '';
  if (aSubject = '') or
     (length(aSubject) > OAUTH2_SUBJECT_MAX) or
     OAuth2HasControlChar(aSubject) or
     not GetPendingAuthorization(aId, p) or
     not OAuth2ScopeSplit(aScope, granted) or
     not OAuth2ScopeSubset(granted, p.Scopes) or
     ((granted = nil) and
      (p.Scopes <> nil)) or
     // single use, even with parallel calls
     not fStore.TakePending(aId, p) then
    exit;
  now := GetNow;
  if now >= p.ExpiresAt then
    exit;
  code := OAuth2RandomToken;
  c.Hash := OAuth2TokenHash(code);
  c.Issuer := fIssuer;
  c.ClientId := p.ClientId;
  c.RedirectUri := p.RedirectUri;
  c.CodeChallenge := p.CodeChallenge;
  c.Resource := p.Resource;
  c.Subject := aSubject;
  c.Scopes := granted;
  c.ExpiresAt := now + fSettings.CodeSeconds;
  c.GrantId := '';
  if not fStore.AddCode(c) then
    raise EOAuth2Server.CreateUtf8('%: code not stored', [self]);
  fStore.TouchClient(p.ClientId, now);
  result := ResponseUrl(p.RedirectUri, p.State, ['code', code]);
end;

function TOAuth2Server.DenyAuthorization(const aId,
  aDescription: RawUtf8): RawUtf8;
var
  p: TOAuth2PendingAuthorization;
  desc: RawUtf8;
begin
  result := '';
  if not GetPendingAuthorization(aId, p) or
     not fStore.TakePending(aId, p) or
     (GetNow >= p.ExpiresAt) then
    exit;
  desc := aDescription;
  if desc = '' then
    desc := 'the user denied the authorization';
  result := ErrorUrl(p.RedirectUri, p.State, oeAccessDenied, desc);
end;

function TOAuth2Server.AuthenticateClient(const Request: TOAuth2ServerRequest;
  const ClientId, ClientSecret: RawUtf8; out Client: TOAuth2ClientInfo;
  out Basic: boolean): boolean;
var
  auth, decoded, id, secret, hash: RawUtf8;
  colon: PtrInt;
begin
  result := false;
  Basic := false;
  id := ClientId;
  secret := ClientSecret;
  if not GetAuthorization(Request.Headers, auth) then
    exit; // sent twice: which one is the client ?
  if auth <> '' then
  begin
    // RFC 6749 2.3.1: base64 of the form-urlencoded id ':' secret
    if not IdemPChar(pointer(auth), 'BASIC ') then
      exit; // e.g. a bearer is never a client credential
    Basic := true;
    decoded := Base64ToBinSafe(TrimU(copy(auth, 7, maxInt)));
    colon := PosExChar(':', decoded);
    if (colon <= 1) or
       (secret <> '') then
      exit; // invalid, or two authentication methods (RFC 6749 2.3)
    id := OAuth2FormDecode(copy(decoded, 1, colon - 1));
    if (ClientId <> '') and
       (ClientId <> id) then
      exit;
    secret := OAuth2FormDecode(copy(decoded, colon + 1, maxInt));
  end;
  // always one digest, even for an unknown or a public client
  hash := OAuth2TokenHash(secret);
  if (id = '') or
     (length(id) > OAUTH2_CLIENT_ID_MAX) or
     not fStore.GetClient(id, Client) then
    exit;
  case Client.AuthMethod of
    oamNone:
      result := secret = '';
    oamSecretBasic:
      result := Basic and
                (secret <> '') and
                OAuth2SameText(hash, Client.SecretHash);
    oamSecretPost:
      result := not Basic and
                (secret <> '') and
                OAuth2SameText(hash, Client.SecretHash);
  end;
end;

function TOAuth2Server.NewGrant(const Client: TOAuth2ClientInfo;
  const Subject, Resource: RawUtf8; const Scopes: TRawUtf8DynArray;
  Now, ExpiresAt: TUnixTime): TOAuth2Grant;
var
  current: TOAuth2ClientInfo;
begin
  result.Id := OAuth2RandomToken(24);
  result.Issuer := fIssuer;
  result.ClientId := Client.ClientId;
  result.Subject := Subject;
  result.Resource := Resource;
  result.Scopes := Scopes;
  result.CreatedAt := Now;
  result.ExpiresAt := ExpiresAt;
  result.Revoked := false;
  if not fStore.AddGrant(result) then
    raise EOAuth2Server.CreateUtf8('%: grant not stored', [self]);
  // the client was authenticated before: if DeleteClient() ran meanwhile,
  // either it listed this grant, or the client is seen deleted here
  if fStore.GetClient(Client.ClientId, current) and
     (current.CreatedAt = Client.CreatedAt) then
    exit;
  fStore.RevokeGrant(result.Id); // no token was issued from it
  result.Id := '';
end;

function TOAuth2Server.NewRefreshToken(const GrantId: RawUtf8;
  Generation: integer; Now: TUnixTime; out Stored: TOAuth2RefreshToken): RawUtf8;
begin
  result := OAuth2RandomToken;
  Stored.Hash := OAuth2TokenHash(result);
  Stored.GrantId := GrantId;
  Stored.Generation := Generation;
  Stored.ExpiresAt := Now + fSettings.RefreshTokenSeconds;
  Stored.UsedAt := 0;
end;

function TOAuth2Server.NewRefreshToken(const GrantId: RawUtf8;
  Generation: integer; Now: TUnixTime): RawUtf8;
var
  t: TOAuth2RefreshToken;
begin
  result := NewRefreshToken(GrantId, Generation, Now, t);
  if not fStore.AddRefreshToken(t) then
    raise EOAuth2Server.CreateUtf8('%: refresh token not stored', [self]);
end;

function TOAuth2Server.NewAccessToken(const Grant: TOAuth2Grant;
  const Scopes: TRawUtf8DynArray; Now: TUnixTime): RawUtf8;
begin
  // the TJwtAbstract has no claim: all claims are set here, on our clock -
  // signed as TJwtAbstract.Compute() does, but with our RFC 9068 header
  result := fJwtHeader + BinToBase64Uri(JsonEncode([
    'iss', fIssuer,
    'sub', Grant.Subject,
    'aud', Grant.Resource,
    'client_id', Grant.ClientId,
    'scope', OAuth2ScopeJoin(Scopes),
    'iat', Now,
    'exp', Now + fSettings.AccessTokenSeconds,
    'jti', OAuth2RandomToken(16),
    OAUTH2_GRANT_CLAIM, Grant.Id]));
  result := result + '.' + TJwtAbstractAccess(fJwt).ComputeSignature(result);
  if length(result) > JWT_MAXSIZE then // as TJwtAbstract.Compute()
    raise EOAuth2Server.CreateUtf8('%: oversized access token', [self]);
end;

function TOAuth2Server.TokenFromCode(const Client: TOAuth2ClientInfo;
  const Code, RedirectUri, Verifier, Resource: RawUtf8;
  out Token: TOAuth2TokenResponse; out Description: RawUtf8): TOAuth2Error;
var
  c: TOAuth2Code;
  g: TOAuth2Grant;
  hash, used: RawUtf8;
  now, expires: TUnixTime;
  refresh: boolean;
begin
  if (Code = '') or
     (RedirectUri = '') or
     (Verifier = '') then
  begin
    result := oeInvalidRequest;
    Description := 'code, redirect_uri and code_verifier are required';
    exit;
  end;
  result := oeInvalidGrant;
  Description := 'invalid authorization code';
  now := GetNow;
  hash := OAuth2TokenHash(Code);
  if not fStore.GetCode(hash, c) or
     (c.Issuer <> fIssuer) or // of another server sharing the store
     (c.ClientId <> Client.ClientId) then
    exit;
  if c.GrantId <> '' then
  begin
    // RFC 6749 4.1.2 / RFC 9700 4.2.4: a replayed code revokes what it gave
    fLog.Add.Log(sllWarning, 'OAuth2: authorization code of client % ' +
      'presented again: its grant is revoked', [Client.ClientId], self);
    RevokeGrant(c.GrantId);
    exit;
  end;
  if (now >= c.ExpiresAt) or
     (c.RedirectUri <> RedirectUri) or
     not OAuth2PkceVerify(Verifier, c.CodeChallenge) then
    exit;
  if (Resource <> '') and
     (Resource <> c.Resource) then
  begin
    result := oeInvalidTarget;
    Description := 'the resource differs from the authorization request';
    exit;
  end;
  refresh := ogtRefreshToken in Client.GrantTypes;
  if refresh then
    expires := now + fSettings.RefreshTokenSeconds
  else
    expires := now + fSettings.AccessTokenSeconds;
  if expires < now + fSettings.AccessTokenSeconds then
    expires := now + fSettings.AccessTokenSeconds;
  g := NewGrant(Client, c.Subject, c.Resource, c.Scopes, now, expires);
  if g.Id = '' then
    exit; // the client was deleted meanwhile
  // exactly one of several parallel exchanges consumes the code - and the
  // used code is kept as long as its grant, to detect a replay
  if not fStore.ConsumeCode(hash, g.Id, expires, used) then
  begin
    fStore.RevokeGrant(g.Id); // no token was issued from it
    if (used <> '') and
       (used <> g.Id) then
    begin
      // a parallel replay: the code was sent twice, as above
      fLog.Add.Log(sllWarning, 'OAuth2: authorization code of client % ' +
        'presented twice at once: its grant is revoked', [Client.ClientId], self);
      RevokeGrant(used);
    end;
    exit;
  end;
  if refresh then
    Token.RefreshToken := NewRefreshToken(g.Id, 1, now);
  Token.AccessToken := NewAccessToken(g, g.Scopes, now);
  Token.ExpiresIn := fSettings.AccessTokenSeconds;
  Token.Scope := OAuth2ScopeJoin(g.Scopes);
  result := oeNone;
end;

function TOAuth2Server.TokenFromRefresh(const Client: TOAuth2ClientInfo;
  const Refresh, Scope, Resource: RawUtf8;
  out Token: TOAuth2TokenResponse; out Description: RawUtf8): TOAuth2Error;
var
  t, next: TOAuth2RefreshToken;
  g: TOAuth2Grant;
  hash: RawUtf8;
  scopes: TRawUtf8DynArray;
  now: TUnixTime;

  procedure Reused;
  begin
    // RFC 9700 4.14.2: a rotated token presented again revokes the grant -
    // unless two parallel refreshes of the same client just raced
    if (fSettings.RefreshReuseGraceSeconds > 0) and
       (now - t.UsedAt <= fSettings.RefreshReuseGraceSeconds) and
       (t.Generation = fStore.LatestGeneration(g.Id) - 1) then
      exit;
    fLog.Add.Log(sllWarning, 'OAuth2: refresh token of client % presented ' +
      'again: its grant is revoked', [Client.ClientId], self);
    RevokeGrant(g.Id);
  end;

begin
  if Refresh = '' then
  begin
    result := oeInvalidRequest;
    Description := 'refresh_token is required';
    exit;
  end;
  result := oeInvalidGrant;
  Description := 'invalid refresh token';
  now := GetNow;
  hash := OAuth2TokenHash(Refresh);
  if not fStore.GetRefreshToken(hash, t) or
     not fStore.GetGrant(t.GrantId, g) or
     (g.Issuer <> fIssuer) or // of another server sharing the store
     (g.ClientId <> Client.ClientId) or
     g.Revoked then
    exit;
  if t.UsedAt <> 0 then
  begin
    Reused;
    exit;
  end;
  if now >= t.ExpiresAt then
    exit;
  if (Resource <> '') and
     (Resource <> g.Resource) then
  begin
    result := oeInvalidTarget;
    Description := 'the resource differs from the grant';
    exit;
  end;
  scopes := g.Scopes;
  if Scope <> '' then
    // RFC 6749 6: a narrowing only, for this access token
    if not OAuth2ScopeSplit(Scope, scopes) or
       not OAuth2ScopeSubset(scopes, g.Scopes) then
    begin
      result := oeInvalidScope;
      Description := 'the scope exceeds the grant';
      exit;
    end;
  // exactly one of several parallel refreshes consumes the token, and
  // stores its successor in the same atomic step
  Token.RefreshToken := NewRefreshToken(g.Id, t.Generation + 1, now, next);
  if not fStore.RotateRefreshToken(hash, now, next) then
  begin
    Token.RefreshToken := '';
    // rotated meanwhile, maybe by another process: a reuse all the same,
    // within the same grace as if it came a bit later
    if fStore.GetRefreshToken(hash, t) and
       (t.UsedAt <> 0) then
      Reused;
    exit;
  end;
  // the grant outlives both its new refresh token and its new access token
  if fSettings.RefreshTokenSeconds > fSettings.AccessTokenSeconds then
    fStore.ExtendGrant(g.Id, now + fSettings.RefreshTokenSeconds)
  else
    fStore.ExtendGrant(g.Id, now + fSettings.AccessTokenSeconds);
  Token.AccessToken := NewAccessToken(g, scopes, now);
  Token.ExpiresIn := fSettings.AccessTokenSeconds;
  Token.Scope := OAuth2ScopeJoin(scopes);
  result := oeNone;
end;

function TOAuth2Server.TokenFromClient(const Client: TOAuth2ClientInfo;
  const Scope, Resource: RawUtf8;
  out Token: TOAuth2TokenResponse; out Description: RawUtf8): TOAuth2Error;
var
  g: TOAuth2Grant;
  audience: RawUtf8;
  scopes: TRawUtf8DynArray;
  now: TUnixTime;
begin
  if Client.AuthMethod = oamNone then
  begin
    result := oeUnauthorizedClient;
    Description := 'client_credentials requires a confidential client';
  end
  else if not ResolveResource(Resource, audience) then
  begin
    result := oeInvalidTarget;
    Description := 'unknown resource';
  end
  else if not ResolveScopes(Client, Scope, scopes) then
  begin
    result := oeInvalidScope;
    Description := 'invalid, unknown or not allowed scope';
  end
  else
  begin
    // RFC 6749 4.4.3: no refresh token
    now := GetNow;
    g := NewGrant(Client, Client.ClientId, audience, scopes, now,
      now + fSettings.AccessTokenSeconds);
    if g.Id = '' then
    begin
      result := oeInvalidClient; // deleted meanwhile
      exit;
    end;
    Token.AccessToken := NewAccessToken(g, scopes, now);
    Token.ExpiresIn := fSettings.AccessTokenSeconds;
    Token.Scope := OAuth2ScopeJoin(scopes);
    result := oeNone;
  end;
end;

procedure TOAuth2Server.TokenEndpoint(const aRequest: TOAuth2ServerRequest;
  out aResponse: TOAuth2ServerResponse);
var
  p: TOAuth2Params;
  dup: TOAuth2ParamSet;
  client: TOAuth2ClientInfo;
  basic: boolean;
  g, grant: TOAuth2GrantType;
  token: TOAuth2TokenResponse;
  err: TOAuth2Error;
  desc: RawUtf8;
begin
  if aRequest.Method <> 'POST' then
  begin
    NotAllowed(aResponse, 'POST');
    exit;
  end;
  if not IsForm(aRequest) then
  begin
    ErrorResponse(aResponse, oeInvalidRequest,
      'the body must be application/x-www-form-urlencoded');
    exit;
  end;
  ParseParams(aRequest.Body, p, dup);
  if opResource in dup then
  begin
    ErrorResponse(aResponse, oeInvalidTarget, 'a single resource is accepted');
    exit;
  end;
  if dup <> [] then
  begin
    ErrorResponse(aResponse, oeInvalidRequest, 'a parameter is repeated');
    exit;
  end;
  if p[opGrantType] = '' then
  begin
    ErrorResponse(aResponse, oeInvalidRequest, 'grant_type is required');
    exit;
  end;
  grant := ogtAuthorizationCode;
  err := oeUnsupportedGrantType;
  for g := low(g) to high(g) do
    if p[opGrantType] = OAUTH2_GRANT_TYPE_TEXT[g] then
    begin
      grant := g;
      err := oeNone;
      break;
    end;
  if (err <> oeNone) or
     ((grant = ogtClientCredentials) and
      not fSettings.ClientCredentials) then
  begin
    ErrorResponse(aResponse, oeUnsupportedGrantType,
      'unsupported grant_type');
    exit;
  end;
  if not AuthenticateClient(aRequest, p[opClientId], p[opClientSecret],
     client, basic) then
  begin
    InvalidClient(aResponse, basic);
    exit;
  end;
  if not (grant in client.GrantTypes) then
  begin
    ErrorResponse(aResponse, oeUnauthorizedClient,
      'the client is not registered for this grant_type');
    exit;
  end;
  token.TokenType := 'Bearer';
  token.IdToken := '';
  case grant of
    ogtAuthorizationCode:
      err := TokenFromCode(client, p[opCode], p[opRedirectUri],
        p[opCodeVerifier], p[opResource], token, desc);
    ogtRefreshToken:
      err := TokenFromRefresh(client, p[opRefreshToken], p[opScope],
        p[opResource], token, desc);
  else
    err := TokenFromClient(client, p[opScope], p[opResource], token, desc);
  end;
  if err = oeInvalidClient then
  begin
    InvalidClient(aResponse, basic); // deleted meanwhile
    exit;
  end
  else if err <> oeNone then
  begin
    ErrorResponse(aResponse, err, desc);
    exit;
  end;
  fStore.TouchClient(client.ClientId, GetNow);
  OAuth2JsonResponse(aResponse, HTTP_SUCCESS, OAuth2TokenJson(token));
end;

procedure TOAuth2Server.RevokeEndpoint(const aRequest: TOAuth2ServerRequest;
  out aResponse: TOAuth2ServerResponse);
var
  p: TOAuth2Params;
  dup: TOAuth2ParamSet;
  client: TOAuth2ClientInfo;
  basic: boolean;
  t: TOAuth2RefreshToken;
  g: TOAuth2Grant;
  access: TOAuth2AccessToken;
begin
  if aRequest.Method <> 'POST' then
  begin
    NotAllowed(aResponse, 'POST');
    exit;
  end;
  if not IsForm(aRequest) then
  begin
    ErrorResponse(aResponse, oeInvalidRequest,
      'the body must be application/x-www-form-urlencoded');
    exit;
  end;
  ParseParams(aRequest.Body, p, dup);
  if dup <> [] then
  begin
    ErrorResponse(aResponse, oeInvalidRequest, 'a parameter is repeated');
    exit;
  end;
  if not AuthenticateClient(aRequest, p[opClientId], p[opClientSecret],
     client, basic) then
  begin
    InvalidClient(aResponse, basic);
    exit;
  end;
  if p[opToken] = '' then
  begin
    ErrorResponse(aResponse, oeInvalidRequest, 'token is required');
    exit;
  end;
  // a refresh token or an access token of this client revokes its grant
  if fStore.GetRefreshToken(OAuth2TokenHash(p[opToken]), t) then
  begin
    if fStore.GetGrant(t.GrantId, g) and
       (g.Issuer = fIssuer) and
       (g.ClientId = client.ClientId) then
      RevokeGrant(g.Id);
  end
  else if DecodeAccessToken(fJwt, p[opToken], fIssuer, GetNow, access) and
          (access.ClientId = client.ClientId) then
    RevokeGrant(access.GrantId);
  // RFC 7009 2.2: 200 whatever the token
  OAuth2JsonResponse(aResponse, HTTP_SUCCESS, '');
  aResponse.ContentType := '';
end;

function TOAuth2Server.IntrospectAllowed(const CallerId,
  Audience: RawUtf8): boolean;
begin
  result := not Assigned(fOnIntrospectAudience) or
            fOnIntrospectAudience(CallerId, Audience);
end;

function TOAuth2Server.IntrospectAccess(const CallerId, Token: RawUtf8;
  Now: TUnixTime): RawUtf8;
var
  access: TOAuth2AccessToken;
begin
  // signature, "iss", "exp", then a grant neither revoked nor expired
  if DecodeAccessToken(fJwt, Token, fIssuer, Now, access) and
     GrantActive(access.GrantId) and
     IntrospectAllowed(CallerId, access.Audience) then
    result := IntrospectionJson(access.Scopes, access.ClientId,
      access.Subject, access.Audience, access.Issuer, 'Bearer', access.Jti,
      access.ExpiresAt, access.IssuedAt)
  else
    result := '';
end;

function TOAuth2Server.IntrospectRefresh(const CallerId, Token: RawUtf8;
  Now: TUnixTime): RawUtf8;
var
  t: TOAuth2RefreshToken;
  g: TOAuth2Grant;
begin
  // unused, unexpired, of a grant neither revoked nor expired
  result := '';
  if not fStore.GetRefreshToken(OAuth2TokenHash(Token), t) or
     (t.UsedAt <> 0) or
     (Now >= t.ExpiresAt) or
     not fStore.GetGrant(t.GrantId, g) or
     (g.Issuer <> fIssuer) or
     g.Revoked or
     (Now >= g.ExpiresAt) or
     not IntrospectAllowed(CallerId, g.Resource) then
    exit;
  if t.ExpiresAt > g.ExpiresAt then
    t.ExpiresAt := g.ExpiresAt;
  // RFC 7662 2.2: "token_type" is a RFC 6749 5.1 access token type
  result := IntrospectionJson(g.Scopes, g.ClientId, g.Subject, g.Resource,
    fIssuer, '', '', t.ExpiresAt, 0);
end;

procedure TOAuth2Server.IntrospectEndpoint(const aRequest: TOAuth2ServerRequest;
  out aResponse: TOAuth2ServerResponse);
var
  p: TOAuth2Params;
  dup: TOAuth2ParamSet;
  client: TOAuth2ClientInfo;
  basic: boolean;
  json: RawUtf8;
  now: TUnixTime;
begin
  if aRequest.Method <> 'POST' then
  begin
    NotAllowed(aResponse, 'POST');
    exit;
  end;
  if not IsForm(aRequest) then
  begin
    ErrorResponse(aResponse, oeInvalidRequest,
      'the body must be application/x-www-form-urlencoded');
    exit;
  end;
  ParseParams(aRequest.Body, p, dup);
  if dup <> [] then
  begin
    ErrorResponse(aResponse, oeInvalidRequest, 'a parameter is repeated');
    exit;
  end;
  // RFC 7662 2.1: the caller authenticates - a public client can not
  if not AuthenticateClient(aRequest, p[opClientId], p[opClientSecret],
     client, basic) or
     (client.AuthMethod = oamNone) then
  begin
    InvalidClient(aResponse, basic);
    exit;
  end;
  if FindRawUtf8(fSettings.IntrospectionClients, client.ClientId) < 0 then
  begin
    OAuth2JsonResponse(aResponse, HTTP_FORBIDDEN, OAuth2ErrorJson(
      oeUnauthorizedClient, 'the client is not allowed to introspect'));
    exit;
  end;
  if p[opToken] = '' then
  begin
    ErrorResponse(aResponse, oeInvalidRequest, 'token is required');
    exit;
  end;
  // RFC 7662 2.1: the hint only chooses which kind is looked up first
  now := GetNow;
  if p[opTokenTypeHint] = 'refresh_token' then
  begin
    json := IntrospectRefresh(client.ClientId, p[opToken], now);
    if json = '' then
      json := IntrospectAccess(client.ClientId, p[opToken], now);
  end
  else
  begin
    json := IntrospectAccess(client.ClientId, p[opToken], now);
    if json = '' then
      json := IntrospectRefresh(client.ClientId, p[opToken], now);
  end;
  // RFC 7662 2.2: never tell why a token is not active
  if json = '' then
    json := '{"active":false}';
  OAuth2JsonResponse(aResponse, HTTP_SUCCESS, json);
end;

procedure TOAuth2Server.RegisterEndpoint(const aRequest: TOAuth2ServerRequest;
  out aResponse: TOAuth2ServerResponse);
var
  doc, res: TDocVariantData;
  redirects, grants, responses, scopes: TRawUtf8DynArray;
  method, name, scope, secret: RawUtf8;
  m, a: TOAuth2AuthMethod;
  g: TOAuth2GrantType;
  c: TOAuth2ClientInfo;
  present, found: boolean;
  i: PtrInt;

  procedure Fail(Error: TOAuth2Error; const Description: RawUtf8);
  begin
    ErrorResponse(aResponse, Error, Description);
  end;

begin
  if aRequest.Method <> 'POST' then
  begin
    NotAllowed(aResponse, 'POST');
    exit;
  end;
  if not IdemPChar(pointer(aRequest.ContentType), 'APPLICATION/JSON') or
     (length(aRequest.Body) > OAUTH2_REGISTER_MAX) or
     not doc.InitJson(aRequest.Body, JSON_FAST) or
     (doc.Kind <> dvObject) then
  begin
    Fail(oeInvalidClientMetadata, 'the client metadata is not a JSON object');
    exit;
  end;
  // redirect_uris: required, each one allowed on this server
  if not OAuth2JsonTexts(doc, 'redirect_uris', redirects, present) or
     (redirects = nil) or
     (length(redirects) > OAUTH2_REDIRECT_URIS_MAX) then
  begin
    Fail(oeInvalidRedirectUri, 'redirect_uris: 1 to 10 URIs are required');
    exit;
  end;
  for i := 0 to high(redirects) do
    if (OAuth2RedirectUriError(redirects[i]) <> '') or
       not OAuth2RedirectAllowed(fSettings.RedirectAllowlist, redirects[i]) then
    begin
      Fail(oeInvalidRedirectUri, 'redirect_uris: an URI is not allowed');
      exit;
    end;
  DeduplicateRawUtf8(redirects);
  // token_endpoint_auth_method: RFC 7591 2 default is client_secret_basic
  if not OAuth2JsonText(doc, 'token_endpoint_auth_method', method) then
  begin
    Fail(oeInvalidClientMetadata, 'token_endpoint_auth_method is not a string');
    exit;
  end;
  if method = '' then
    method := OAUTH2_AUTH_METHOD_TEXT[oamSecretBasic];
  found := false;
  m := oamNone;
  for a := low(a) to high(a) do
    if method = OAUTH2_AUTH_METHOD_TEXT[a] then
    begin
      m := a;
      found := true;
    end;
  if not found then
  begin
    Fail(oeInvalidClientMetadata, 'token_endpoint_auth_method: expected ' +
      'none, client_secret_basic or client_secret_post');
    exit;
  end;
  // grant_types: authorization_code, with or without refresh_token
  if not OAuth2JsonTexts(doc, 'grant_types', grants, present) then
  begin
    Fail(oeInvalidClientMetadata, 'grant_types is not an array of strings');
    exit;
  end;
  c.GrantTypes := [];
  if grants = nil then
    c.GrantTypes := [ogtAuthorizationCode, ogtRefreshToken]
  else
    for i := 0 to high(grants) do
      if grants[i] = OAUTH2_GRANT_TYPE_TEXT[ogtAuthorizationCode] then
        include(c.GrantTypes, ogtAuthorizationCode)
      else if grants[i] = OAUTH2_GRANT_TYPE_TEXT[ogtRefreshToken] then
        include(c.GrantTypes, ogtRefreshToken)
      else
      begin
        Fail(oeInvalidClientMetadata,
          'grant_types: only authorization_code and refresh_token');
        exit;
      end;
  if not (ogtAuthorizationCode in c.GrantTypes) then
  begin
    Fail(oeInvalidClientMetadata, 'grant_types must include authorization_code');
    exit;
  end;
  if not OAuth2JsonTexts(doc, 'response_types', responses, present) or
     (present and
      ((length(responses) <> 1) or
       (responses[0] <> 'code'))) then
  begin
    Fail(oeInvalidClientMetadata, 'response_types: only code is supported');
    exit;
  end;
  if not OAuth2JsonText(doc, 'client_name', name) or
     not OAuth2JsonText(doc, 'scope', scope) then
  begin
    Fail(oeInvalidClientMetadata, 'client_name and scope are strings');
    exit;
  end;
  name := TrimU(name);
  if (length(name) > OAUTH2_CLIENT_NAME_MAX) or
     OAuth2HasControlChar(name) or
     not IsValidUtf8(name) then
  begin
    Fail(oeInvalidClientMetadata, 'invalid client_name');
    exit;
  end;
  if not OAuth2ScopeSplit(scope, scopes) or
     ((fSettings.ScopesSupported <> nil) and
      not OAuth2ScopeSubset(scopes, fSettings.ScopesSupported)) then
  begin
    Fail(oeInvalidClientMetadata, 'scope: invalid or unsupported scope');
    exit;
  end;
  // the client: a random identifier, and a secret if confidential
  c.ClientId := OAuth2RandomToken(24);
  if m = oamNone then
  begin
    secret := '';
    c.SecretHash := '';
  end
  else
  begin
    secret := OAuth2RandomToken;
    c.SecretHash := OAuth2TokenHash(secret);
  end;
  c.AuthMethod := m;
  c.RedirectUris := redirects;
  c.Scopes := scopes;
  c.Name := name;
  c.IsDynamic := true;
  c.CreatedAt := GetNow;
  c.UsedAt := 0;
  c.DocumentFetchedAt := 0;
  c.DocumentExpiresAt := 0;
  if not fStore.AddClient(c) then
    raise EOAuth2Server.CreateUtf8('%: client not stored', [self]);
  fLog.Add.Log(sllInfo, 'OAuth2: client % registered (%) from %',
    [c.ClientId, method, aRequest.RemoteIP], self);
  // RFC 7591 3.2.1: the registered metadata
  grants := nil;
  for g := low(g) to high(g) do
    if g in c.GrantTypes then
      AddRawUtf8(grants, OAUTH2_GRANT_TYPE_TEXT[g]);
  res.InitFast;
  res.AddValue('client_id', RawUtf8ToVariant(c.ClientId));
  res.AddValue('client_id_issued_at', c.CreatedAt);
  if secret <> '' then
  begin
    res.AddValue('client_secret', RawUtf8ToVariant(secret));
    res.AddValue('client_secret_expires_at', 0);
  end;
  res.AddValue('redirect_uris', ScopesJson(redirects));
  res.AddValue('token_endpoint_auth_method', RawUtf8ToVariant(method));
  res.AddValue('grant_types', ScopesJson(grants));
  res.AddValue('response_types', _ArrFast(['code']));
  if name <> '' then
    res.AddValue('client_name', RawUtf8ToVariant(name));
  if scopes <> nil then
    res.AddValue('scope', RawUtf8ToVariant(OAuth2ScopeJoin(scopes)));
  OAuth2JsonResponse(aResponse, HTTP_CREATED, res.ToJson);
end;

function TOAuth2Server.GrantActive(const aGrantId: RawUtf8): boolean;
var
  g: TOAuth2Grant;
begin
  result := (aGrantId <> '') and
            fStore.GetGrant(aGrantId, g) and
            not g.Revoked and
            (GetNow < g.ExpiresAt);
end;

function TOAuth2Server.RevokeGrant(const aGrantId: RawUtf8): boolean;
begin
  result := (aGrantId <> '') and
            fStore.RevokeGrant(aGrantId);
  if result and
     Assigned(fOnGrantRevoked) then
    fOnGrantRevoked(aGrantId);
end;

function TOAuth2Server.SubjectGrants(
  const aSubject: RawUtf8): TOAuth2GrantDynArray;
var
  i, n: PtrInt;
  now: TUnixTime;
begin
  result := fStore.SubjectGrants(aSubject);
  now := GetNow;
  n := 0;
  for i := 0 to high(result) do
    if now < result[i].ExpiresAt then
    begin
      if n <> i then
        result[n] := result[i];
      inc(n);
    end;
  if n <> length(result) then
    SetLength(result, n);
end;

function TOAuth2Server.RevokeSubjectGrant(const aSubject,
  aGrantId: RawUtf8): boolean;
var
  g: TOAuth2Grant;
begin
  result := (aSubject <> '') and
            (aGrantId <> '') and
            fStore.GetGrant(aGrantId, g) and
            (g.Subject = aSubject) and
            RevokeGrant(aGrantId);
end;

procedure TOAuth2Server.Purge;
var
  now, idle: TUnixTime;
begin
  now := GetNow;
  idle := 0;
  if fSettings.DynamicClientIdleSeconds > 0 then
    idle := now - fSettings.DynamicClientIdleSeconds;
  fStore.Purge(now, idle);
end;

function TOAuth2Server.NewResourceServer(const aResource: RawUtf8;
  const aScopesSupported: array of RawUtf8): TOAuth2ResourceServer;
var
  audience: RawUtf8;
begin
  if not ResolveResource(aResource, audience) then
    raise EOAuth2Server.CreateUtf8('%.NewResourceServer: unknown resource %',
      [self, aResource]);
  result := TOAuth2ResourceServer.Create(fIssuer, audience, fJwt,
    aScopesSupported, {owned=}false);
  result.OnGrantActive := GrantActive;
  result.Clock := fClock;
end;


{ ************ TOAuth2ResourceServer }

constructor TOAuth2ResourceServer.Create(const aIssuer, aResource: RawUtf8;
  aJwt: TJwtAbstract; const aScopesSupported: array of RawUtf8;
  aOwnJwt: boolean; aGrantCacheSeconds: integer);
var
  origin, path: RawUtf8;
  doc: TDocVariantData;
begin
  inherited Create;
  fJwt := aJwt;
  fOwnJwt := aOwnJwt;
  if (fJwt = nil) or
     (fJwt.Claims <> []) or
     IdemPropNameU(fJwt.Algorithm, 'none') then
    raise EOAuth2Server.CreateUtf8('%.Create: invalid TJwtAbstract', [self]);
  fJwt.Options := fJwt.Options + [joAllowUnexpectedClaims];
  fIssuer := aIssuer;
  while (fIssuer <> '') and
        (fIssuer[length(fIssuer)] = '/') do
    SetLength(fIssuer, length(fIssuer) - 1);
  fResource := aResource;
  if not SplitUrl(fResource, origin, path) then
    raise EOAuth2Server.CreateUtf8('%.Create: invalid resource %',
      [self, aResource]);
  // RFC 9728 3.1: the well-known path inserted before the resource path
  fMetadataPath := OAUTH2_WELL_KNOWN_RESOURCE + path;
  fMetadataUrl := origin + fMetadataPath;
  fScopesSupported := ToDynArray(aScopesSupported);
  doc.InitFast;
  doc.AddValue('resource', RawUtf8ToVariant(fResource));
  doc.AddValue('authorization_servers', _ArrFast([fIssuer]));
  if fScopesSupported <> nil then
    doc.AddValue('scopes_supported', ScopesJson(fScopesSupported));
  doc.AddValue('bearer_methods_supported', _ArrFast(['header']));
  fMetadata := doc.ToJson;
  fCacheSeconds := aGrantCacheSeconds;
  fCacheSafe.Init;
  fCacheHash.InitSpecific(TypeInfo(TOAuth2GrantCacheEntryDynArray), fCache,
    ptRawUtf8, @fCacheCount);
end;

destructor TOAuth2ResourceServer.Destroy;
begin
  if fOwnJwt then
    fJwt.Free;
  inherited Destroy;
end;

function TOAuth2ResourceServer.GetNow: TUnixTime;
begin
  if Assigned(fClock) then
    result := fClock
  else
    result := UnixTimeUtc;
end;

procedure TOAuth2ResourceServer.CacheGrant(const GrantId: RawUtf8;
  Active: boolean; Now: TUnixTime);
var
  i: PtrInt;
  added: boolean;
begin
  if fCacheSeconds <= 0 then
    exit;
  fCacheSafe.Lock;
  try
    // purge the stale entries at most once per cache delay
    if Now >= fCachePurge then
    begin
      PurgeExpired(fCacheHash, PtrInt(@PGrantCacheEntry(nil)^.ExpiresAt), Now);
      fCachePurge := Now + fCacheSeconds;
    end;
    i := fCacheHash.FindHashedForAdding(GrantId, added);
    if Active and
       not added and
       not fCache[i].Active and
       (Now < fCache[i].ExpiresAt) then
      // a grant is never active again: GrantRevoked() was called while
      // OnGrantActive was being asked, and its answer came first
      exit;
    fCache[i].GrantId := GrantId;
    fCache[i].ExpiresAt := Now + fCacheSeconds;
    fCache[i].Active := Active;
  finally
    fCacheSafe.UnLock;
  end;
end;

function TOAuth2ResourceServer.IsGrantActive(const GrantId: RawUtf8): boolean;
var
  i: PtrInt;
  now: TUnixTime;
begin
  now := GetNow;
  if fCacheSeconds > 0 then
  begin
    fCacheSafe.Lock;
    try
      // an entry is trusted only until its own deadline
      i := fCacheHash.FindHashed(GrantId);
      if (i >= 0) and
         (now < fCache[i].ExpiresAt) then
      begin
        result := fCache[i].Active;
        exit;
      end;
    finally
      fCacheSafe.UnLock;
    end;
  end;
  result := fOnGrantActive(GrantId); // outside the lock
  CacheGrant(GrantId, result, now);
end;

procedure TOAuth2ResourceServer.GrantRevoked(const aGrantId: RawUtf8);
begin
  CacheGrant(aGrantId, {active=}false, GetNow);
end;

function TOAuth2ResourceServer.Verify(const aAuthorization: RawUtf8;
  const aRequiredScopes: array of RawUtf8;
  out aToken: TOAuth2AccessToken): TOAuth2Error;
var
  token: RawUtf8;
  i, b, e: PtrInt;
begin
  result := oeInvalidRequest;
  if not IdemPChar(pointer(aAuthorization), 'BEARER ') then
    exit;
  // RFC 6750 2.1: spaces around the token, and nothing else
  b := 8;
  e := length(aAuthorization);
  while (b <= e) and
        (aAuthorization[b] = ' ') do
    inc(b);
  while (e >= b) and
        (aAuthorization[e] = ' ') do
    dec(e);
  token := copy(aAuthorization, b, e - b + 1);
  if token = '' then
    exit;
  result := oeInvalidToken;
  if not DecodeAccessToken(fJwt, token, fIssuer, GetNow, aToken) or
     (aToken.Audience <> fResource) or
     (Assigned(fOnGrantActive) and
      not IsGrantActive(aToken.GrantId)) then
    exit;
  result := oeInsufficientScope;
  for i := 0 to high(aRequiredScopes) do
    if FindRawUtf8(aToken.Scopes, aRequiredScopes[i]) < 0 then
      exit;
  result := oeNone;
end;

function TOAuth2ResourceServer.WwwAuthenticate(aError: TOAuth2Error;
  const aRequiredScopes: array of RawUtf8): RawUtf8;
var
  scope: RawUtf8;
begin
  // RFC 6750 3 + RFC 9728 5.1: no error code if no token was sent
  result := 'Bearer resource_metadata="' + fMetadataUrl + '"';
  case aError of
    oeInvalidToken:
      result := result + ', error="invalid_token", error_description=' +
        '"The access token is invalid, expired or revoked"';
    oeInsufficientScope:
      result := result + ', error="insufficient_scope", error_description=' +
        '"The access token lacks a required scope"';
  end;
  scope := OAuth2ScopeJoin(ToDynArray(aRequiredScopes));
  if scope <> '' then
    result := result + ', scope="' + scope + '"';
end;

function TOAuth2ResourceServer.VerifyRequest(Ctxt: THttpServerRequestAbstract;
  const aRequiredScopes: array of RawUtf8;
  out aToken: TOAuth2AccessToken): cardinal;
var
  auth: RawUtf8;
  err: TOAuth2Error;
  resp: TOAuth2ServerResponse;
begin
  // sent twice: no bearer token is trusted
  GetAuthorization(Ctxt.InHeaders, auth);
  err := Verify(auth, aRequiredScopes, aToken);
  if err = oeNone then
  begin
    result := HTTP_SUCCESS;
    exit;
  end;
  if err = oeInsufficientScope then
    OAuth2JsonResponse(resp, HTTP_FORBIDDEN, OAuth2ErrorJson(err),
      'WWW-Authenticate: ' + WwwAuthenticate(err, aRequiredScopes))
  else if err = oeInvalidToken then
    OAuth2JsonResponse(resp, HTTP_UNAUTHORIZED, OAuth2ErrorJson(err),
      'WWW-Authenticate: ' + WwwAuthenticate(err, aRequiredScopes))
  else
    OAuth2JsonResponse(resp, HTTP_UNAUTHORIZED,
      '{"error":"unauthorized","error_description":"a bearer token is required"}',
      'WWW-Authenticate: ' + WwwAuthenticate(err, aRequiredScopes));
  result := OAuth2ResponseToContext(resp, Ctxt);
end;

function TOAuth2ResourceServer.Request(Ctxt: THttpServerRequestAbstract): cardinal;
var
  path: RawUtf8;
  q: PtrInt;
begin
  path := Ctxt.Url;
  q := PosExChar('?', path);
  if q > 0 then
    SetLength(path, q - 1);
  if (path <> fMetadataPath) or
     (Ctxt.Method <> 'GET') then
  begin
    result := HTTP_NOTFOUND;
    exit;
  end;
  Ctxt.OutContent := fMetadata;
  Ctxt.OutContentType := OAUTH2_JSON;
  result := HTTP_SUCCESS;
end;


end.
