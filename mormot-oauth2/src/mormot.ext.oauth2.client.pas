unit mormot.ext.oauth2.client;

// -----------------------------------------------------------------------------
// OAuth 2.1 client - pure mORMot 2, provider-agnostic
// - RFC 8414 discovery, authorization code flow with PKCE S256 (RFC 7636),
// RFC 9207 "iss" check, refresh and client credentials grants, RFC 7009
// revocation, RFC 7662 introspection, RFC 7591 dynamic registration, RFC 8707
// resource indicators,
// a thread-safe token holder and a RFC 8252 loopback redirect receiver
// -----------------------------------------------------------------------------

{$I mormot.defines.inc}

interface

uses
  sysutils,
  classes,
  mormot.core.base,
  mormot.core.os,
  mormot.core.unicode,
  mormot.core.text,
  mormot.core.buffers,
  mormot.core.data,
  mormot.core.json,
  mormot.core.variants,
  mormot.net.sock,
  mormot.net.http,
  mormot.net.client,
  mormot.net.server,
  mormot.ext.oauth2;


{ ************ HTTP transport }

type
  /// the HTTP transport of TOAuth2Client - injectable, e.g. for tests
  // - implementations should raise an exception if the server is not reached
  IOAuth2Http = interface
    ['{5D0B8E8A-1C7E-4B53-9F0F-6A3E2C4B7D11}']
    /// send one HTTP request and return the HTTP status and response body
    // - Method is 'GET' or 'POST', Url an absolute https:// (or loopback
    // http://) URL, Header some extra CRLF-separated header lines (may be '')
    // and Body/ContentType the request body (both '' for a GET)
    function Send(const Method, Url, Header, Body, ContentType: RawUtf8;
      out Response: RawUtf8): integer;
  end;

  /// the default IOAuth2Http, on mormot.net.client THttpClientSocket
  // - the TLS certificate of the server is always validated
  // - sends 'Accept: application/json', never follows any redirection (a 3xx
  // is returned as such), bounds the response size, and has a timeout
  // - never logs anything: request bodies and headers carry secrets
  // - thread-safe: each Send() uses its own connection
  TOAuth2Http = class(TInterfacedObject, IOAuth2Http)
  protected
    fTimeoutMS: integer;
    fMaxBodySize: integer;
    fUserAgent: RawUtf8;
  public
    /// initialize the transport
    // - aTimeoutMS applies to the connection and to each socket operation
    // - a response larger than aMaxBodySize bytes is an error
    constructor Create(aTimeoutMS: integer = 10000;
      aMaxBodySize: integer = 1 shl 20); reintroduce;
    /// IOAuth2Http implementation
    function Send(const Method, Url, Header, Body, ContentType: RawUtf8;
      out Response: RawUtf8): integer;
    /// the User-Agent header value, 'mORMot-OAuth2' by default
    property UserAgent: RawUtf8
      read fUserAgent write fUserAgent;
  end;


{ ************ OAuth 2.1 client }

type
  /// how the client authenticates to the token, revocation and introspection
  // endpoints
  // - ocaDefault: ocaNone without ClientSecret, else ocaSecretBasic - or
  // ocaSecretPost when the server metadata only lists "client_secret_post"
  // - ocaNone: a public client, which sends its client_id in the body
  // - ocaSecretBasic: "client_secret_basic", an HTTP Basic Authorization
  // - ocaSecretPost: "client_secret_post", client_id and client_secret in
  // the request body
  TOAuth2ClientAuth = (
    ocaDefault,
    ocaNone,
    ocaSecretBasic,
    ocaSecretPost);

  /// the settings of a TOAuth2Client
  // - the endpoints may be set by hand, or by TOAuth2Client.Discover
  // - every endpoint must be https://, or http:// on a loopback host
  TOAuth2ClientConfig = record
    /// the client identifier, as registered at the authorization server
    ClientId: RawUtf8;
    /// the client secret of a confidential client, '' for a public client
    ClientSecret: SpiUtf8;
    /// how to authenticate to the token endpoint
    Auth: TOAuth2ClientAuth;
    /// the expected issuer identifier of the authorization server
    // - checked against the discovered metadata and the RFC 9207 "iss"
    // parameter of the authorization response
    Issuer: RawUtf8;
    /// the authorization endpoint, opened in the browser
    AuthorizationEndpoint: RawUtf8;
    /// the token endpoint
    TokenEndpoint: RawUtf8;
    /// the RFC 7009 revocation endpoint, if any
    RevocationEndpoint: RawUtf8;
    /// the RFC 7662 introspection endpoint, if any
    IntrospectionEndpoint: RawUtf8;
    /// the RFC 7591 registration endpoint, if any
    RegistrationEndpoint: RawUtf8;
    /// the default redirect URI of the authorization code flow
    RedirectUri: RawUtf8;
    /// the default scope, space-separated
    Scope: RawUtf8;
    /// optional RFC 8707 resource indicator, sent with the authorization and
    // token requests
    Resource: RawUtf8;
    /// some extra url-encoded parameters appended to the authorization URL,
    // e.g. 'prompt=consent' - BeginAuthorization refuses a parameter it sets
    // itself (state, code_challenge, redirect_uri...)
    ExtraAuthorizeParams: RawUtf8;
    /// true if the server sends the RFC 9207 "iss" authorization response
    // parameter - set by Discover from its metadata
    IssParameterSupported: boolean;
  end;

  /// what BeginAuthorization returns: the URL to open and the values to keep
  // until CompleteAuthorization - State and CodeVerifier are secrets
  TOAuth2Authorization = record
    /// the authorization URL, to open in the browser of the user
    Url: RawUtf8;
    /// the random "state" value, checked by CompleteAuthorization
    State: RawUtf8;
    /// the PKCE code_verifier, sent with the code exchange
    CodeVerifier: RawUtf8;
    /// the redirect URI sent with this request, sent again with the exchange
    RedirectUri: RawUtf8;
  end;

  /// the result of a RFC 7591 dynamic client registration
  TOAuth2Registration = record
    /// the issued client_id
    ClientId: RawUtf8;
    /// the issued client_secret, '' for a public client
    ClientSecret: SpiUtf8;
    /// when the client secret expires, as Unix time - 0 if it never expires
    ClientSecretExpiresAt: Int64;
    /// the "token_endpoint_auth_method" registered by the server
    TokenEndpointAuthMethod: RawUtf8;
    /// the RFC 7592 registration access token, if any
    RegistrationAccessToken: SpiUtf8;
    /// the RFC 7592 client configuration endpoint, if any
    RegistrationClientUri: RawUtf8;
    /// the whole JSON response
    Json: RawUtf8;
  end;

  /// a decoded RFC 7662 introspection response
  // - for an inactive token, Active is false and the other members are void
  // - TokenType is 'Bearer' for an access token of TOAuth2Server, and '' for
  // a refresh token: a resource server accepts a token only if it is active,
  // of TokenType 'Bearer' and its Audience lists the resource
  TOAuth2Introspection = record
    /// true if the token is currently active
    Active: boolean;
    /// the "scope" member, space-separated
    Scope: RawUtf8;
    /// the "client_id" member
    ClientId: RawUtf8;
    /// the "sub" member
    Subject: RawUtf8;
    /// the "aud" member, a string or an array of strings
    Audience: TRawUtf8DynArray;
    /// the "iss" member
    Issuer: RawUtf8;
    /// the "exp" member, as Unix time - 0 if not sent
    ExpiresAt: TUnixTime;
    /// the "iat" member, as Unix time - 0 if not sent
    IssuedAt: TUnixTime;
    /// the "token_type" member
    TokenType: RawUtf8;
    /// the "jti" member
    Jti: RawUtf8;
  end;

  /// a generic OAuth 2.1 client
  // - authorization code flow with PKCE S256 only, refresh token and client
  // credentials grants, revocation, dynamic registration and discovery
  // - every error raises EOAuth2: the server errors keep their RFC 6749
  // "error" code, description and HTTP status
  // - Discover, ApplyMetadata and Register change the configuration and are
  // to be called during setup; the other methods are thread-safe
  // - secrets (client secret, codes, verifiers, tokens) are never logged
  TOAuth2Client = class(TSynPersistent)
  protected
    fConfig: TOAuth2ClientConfig;
    fHttp: IOAuth2Http;
    fMetadata: RawUtf8;
    fTokenPostOnly: boolean;
    fRevokePostOnly: boolean;
    fIntrospectPostOnly: boolean;
    procedure CheckEndpoint(const Url, What: RawUtf8);
    function EffectiveAuth(PostOnly: boolean): TOAuth2ClientAuth;
    function Call(const Method, Url, Header, Body, ContentType,
      What: RawUtf8; out Response: RawUtf8): integer;
    procedure AddClientAuth(var Body, Header: RawUtf8; PostOnly: boolean);
    function AuthenticatedPost(const Url, What: RawUtf8;
      const Params: array of RawUtf8; PostOnly: boolean;
      out Response: RawUtf8): integer;
    procedure CheckResponse(const aAuthorization: TOAuth2Authorization;
      const aState, aIss: RawUtf8);
    function TokenRequest(const Params: array of RawUtf8;
      const What: RawUtf8): TOAuth2TokenResponse;
  public
    /// initialize the client from its settings
    // - aHttp is the transport, a new TOAuth2Http if nil
    constructor Create(const aConfig: TOAuth2ClientConfig;
      const aHttp: IOAuth2Http = nil); reintroduce;
    /// finalize the client, erasing its secret from memory
    destructor Destroy; override;
    /// load the RFC 8414 metadata of an issuer and set the endpoints from it
    // - aIssuer is Config.Issuer if ''
    // - tries the RFC 8414 well-known URL, then the OpenID Connect one
    // - refuses metadata whose "issuer" is not exactly aIssuer, or whose
    // "code_challenge_methods_supported" does not include S256
    procedure Discover(const aIssuer: RawUtf8 = '');
    /// apply some RFC 8414 metadata JSON, e.g. from a cache - as Discover does
    procedure ApplyMetadata(const aIssuer, aJson: RawUtf8);
    /// start an authorization code flow with PKCE S256
    // - aScope and aRedirectUri default to Config.Scope and Config.RedirectUri
    // - keep the result (State and CodeVerifier are secrets) until the
    // redirection comes back, then call CompleteAuthorization
    function BeginAuthorization(const aScope: RawUtf8 = '';
      const aRedirectUri: RawUtf8 = ''): TOAuth2Authorization;
    /// finish an authorization code flow from the query of the redirection
    // - checks "state" (constant time) and "iss" (RFC 9207), raises EOAuth2
    // for an "error" response, then exchanges the code for tokens
    function CompleteAuthorization(const aAuthorization: TOAuth2Authorization;
      const aRedirectQuery: RawUtf8): TOAuth2TokenResponse; overload;
    /// finish an authorization code flow from its decoded parameters
    // - aIss is '' if the redirection had no "iss" parameter
    // - use the other overload when the redirection may carry an "error"
    function CompleteAuthorization(const aAuthorization: TOAuth2Authorization;
      const aCode, aState, aIss: RawUtf8): TOAuth2TokenResponse; overload;
    /// exchange an authorization code at the token endpoint
    // - prefer CompleteAuthorization, which checks state and iss first
    function ExchangeCode(const aCode, aCodeVerifier,
      aRedirectUri: RawUtf8): TOAuth2TokenResponse;
    /// use a refresh token to get a new access token
    // - when the response has no new refresh token, the result keeps
    // aRefreshToken (RFC 6749 6); store the result in all cases, since the
    // server may rotate the refresh token
    function Refresh(const aRefreshToken: RawUtf8;
      const aScope: RawUtf8 = ''): TOAuth2TokenResponse;
    /// the client credentials grant, for a confidential client
    // - aScope defaults to Config.Scope
    function ClientCredentials(const aScope: RawUtf8 = ''): TOAuth2TokenResponse;
    /// revoke an access or refresh token (RFC 7009)
    // - aTokenTypeHint may be 'access_token' or 'refresh_token'
    procedure Revoke(const aToken: RawUtf8; const aTokenTypeHint: RawUtf8 = '');
    /// introspect an access or refresh token (RFC 7662)
    // - aTokenTypeHint may be 'access_token' or 'refresh_token'
    // - the client authenticates as on the token endpoint: the server only
    // answers confidential clients it allows to introspect
    // - an empty aToken returns an inactive result without any request
    function Introspect(const aToken: RawUtf8;
      const aTokenTypeHint: RawUtf8 = ''): TOAuth2Introspection;
    /// register this client dynamically (RFC 7591)
    // - aMetadataJson is the client metadata, e.g.
    // ! {"client_name":"My App","redirect_uris":["http://127.0.0.1/callback"],
    // !  "token_endpoint_auth_method":"none"}
    // - on success, Config.ClientId, ClientSecret and Auth are set from the
    // response
    function Register(const aMetadataJson: RawUtf8;
      const aInitialAccessToken: RawUtf8 = ''): TOAuth2Registration;
    /// the current settings
    property Config: TOAuth2ClientConfig
      read fConfig;
    /// the metadata JSON applied by Discover or ApplyMetadata, '' if none
    property Metadata: RawUtf8
      read fMetadata;
  end;


{ ************ Thread-safe token holder }

type
  TOAuth2TokenHolder = class;

  /// event called with the new tokens after each renewal, e.g. to persist them
  // - ExpiresAt is the Unix time of the access token expiration, 0 if unknown
  TOnOAuth2Token = procedure(Sender: TOAuth2TokenHolder;
    const Token: TOAuth2TokenResponse; ExpiresAt: TUnixTime) of object;

  /// keep the tokens of one grant and renew the access token when needed
  // - AccessToken renews it with the refresh token, or with the client
  // credentials grant if ClientCredentials is set, when it expires within
  // RefreshSkew seconds - at most half of its lifetime; a token which can not
  // be renewed is used until its actual expiration
  // - thread-safe once set up: one renewal at a time, concurrent callers wait
  // for it; the properties are to be set before any concurrent use
  TOAuth2TokenHolder = class(TSynPersistent)
  protected
    fClient: TOAuth2Client;
    fOwnClient: boolean;
    fSafe: TOSLock;
    fToken: TOAuth2TokenResponse;
    fExpiresAt: TUnixTime;
    fLifetime: integer;
    fInvalid: boolean;
    fRefreshSkew: integer;
    fClientCredentials: boolean;
    fScope: RawUtf8;
    fOnRenewed: TOnOAuth2Token;
    procedure SetTokenLocked(const aToken: TOAuth2TokenResponse;
      aExpiresAt: TUnixTime);
    function NeedsRenewal: boolean;
    procedure Renew;
  public
    /// initialize the holder for a client - owned if aOwnClient is true
    constructor Create(aClient: TOAuth2Client;
      aOwnClient: boolean = false); reintroduce;
    /// finalize the holder, erasing the tokens from memory
    destructor Destroy; override;
    /// set the current tokens, e.g. from CompleteAuthorization or storage
    // - aExpiresAt is computed from aToken.ExpiresIn if 0
    procedure SetToken(const aToken: TOAuth2TokenResponse;
      aExpiresAt: TUnixTime = 0);
    /// a valid access token, renewed first if needed
    // - raises EOAuth2 if it can not be renewed; after an "invalid_grant",
    // the tokens are cleared
    function AccessToken: RawUtf8;
    /// a copy of the current tokens and their expiration, e.g. to store them
    // - returns false if there is no token
    function GetToken(out aToken: TOAuth2TokenResponse;
      out aExpiresAt: TUnixTime): boolean;
    /// force a renewal on the next AccessToken call, e.g. after a 401
    procedure Invalidate;
    /// erase the tokens
    procedure Clear;
    /// renew the access token when it expires within this number of
    // seconds - 60 by default, capped to half of the token lifetime
    property RefreshSkew: integer
      read fRefreshSkew write fRefreshSkew;
    /// renew with the client credentials grant when there is no refresh token
    property ClientCredentials: boolean
      read fClientCredentials write fClientCredentials;
    /// the scope requested at renewal, '' for the scope of the grant
    property Scope: RawUtf8
      read fScope write fScope;
    /// called with the new tokens after each renewal, within the lock
    property OnRenewed: TOnOAuth2Token
      read fOnRenewed write fOnRenewed;
    /// the associated client
    property Client: TOAuth2Client
      read fClient;
  end;


{ ************ Loopback redirect receiver (RFC 8252 7.3) }

type
  /// a tiny HTTP server on 127.0.0.1, receiving one authorization redirection
  // - for native and command line applications: create it, use RedirectUri
  // with BeginAuthorization, open the URL in a browser, then WaitFor
  // - only GET on the exact Path is accepted, and only once
  TOAuth2LoopbackReceiver = class(TSynPersistent)
  protected
    fServer: THttpServer;
    fPath: RawUtf8;
    fPort: RawUtf8;
    fRedirectUri: RawUtf8;
    fQuery: RawUtf8;
    fResponseHtml: RawUtf8;
    fReceived: TSynEvent;
    fSafe: TLightLock;
    fDone: boolean;
    function OnRequest(Ctxt: THttpServerRequestAbstract): cardinal;
    procedure OnResponded(var Context: TOnHttpServerAfterResponseContext);
  public
    /// bind 127.0.0.1 on aPort - '0' for an ephemeral port
    // - aPath is the path of the redirect URI, '/callback' by default
    // - raise an exception if the port can not be bound
    constructor Create(const aPort: RawUtf8 = '0';
      const aPath: RawUtf8 = '/callback'); reintroduce;
    /// stop the server
    destructor Destroy; override;
    /// wait for the redirection, up to aTimeoutMS milliseconds
    // - returns true and its query (without '?') in aQuery, false on timeout
    // - the browser already has its answer: this instance can be freed at once
    function WaitFor(aTimeoutMS: integer; out aQuery: RawUtf8): boolean;
    /// the redirect URI, e.g. 'http://127.0.0.1:51234/callback'
    property RedirectUri: RawUtf8
      read fRedirectUri;
    /// the bound TCP port
    property Port: RawUtf8
      read fPort;
    /// the HTML page answered to the browser
    property ResponseHtml: RawUtf8
      read fResponseHtml write fResponseHtml;
  end;


implementation


{ ************ HTTP transport }

type
  /// a memory stream raising an exception past a maximum size
  TOAuth2BoundedStream = class(TRawByteStringStream)
  protected
    fMax: Int64;
  public
    function Write(const Buffer; Count: Longint): Longint; override;
  end;

function TOAuth2BoundedStream.Write(const Buffer; Count: Longint): Longint;
begin
  if Position + Count > fMax then
    raise EOAuth2.CreateOAuth2(oeServerError,
      OAUTH2_ERROR_TEXT[oeServerError], 'response too large', 0);
  result := inherited Write(Buffer, Count);
end;

constructor TOAuth2Http.Create(aTimeoutMS, aMaxBodySize: integer);
begin
  inherited Create;
  fTimeoutMS := aTimeoutMS;
  fMaxBodySize := aMaxBodySize;
  fUserAgent := 'mORMot-OAuth2';
end;

function TOAuth2Http.Send(const Method, Url, Header, Body, ContentType: RawUtf8;
  out Response: RawUtf8): integer;
var
  uri: TUri;
  tls: TNetTlsContext;
  sock: THttpClientSocket;
  outstream: TOAuth2BoundedStream;
begin
  if not uri.From(Url) then
    raise EOAuth2.CreateOAuth2(oeInvalidRequest,
      OAUTH2_ERROR_TEXT[oeInvalidRequest], 'invalid URL', 0);
  InitNetTlsContext(tls); // IgnoreCertificateErrors = false
  outstream := TOAuth2BoundedStream.Create('');
  try
    outstream.fMax := fMaxBodySize;
    sock := THttpClientSocket.OpenUri(uri, Url, '', fTimeoutMS, @tls);
    try
      sock.RedirectMax := 0; // never follow a redirection
      sock.UserAgent := fUserAgent;
      sock.Http.ContentMaxSize := fMaxBodySize; // chunked responses
      sock.Accept := JSON_CONTENT_TYPE;
      result := sock.Request(uri.Address, Method, 0, Header, Body,
        ContentType, false, nil, outstream);
      Response := outstream.DataString;
    finally
      sock.Free;
    end;
  finally
    outstream.Free;
  end;
end;


{ ************ OAuth 2.1 client }

const
  FORM_CONTENT_TYPE = 'application/x-www-form-urlencoded';

/// a server text, bounded and without control characters, for an exception
function SafeText(const Text: RawUtf8; MaxLen: PtrInt = 256): RawUtf8;
var
  i: PtrInt;
begin
  result := copy(Text, 1, MaxLen);
  for i := 1 to length(result) do
    if (result[i] < ' ') or
       (result[i] = #127) then
      result[i] := '?';
end;

procedure RaiseOAuth2(Error: TOAuth2Error; const Description: RawUtf8;
  Status: integer = 0);
begin
  raise EOAuth2.CreateOAuth2(Error, OAUTH2_ERROR_TEXT[Error], Description,
    Status);
end;

/// raise EOAuth2 from an error response of an endpoint
procedure RaiseResponse(Status: integer; const Body, What: RawUtf8);
var
  doc: TDocVariantData;
  err, desc: RawUtf8;
  e: TOAuth2Error;
begin
  if doc.InitJson(Body, JSON_FAST) and
     (doc.Kind = dvObject) then
  begin
    err := SafeText(doc.U['error'], 64);
    desc := SafeText(doc.U['error_description']);
  end;
  if err = '' then
    RaiseOAuth2(oeServerError, FormatUtf8('% failed with HTTP %',
      [What, Status]), Status);
  e := OAuth2ErrorFromText(err);
  raise EOAuth2.CreateOAuth2(e, err, desc, Status);
end;

function IsLoopbackServer(const Server: RawUtf8): boolean;
begin
  result := (Server = '127.0.0.1') or
            (Server = '::1') or
            (Server = '[::1]') or
            IdemPropNameU(Server, 'localhost');
end;

constructor TOAuth2Client.Create(const aConfig: TOAuth2ClientConfig;
  const aHttp: IOAuth2Http);
begin
  inherited Create;
  fConfig := aConfig;
  fHttp := aHttp;
  if fHttp = nil then
    fHttp := TOAuth2Http.Create;
end;

destructor TOAuth2Client.Destroy;
begin
  FillZero(fConfig.ClientSecret);
  inherited Destroy;
end;

procedure TOAuth2Client.CheckEndpoint(const Url, What: RawUtf8);
var
  uri: TUri;
begin
  if Url = '' then
    RaiseOAuth2(oeInvalidRequest, FormatUtf8('no % endpoint', [What]));
  if not uri.From(Url) or
     (PosExChar('#', Url) > 0) or
     not (IdemPChar(pointer(Url), 'HTTPS://') or
          (IdemPChar(pointer(Url), 'HTTP://') and
           IsLoopbackServer(uri.Server))) then
    RaiseOAuth2(oeInvalidRequest, FormatUtf8('% endpoint is not https', [What]));
end;

function TOAuth2Client.EffectiveAuth(PostOnly: boolean): TOAuth2ClientAuth;
begin
  result := fConfig.Auth;
  if result = ocaDefault then
    if fConfig.ClientSecret = '' then
      result := ocaNone
    else if PostOnly then
      result := ocaSecretPost
    else
      result := ocaSecretBasic;
end;

function TOAuth2Client.Call(const Method, Url, Header, Body, ContentType,
  What: RawUtf8; out Response: RawUtf8): integer;
begin
  CheckEndpoint(Url, What);
  try
    result := fHttp.Send(Method, Url, Header, Body, ContentType, Response);
  except
    on E: Exception do
      raise EOAuth2.CreateOAuth2(oeTemporarilyUnavailable,
        OAUTH2_ERROR_TEXT[oeTemporarilyUnavailable],
        FormatUtf8('% request failed: % %',
          [What, E.ClassType, SafeText(StringToUtf8(E.Message))]), 0);
  end;
end;

procedure TOAuth2Client.AddClientAuth(var Body, Header: RawUtf8;
  PostOnly: boolean);
var
  auth: TOAuth2ClientAuth;
  basic: RawUtf8;
begin
  if fConfig.ClientId = '' then
    RaiseOAuth2(oeInvalidClient, 'no client_id');
  auth := EffectiveAuth(PostOnly);
  if (auth <> ocaNone) and
     (fConfig.ClientSecret = '') then
    RaiseOAuth2(oeInvalidClient, 'no client_secret');
  case auth of
    ocaNone:
      Body := Body + '&client_id=' + UrlEncode(fConfig.ClientId);
    ocaSecretBasic:
      begin
        // RFC 6749 2.3.1: the form-encoded client_id and secret
        basic := UrlEncode(fConfig.ClientId) + ':' +
                 UrlEncode(fConfig.ClientSecret);
        Header := 'Authorization: Basic ' + BinToBase64(basic);
        FillZero(basic);
      end;
    ocaSecretPost:
      Body := Body + '&client_id=' + UrlEncode(fConfig.ClientId) +
              '&client_secret=' + UrlEncode(fConfig.ClientSecret);
  end;
end;

function TOAuth2Client.AuthenticatedPost(const Url, What: RawUtf8;
  const Params: array of RawUtf8; PostOnly: boolean;
  out Response: RawUtf8): integer;
var
  body, header: RawUtf8;
begin
  body := OAuth2Form(Params);
  header := '';
  try
    AddClientAuth(body, header, PostOnly);
    result := Call('POST', Url, header, body, FORM_CONTENT_TYPE, What, Response);
  finally
    FillZero(body);
    FillZero(header);
  end;
end;

function TOAuth2Client.TokenRequest(const Params: array of RawUtf8;
  const What: RawUtf8): TOAuth2TokenResponse;
var
  response, desc: RawUtf8;
  status: integer;
  err: TOAuth2Error;
begin
  status := AuthenticatedPost(fConfig.TokenEndpoint, What, Params,
    fTokenPostOnly, response);
  try
    if status <> HTTP_SUCCESS then
      RaiseResponse(status, response, What);
    err := OAuth2ParseTokenJson(response, result, desc);
    if err <> oeNone then
      RaiseOAuth2(err, SafeText(desc), status);
    if result.TokenType = '' then
      RaiseOAuth2(oeServerError, 'no token_type in the response', status);
    if not IdemPropNameU(result.TokenType, 'Bearer') then
      RaiseOAuth2(oeUnsupportedTokenType, 'unsupported token_type ' +
        SafeText(result.TokenType, 32), status);
    result.TokenType := 'Bearer';
  finally
    FillZero(response);
  end;
end;

procedure TOAuth2Client.Discover(const aIssuer: RawUtf8);
var
  issuer, url, response: RawUtf8;
  status: integer;
begin
  issuer := aIssuer;
  if issuer = '' then
    issuer := fConfig.Issuer;
  CheckEndpoint(issuer, 'issuer');
  if PosExChar('?', issuer) > 0 then
    RaiseOAuth2(oeInvalidRequest, 'an issuer has no query');
  // RFC 8414 3.1: the well-known path inserted before the issuer path
  url := OAuth2MetadataUrl(issuer);
  status := Call('GET', url, '', '', '', 'metadata', response);
  if status <> HTTP_SUCCESS then
  begin
    // OpenID Connect Discovery 1.0 4: the well-known path appended
    url := issuer;
    while (url <> '') and
          (url[length(url)] = '/') do
      SetLength(url, length(url) - 1);
    url := url + OAUTH2_WELL_KNOWN_OPENID;
    status := Call('GET', url, '', '', '', 'metadata', response);
    if status <> HTTP_SUCCESS then
      RaiseOAuth2(oeServerError, FormatUtf8('no metadata for % (HTTP %)',
        [issuer, status]), status);
  end;
  ApplyMetadata(issuer, response);
end;

procedure TOAuth2Client.ApplyMetadata(const aIssuer, aJson: RawUtf8);
var
  doc: TDocVariantData;
  arr: PDocVariantData;
  c: TOAuth2ClientConfig;

  procedure Endpoint(const Name: RawUtf8; var Value: RawUtf8;
    Required: boolean);
  begin
    Value := doc.U[Name];
    if Value <> '' then
      CheckEndpoint(Value, Name)
    else if Required then
      RaiseOAuth2(oeServerError, 'no ' + Name + ' in the metadata');
  end;

  // RFC 8414 2: client_secret_basic is the default when the list is absent
  function SecretPostOnly(const Name: RawUtf8): boolean;
  var
    methods: PDocVariantData;
  begin
    result := doc.GetAsArray(Name, methods) and
              (methods^.SearchItemByValue('client_secret_basic') < 0) and
              (methods^.SearchItemByValue('client_secret_post') >= 0);
  end;

begin
  if not doc.InitJson(aJson, JSON_FAST) or
     (doc.Kind <> dvObject) then
    RaiseOAuth2(oeServerError, 'invalid metadata JSON');
  // RFC 8414 3.3: the issuer must be identical to the one asked for
  if (aIssuer = '') or
     (doc.U['issuer'] <> aIssuer) then
    RaiseOAuth2(oeServerError, 'the metadata issuer does not match');
  // OAuth 2.1: PKCE S256 is mandatory
  if doc.GetValueIndex('code_challenge_methods_supported') >= 0 then
    if not doc.GetAsArray('code_challenge_methods_supported', arr) or
       (arr^.SearchItemByValue(OAUTH2_PKCE_S256) < 0) then
      RaiseOAuth2(oeServerError, 'the server does not support PKCE S256');
  c := fConfig;
  c.Issuer := aIssuer;
  Endpoint('authorization_endpoint', c.AuthorizationEndpoint, false);
  Endpoint('token_endpoint', c.TokenEndpoint, true);
  Endpoint('revocation_endpoint', c.RevocationEndpoint, false);
  Endpoint('introspection_endpoint', c.IntrospectionEndpoint, false);
  Endpoint('registration_endpoint', c.RegistrationEndpoint, false);
  c.IssParameterSupported :=
    doc.B['authorization_response_iss_parameter_supported'];
  fTokenPostOnly := SecretPostOnly('token_endpoint_auth_methods_supported');
  fRevokePostOnly := SecretPostOnly('revocation_endpoint_auth_methods_supported');
  fIntrospectPostOnly :=
    SecretPostOnly('introspection_endpoint_auth_methods_supported');
  fConfig := c;
  fMetadata := aJson;
end;

function TOAuth2Client.BeginAuthorization(
  const aScope, aRedirectUri: RawUtf8): TOAuth2Authorization;
const
  RESERVED: array[0..7] of RawUtf8 = (
    'response_type', 'client_id', 'redirect_uri', 'scope', 'state',
    'code_challenge', 'code_challenge_method', 'resource');
var
  scope: RawUtf8;
  i: PtrInt;
  found, dup: boolean;
begin
  CheckEndpoint(fConfig.AuthorizationEndpoint, 'authorization');
  if fConfig.ClientId = '' then
    RaiseOAuth2(oeInvalidClient, 'no client_id');
  result.RedirectUri := aRedirectUri;
  if result.RedirectUri = '' then
    result.RedirectUri := fConfig.RedirectUri;
  if result.RedirectUri = '' then
    RaiseOAuth2(oeInvalidRequest, 'no redirect_uri');
  scope := aScope;
  if scope = '' then
    scope := fConfig.Scope;
  result.State := OAuth2RandomToken;
  result.CodeVerifier := OAuth2PkceVerifier;
  result.Url := OAuth2AppendQuery(fConfig.AuthorizationEndpoint,
    OAuth2Form([
      'response_type', 'code',
      'client_id', fConfig.ClientId,
      'redirect_uri', result.RedirectUri,
      'scope', scope,
      'state', result.State,
      'code_challenge', OAuth2PkceChallenge(result.CodeVerifier),
      'code_challenge_method', OAUTH2_PKCE_S256,
      'resource', fConfig.Resource]));
  if fConfig.ExtraAuthorizeParams <> '' then
  begin
    // never let them override (or duplicate) a parameter set above
    for i := 0 to high(RESERVED) do
    begin
      OAuth2FormValue(fConfig.ExtraAuthorizeParams, RESERVED[i], found, dup);
      if found then
        RaiseOAuth2(oeInvalidRequest, 'ExtraAuthorizeParams sets ' +
          RESERVED[i]);
    end;
    result.Url := result.Url + '&' + fConfig.ExtraAuthorizeParams;
  end;
end;

function TOAuth2Client.CompleteAuthorization(
  const aAuthorization: TOAuth2Authorization;
  const aRedirectQuery: RawUtf8): TOAuth2TokenResponse;
var
  state, code, iss, error: RawUtf8;
  found, dup, issfound: boolean;

  function Value(const Name: RawUtf8; out Present: boolean): RawUtf8;
  begin
    result := OAuth2FormValue(aRedirectQuery, Name, Present, dup);
    if dup then
      RaiseOAuth2(oeInvalidRequest, 'duplicated ' + Name + ' parameter');
  end;

begin
  state := Value('state', found);
  iss := Value('iss', issfound);
  if issfound and
     (iss = '') then
    RaiseOAuth2(oeInvalidRequest, 'empty iss parameter');
  error := Value('error', found);
  if found then
  begin
    // an error response could be forged: check its state and iss first
    CheckResponse(aAuthorization, state, iss);
    raise EOAuth2.CreateOAuth2(OAuth2ErrorFromText(error),
      SafeText(error, 64), SafeText(Value('error_description', found)), 0);
  end;
  code := Value('code', found);
  try
    result := CompleteAuthorization(aAuthorization, code, state, iss);
  finally
    FillZero(code);
  end;
end;

procedure TOAuth2Client.CheckResponse(const aAuthorization: TOAuth2Authorization;
  const aState, aIss: RawUtf8);
begin
  // CSRF: the state must be the one of this authorization request
  if (aState = '') or
     (aAuthorization.State = '') or
     not OAuth2SameText(aState, aAuthorization.State) then
    RaiseOAuth2(oeInvalidRequest, 'state mismatch');
  // RFC 9207: mix-up attack protection
  if aIss <> '' then
  begin
    if (fConfig.Issuer <> '') and
       (aIss <> fConfig.Issuer) then
      RaiseOAuth2(oeInvalidRequest, 'iss mismatch');
  end
  else if fConfig.IssParameterSupported then
    RaiseOAuth2(oeInvalidRequest, 'missing iss parameter');
end;

function TOAuth2Client.CompleteAuthorization(
  const aAuthorization: TOAuth2Authorization;
  const aCode, aState, aIss: RawUtf8): TOAuth2TokenResponse;
begin
  CheckResponse(aAuthorization, aState, aIss);
  if aCode = '' then
    RaiseOAuth2(oeInvalidRequest, 'no code in the redirection');
  result := ExchangeCode(aCode, aAuthorization.CodeVerifier,
    aAuthorization.RedirectUri);
end;

function TOAuth2Client.ExchangeCode(const aCode, aCodeVerifier,
  aRedirectUri: RawUtf8): TOAuth2TokenResponse;
begin
  if (aCode = '') or
     not OAuth2PkceVerifierValid(aCodeVerifier) or
     (aRedirectUri = '') then
    RaiseOAuth2(oeInvalidRequest, 'incomplete code exchange');
  result := TokenRequest([
    'grant_type', 'authorization_code',
    'code', aCode,
    'redirect_uri', aRedirectUri,
    'code_verifier', aCodeVerifier,
    'resource', fConfig.Resource], 'token');
end;

function TOAuth2Client.Refresh(const aRefreshToken,
  aScope: RawUtf8): TOAuth2TokenResponse;
begin
  if aRefreshToken = '' then
    RaiseOAuth2(oeInvalidGrant, 'no refresh token');
  result := TokenRequest([
    'grant_type', 'refresh_token',
    'refresh_token', aRefreshToken,
    'scope', aScope,
    'resource', fConfig.Resource], 'refresh');
  if result.RefreshToken = '' then
    result.RefreshToken := aRefreshToken; // RFC 6749 6: keep the previous one
end;

function TOAuth2Client.ClientCredentials(
  const aScope: RawUtf8): TOAuth2TokenResponse;
var
  scope: RawUtf8;
begin
  // OAuth 2.1 4.2: for confidential clients only
  if (fConfig.ClientSecret = '') or
     (EffectiveAuth(fTokenPostOnly) = ocaNone) then
    RaiseOAuth2(oeUnauthorizedClient, 'client credentials need a secret');
  scope := aScope;
  if scope = '' then
    scope := fConfig.Scope;
  result := TokenRequest([
    'grant_type', 'client_credentials',
    'scope', scope,
    'resource', fConfig.Resource], 'client credentials');
end;

procedure TOAuth2Client.Revoke(const aToken, aTokenTypeHint: RawUtf8);
var
  response: RawUtf8;
  status: integer;
begin
  if aToken = '' then
    exit;
  status := AuthenticatedPost(fConfig.RevocationEndpoint, 'revocation',
    ['token', aToken, 'token_type_hint', aTokenTypeHint], fRevokePostOnly,
    response);
  // RFC 7009 2.2: 200 whether the token was valid or not
  if status <> HTTP_SUCCESS then
    RaiseResponse(status, response, 'revocation');
end;

function TOAuth2Client.Introspect(const aToken,
  aTokenTypeHint: RawUtf8): TOAuth2Introspection;
var
  response: RawUtf8;
  status: integer;
  doc: TDocVariantData;
  arr: PDocVariantData;
  i: PtrInt;

  // a JSON string member only: a number or an object is never coerced
  function Text(const Name: RawUtf8): RawUtf8;
  var
    j: PtrInt;
  begin
    result := '';
    j := doc.GetValueIndex(Name);
    if (j >= 0) and
       VarIsString(doc.Values[j]) then
      VariantToUtf8(doc.Values[j], result);
  end;

begin
  Finalize(result);
  FillCharFast(result, SizeOf(result), 0);
  if aToken = '' then
    exit;
  status := AuthenticatedPost(fConfig.IntrospectionEndpoint, 'introspection',
    ['token', aToken, 'token_type_hint', aTokenTypeHint], fIntrospectPostOnly,
    response);
  if status <> HTTP_SUCCESS then
    RaiseResponse(status, response, 'introspection');
  // RFC 7662 2.2: "active" is a JSON boolean - never trust anything else,
  // and the member names are case-sensitive
  i := -1;
  if doc.InitJson(response, JSON_FAST + [dvoNameCaseSensitive]) and
     (doc.Kind = dvObject) then
    i := doc.GetValueIndex('active');
  if (i < 0) or
     (TVarData(doc.Values[i]).VType <> varBoolean) then
    RaiseOAuth2(oeServerError, 'invalid introspection response', status);
  if not TVarData(doc.Values[i]).VBoolean then
    exit;
  result.Active := true;
  result.Scope := Text('scope');
  result.ClientId := Text('client_id');
  result.Subject := Text('sub');
  result.Issuer := Text('iss');
  result.ExpiresAt := doc.I['exp'];
  result.IssuedAt := doc.I['iat'];
  result.TokenType := Text('token_type');
  result.Jti := Text('jti');
  // "aud" is a string or an array of strings
  i := doc.GetValueIndex('aud');
  if i < 0 then
    exit;
  if VarIsString(doc.Values[i]) then
    AddRawUtf8(result.Audience, VariantToUtf8(doc.Values[i]))
  else if _SafeArray(doc.Values[i], arr) then
    for i := 0 to arr^.Count - 1 do
      if VarIsString(arr^.Values[i]) then
        AddRawUtf8(result.Audience, VariantToUtf8(arr^.Values[i]));
end;

function TOAuth2Client.Register(const aMetadataJson,
  aInitialAccessToken: RawUtf8): TOAuth2Registration;
var
  doc: TDocVariantData;
  header, response: RawUtf8;
  status: integer;
  c: TOAuth2ClientConfig;
begin
  if not doc.InitJson(aMetadataJson, JSON_FAST) or
     (doc.Kind <> dvObject) then
    RaiseOAuth2(oeInvalidClientMetadata, 'invalid metadata JSON');
  doc.Clear;
  header := '';
  if aInitialAccessToken <> '' then
    header := 'Authorization: Bearer ' + aInitialAccessToken;
  try
    status := Call('POST', fConfig.RegistrationEndpoint, header,
      aMetadataJson, JSON_CONTENT_TYPE, 'registration', response);
  finally
    FillZero(header);
  end;
  try
    // RFC 7591 3.2.1: 201 Created
    if (status <> HTTP_CREATED) and
       (status <> HTTP_SUCCESS) then
      RaiseResponse(status, response, 'registration');
    if not doc.InitJson(response, JSON_FAST) or
       (doc.Kind <> dvObject) then
      RaiseOAuth2(oeServerError, 'invalid registration response', status);
    result.ClientId := doc.U['client_id'];
    if result.ClientId = '' then
      RaiseOAuth2(oeServerError, 'no client_id in the registration', status);
    result.ClientSecret := doc.U['client_secret'];
    result.ClientSecretExpiresAt := doc.I['client_secret_expires_at'];
    result.TokenEndpointAuthMethod := doc.U['token_endpoint_auth_method'];
    result.RegistrationAccessToken := doc.U['registration_access_token'];
    result.RegistrationClientUri := doc.U['registration_client_uri'];
    result.Json := response;
  finally
    FillZero(response);
  end;
  c := fConfig;
  c.ClientId := result.ClientId;
  c.ClientSecret := result.ClientSecret;
  if result.TokenEndpointAuthMethod = '' then
    c.Auth := ocaDefault
  else if result.TokenEndpointAuthMethod = 'none' then
    c.Auth := ocaNone
  else if result.TokenEndpointAuthMethod = 'client_secret_post' then
    c.Auth := ocaSecretPost
  else if result.TokenEndpointAuthMethod = 'client_secret_basic' then
    c.Auth := ocaSecretBasic
  else
    // e.g. private_key_jwt: this client could not authenticate as registered
    RaiseOAuth2(oeInvalidClientMetadata, 'unsupported ' +
      'token_endpoint_auth_method ' +
      SafeText(result.TokenEndpointAuthMethod, 64), status);
  fConfig := c;
end;


{ ************ Thread-safe token holder }

constructor TOAuth2TokenHolder.Create(aClient: TOAuth2Client;
  aOwnClient: boolean);
begin
  inherited Create;
  fSafe.Init;
  fClient := aClient;
  fOwnClient := aOwnClient;
  fRefreshSkew := 60;
end;

destructor TOAuth2TokenHolder.Destroy;
begin
  Clear;
  fSafe.Done;
  if fOwnClient then
    fClient.Free;
  inherited Destroy;
end;

procedure TOAuth2TokenHolder.SetTokenLocked(const aToken: TOAuth2TokenResponse;
  aExpiresAt: TUnixTime);
begin
  fToken := aToken;
  fLifetime := aToken.ExpiresIn;
  if fLifetime < 0 then
    fLifetime := 0;
  fExpiresAt := aExpiresAt;
  if (aExpiresAt = 0) and
     (fLifetime > 0) then
    fExpiresAt := UnixTimeUtc + fLifetime; // else unknown: until Invalidate
  fInvalid := false;
end;

function TOAuth2TokenHolder.NeedsRenewal: boolean;
var
  skew: integer;
begin
  result := true;
  if fInvalid or
     (fToken.AccessToken = '') then
    exit;
  if fExpiresAt <> 0 then
  begin
    // renew in advance only if possible, and never for most of the lifetime
    skew := 0;
    if (fToken.RefreshToken <> '') or
       fClientCredentials then
    begin
      skew := fRefreshSkew;
      if (fLifetime > 0) and
         (skew > fLifetime shr 1) then
        skew := fLifetime shr 1;
    end;
    if UnixTimeUtc + skew >= fExpiresAt then
      exit;
  end;
  result := false;
end;

procedure TOAuth2TokenHolder.SetToken(const aToken: TOAuth2TokenResponse;
  aExpiresAt: TUnixTime);
begin
  fSafe.Lock;
  try
    SetTokenLocked(aToken, aExpiresAt);
  finally
    fSafe.UnLock;
  end;
end;

procedure TOAuth2TokenHolder.Renew;
var
  t: TOAuth2TokenResponse;
begin
  try
    if fToken.RefreshToken <> '' then
      t := fClient.Refresh(fToken.RefreshToken, fScope)
    else if fClientCredentials then
      t := fClient.ClientCredentials(fScope)
    else
      RaiseOAuth2(oeInvalidGrant, 'the access token expired');
  except
    on E: EOAuth2 do
    begin
      if E.Error = oeInvalidGrant then
        Clear; // the grant is gone: a new authorization is needed
      raise;
    end;
  end;
  SetTokenLocked(t, 0);
  if Assigned(fOnRenewed) then
    fOnRenewed(self, fToken, fExpiresAt);
end;

function TOAuth2TokenHolder.AccessToken: RawUtf8;
begin
  fSafe.Lock;
  try
    if NeedsRenewal then
      Renew;
    result := fToken.AccessToken;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2TokenHolder.GetToken(out aToken: TOAuth2TokenResponse;
  out aExpiresAt: TUnixTime): boolean;
begin
  fSafe.Lock;
  try
    aToken := fToken;
    aExpiresAt := fExpiresAt;
    result := fToken.AccessToken <> '';
  finally
    fSafe.UnLock;
  end;
end;

procedure TOAuth2TokenHolder.Invalidate;
begin
  fSafe.Lock;
  fInvalid := true;
  fSafe.UnLock;
end;

procedure TOAuth2TokenHolder.Clear;
begin
  fSafe.Lock;
  try
    FillZero(fToken.AccessToken);
    FillZero(fToken.RefreshToken);
    FillZero(fToken.IdToken);
    Finalize(fToken);
    fToken.ExpiresIn := 0;
    fExpiresAt := 0;
    fLifetime := 0;
    fInvalid := false;
  finally
    fSafe.UnLock;
  end;
end;


{ ************ Loopback redirect receiver }

const
  OAUTH2_LOOPBACK_HTML =
    '<!DOCTYPE html><html><head><meta charset="utf-8">' +
    '<title>Authorization</title></head><body>' +
    '<p>The authorization response was received. ' +
    'You can close this window.</p></body></html>';

constructor TOAuth2LoopbackReceiver.Create(const aPort, aPath: RawUtf8);
begin
  inherited Create;
  if (aPath = '') or
     (aPath[1] <> '/') or
     (PosExChar('?', aPath) > 0) then
    raise EOAuth2.CreateOAuth2(oeInvalidRequest,
      OAUTH2_ERROR_TEXT[oeInvalidRequest], 'invalid loopback path', 0);
  fPath := aPath;
  fResponseHtml := OAUTH2_LOOPBACK_HTML;
  fReceived := TSynEvent.Create;
  // RFC 8252 8.3: listen on the loopback interface only
  fServer := THttpServer.Create('127.0.0.1:' + aPort, nil, nil, 'oauth2',
    {threadpool=}0, {keepalive=}0, [hsoNoXPoweredHeader, hsoNoStats]);
  fServer.OnRequest := OnRequest;
  fServer.OnAfterResponse := OnResponded;
  fServer.WaitStarted(10);
  fPort := fServer.Sock.Port;
  fRedirectUri := 'http://127.0.0.1:' + fPort + fPath;
end;

destructor TOAuth2LoopbackReceiver.Destroy;
begin
  fServer.Free;
  fReceived.Free;
  FillZero(fQuery);
  inherited Destroy;
end;

function TOAuth2LoopbackReceiver.OnRequest(
  Ctxt: THttpServerRequestAbstract): cardinal;
var
  path, query: RawUtf8;
begin
  if not IsGet(Ctxt.Method) then
  begin
    result := HTTP_NOTALLOWED;
    exit;
  end;
  Split(Ctxt.Url, '?', path, query);
  if path <> fPath then
  begin
    result := HTTP_NOTFOUND;
    exit;
  end;
  fSafe.Lock;
  try
    if not fDone then
    begin
      fDone := true;
      fQuery := query;
    end;
  finally
    fSafe.UnLock;
  end;
  FillZero(query);
  Ctxt.OutContent := fResponseHtml;
  Ctxt.OutContentType := HTML_CONTENT_TYPE;
  Ctxt.OutCustomHeaders := 'Cache-Control: no-store'#13#10 +
    'Referrer-Policy: no-referrer';
  result := HTTP_SUCCESS;
end;

procedure TOAuth2LoopbackReceiver.OnResponded(
  var Context: TOnHttpServerAfterResponseContext);
begin
  // not from OnRequest: WaitFor's caller may free the server, which would drop
  // the connection before the browser gets its page
  if Context.StatusCode = HTTP_SUCCESS then // only set for the redirection
    fReceived.SetEvent;
end;

function TOAuth2LoopbackReceiver.WaitFor(aTimeoutMS: integer;
  out aQuery: RawUtf8): boolean;
begin
  result := fReceived.WaitFor(aTimeoutMS);
  if result then
  begin
    fSafe.Lock;
    aQuery := fQuery;
    fSafe.UnLock;
  end;
end;

end.
