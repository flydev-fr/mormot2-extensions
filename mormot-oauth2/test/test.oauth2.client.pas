unit test.oauth2.client;

// - tests of mormot.ext.oauth2.client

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
  mormot.core.log,
  mormot.core.test,
  mormot.net.http,
  mormot.net.client,
  mormot.net.server,
  mormot.ext.oauth2,
  mormot.ext.oauth2.client;

type
  /// a fake IOAuth2Http: records each request, answers the queued responses
  TFakeOAuth2Http = class(TInterfacedObject, IOAuth2Http)
  public
    Methods, Urls, Headers, Bodies, ContentTypes: TRawUtf8DynArray;
    Statuses: TIntegerDynArray;
    Responses: TRawUtf8DynArray;
    Count, Next: integer;
    /// queue one response
    procedure Push(Status: integer; const Body: RawUtf8);
    /// IOAuth2Http
    function Send(const Method, Url, Header, Body, ContentType: RawUtf8;
      out Response: RawUtf8): integer;
  end;

  /// tests of the OAuth 2.1 client, on a fake transport
  TTestOAuth2Client = class(TSynTestCase)
  protected
    fFake: TFakeOAuth2Http;
    fHttp: IOAuth2Http;
    fRenewed: integer;
    fIgnoreBak: boolean;
    procedure MethodSetup; override;
    procedure MethodCleanUp; override;
    function NewConfig(const ClientSecret: RawUtf8 = '';
      Auth: TOAuth2ClientAuth = ocaDefault): TOAuth2ClientConfig;
    function NewClient(const ClientSecret: RawUtf8 = '';
      Auth: TOAuth2ClientAuth = ocaDefault): TOAuth2Client;
    procedure CheckError(E: EOAuth2; Error: TOAuth2Error;
      const Description: RawUtf8 = ''; Status: integer = -1);
    procedure OnRenewed(Sender: TOAuth2TokenHolder;
      const Token: TOAuth2TokenResponse; ExpiresAt: TUnixTime);
    function OnServerRequest(Ctxt: THttpServerRequestAbstract): cardinal;
  published
    procedure AuthorizationUrl;
    procedure AuthorizationResponse;
    procedure CodeExchange;
    procedure RefreshAndRevocation;
    procedure Introspection;
    procedure Discovery;
    procedure Registration;
    procedure TokenHolder;
    procedure LoopbackReceiver;
    procedure DefaultTransport;
  end;

implementation

const
  ISSUER = 'https://as.example.com';
  TOKEN_JSON =
    '{"access_token":"at1","token_type":"Bearer","expires_in":3600,' +
    '"refresh_token":"rt1","scope":"read"}';
  METADATA_JSON =
    '{"issuer":"https://as.example.com",' +
    '"authorization_endpoint":"https://as.example.com/authorize",' +
    '"token_endpoint":"https://as.example.com/token",' +
    '"revocation_endpoint":"https://as.example.com/revoke",' +
    '"registration_endpoint":"https://as.example.com/register",' +
    '"code_challenge_methods_supported":["S256"],' +
    '"authorization_response_iss_parameter_supported":true}';


{ TFakeOAuth2Http }

procedure TFakeOAuth2Http.Push(Status: integer; const Body: RawUtf8);
begin
  AddInteger(Statuses, Status);
  AddRawUtf8(Responses, Body);
end;

function TFakeOAuth2Http.Send(const Method, Url, Header, Body,
  ContentType: RawUtf8; out Response: RawUtf8): integer;
begin
  AddRawUtf8(Methods, Method);
  AddRawUtf8(Urls, Url);
  AddRawUtf8(Headers, Header);
  AddRawUtf8(Bodies, Body);
  AddRawUtf8(ContentTypes, ContentType);
  inc(Count);
  if Next >= length(Statuses) then
    raise ESynException.Create('no queued response');
  result := Statuses[Next];
  Response := Responses[Next];
  inc(Next);
end;


{ TTestOAuth2Client }

procedure TTestOAuth2Client.MethodSetup;
begin
  // the EOAuth2 raised on purpose are not to be logged as failures
  fIgnoreBak := TSynLog.Family.ExceptionIgnoreCurrentThread;
  TSynLog.Family.ExceptionIgnoreCurrentThread := true;
  fFake := TFakeOAuth2Http.Create;
  fHttp := fFake;
end;

procedure TTestOAuth2Client.MethodCleanUp;
begin
  fHttp := nil;
  fFake := nil;
  TSynLog.Family.ExceptionIgnoreCurrentThread := fIgnoreBak;
end;

function TTestOAuth2Client.NewConfig(const ClientSecret: RawUtf8;
  Auth: TOAuth2ClientAuth): TOAuth2ClientConfig;
begin
  result.ClientId := 'my app';
  result.ClientSecret := ClientSecret;
  result.Auth := Auth;
  result.Issuer := ISSUER;
  result.AuthorizationEndpoint := ISSUER + '/authorize';
  result.TokenEndpoint := ISSUER + '/token';
  result.RevocationEndpoint := ISSUER + '/revoke';
  result.IntrospectionEndpoint := ISSUER + '/introspect';
  result.RegistrationEndpoint := ISSUER + '/register';
  result.RedirectUri := 'http://127.0.0.1:4242/callback';
  result.Scope := 'read write';
  result.Resource := 'https://api.example.com/';
  result.ExtraAuthorizeParams := '';
  result.IssParameterSupported := false;
end;

function TTestOAuth2Client.NewClient(const ClientSecret: RawUtf8;
  Auth: TOAuth2ClientAuth): TOAuth2Client;
begin
  result := TOAuth2Client.Create(NewConfig(ClientSecret, Auth), fHttp);
end;

procedure TTestOAuth2Client.CheckError(E: EOAuth2; Error: TOAuth2Error;
  const Description: RawUtf8; Status: integer);
begin
  CheckEqual(ord(E.Error), ord(Error), StringToUtf8(E.Message));
  if Description <> '' then
    CheckEqual(E.Description, Description);
  if Status >= 0 then
    CheckEqual(E.Status, Status);
end;

procedure TTestOAuth2Client.OnRenewed(Sender: TOAuth2TokenHolder;
  const Token: TOAuth2TokenResponse; ExpiresAt: TUnixTime);
begin
  inc(fRenewed);
  Check(Token.AccessToken <> '');
  Check((ExpiresAt = 0) or
        (ExpiresAt > UnixTimeUtc));
end;

procedure TTestOAuth2Client.AuthorizationUrl;
var
  client: TOAuth2Client;
  a, b: TOAuth2Authorization;
  query: RawUtf8;
  c: TOAuth2ClientConfig;
begin
  client := NewClient;
  try
    a := client.BeginAuthorization;
    Check(IdemPChar(pointer(a.Url), 'HTTPS://AS.EXAMPLE.COM/AUTHORIZE?'));
    query := copy(a.Url, PosExChar('?', a.Url) + 1, maxInt);
    CheckEqual(OAuth2FormValue(query, 'response_type'), 'code');
    CheckEqual(OAuth2FormValue(query, 'client_id'), 'my app');
    CheckEqual(OAuth2FormValue(query, 'redirect_uri'),
      'http://127.0.0.1:4242/callback');
    CheckEqual(OAuth2FormValue(query, 'scope'), 'read write');
    CheckEqual(OAuth2FormValue(query, 'resource'), 'https://api.example.com/');
    CheckEqual(OAuth2FormValue(query, 'state'), a.State);
    CheckEqual(OAuth2FormValue(query, 'code_challenge_method'), 'S256');
    CheckEqual(OAuth2FormValue(query, 'code_challenge'),
      OAuth2PkceChallenge(a.CodeVerifier));
    Check(OAuth2PkceVerifierValid(a.CodeVerifier));
    CheckEqual(length(a.State), 43);
    CheckEqual(a.RedirectUri, 'http://127.0.0.1:4242/callback');
    // each authorization has its own state and verifier
    b := client.BeginAuthorization('profile', 'http://127.0.0.1:9/cb');
    Check(b.State <> a.State);
    Check(b.CodeVerifier <> a.CodeVerifier);
    query := copy(b.Url, PosExChar('?', b.Url) + 1, maxInt);
    CheckEqual(OAuth2FormValue(query, 'scope'), 'profile');
    CheckEqual(OAuth2FormValue(query, 'redirect_uri'), 'http://127.0.0.1:9/cb');
    CheckEqual(fFake.Count, 0);
  finally
    client.Free;
  end;
  // an endpoint with a query, extra parameters, no scope nor resource
  c := NewConfig;
  c.AuthorizationEndpoint := 'https://as.example.com/auth?tenant=1';
  c.Scope := '';
  c.Resource := '';
  c.ExtraAuthorizeParams := 'prompt=consent';
  client := TOAuth2Client.Create(c, fHttp);
  try
    a := client.BeginAuthorization;
    Check(IdemPChar(pointer(a.Url),
      'HTTPS://AS.EXAMPLE.COM/AUTH?TENANT=1&RESPONSE_TYPE=CODE&'));
    Check(PosEx('&prompt=consent', a.Url) > 0);
    Check(PosEx('scope=', a.Url) = 0);
    Check(PosEx('resource=', a.Url) = 0);
  finally
    client.Free;
  end;
  // extra parameters can not override the ones of the flow
  c.ExtraAuthorizeParams := 'prompt=consent&state=fixed';
  client := TOAuth2Client.Create(c, fHttp);
  try
    try
      client.BeginAuthorization;
      Check(false, 'extra state');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRequest, 'ExtraAuthorizeParams sets state');
    end;
  finally
    client.Free;
  end;
  c.ExtraAuthorizeParams := '';
  // a plain http endpoint on a public host is refused
  c.AuthorizationEndpoint := 'http://as.example.com/auth';
  client := TOAuth2Client.Create(c, fHttp);
  try
    try
      client.BeginAuthorization;
      Check(false, 'http endpoint');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRequest);
    end;
  finally
    client.Free;
  end;
end;

procedure TTestOAuth2Client.AuthorizationResponse;
var
  client: TOAuth2Client;
  a: TOAuth2Authorization;
  t: TOAuth2TokenResponse;
  c: TOAuth2ClientConfig;
begin
  client := NewClient;
  try
    a := client.BeginAuthorization;
    // state mismatch: nothing is sent
    try
      client.CompleteAuthorization(a, 'code=c1&state=bad');
      Check(false, 'state mismatch');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRequest, 'state mismatch', 0);
    end;
    try
      client.CompleteAuthorization(a, 'code=c1');
      Check(false, 'no state');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRequest, 'state mismatch');
    end;
    // iss mismatch (RFC 9207)
    try
      client.CompleteAuthorization(a, 'code=c1&state=' + a.State +
        '&iss=' + UrlEncode('https://evil.example.com'));
      Check(false, 'iss mismatch');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRequest, 'iss mismatch');
    end;
    // duplicated parameter
    try
      client.CompleteAuthorization(a, 'code=c1&state=' + a.State + '&code=c2');
      Check(false, 'duplicated code');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRequest, 'duplicated code parameter');
    end;
    // error redirection, with a valid state
    try
      client.CompleteAuthorization(a, '?error=access_denied&error_description=' +
        'User%20said%20no&state=' + a.State);
      Check(false, 'error redirect');
    except
      on E: EOAuth2 do
      begin
        CheckError(E, oeAccessDenied, 'User said no', 0);
        CheckEqual(E.ErrorText, 'access_denied');
      end;
    end;
    // an error redirection with a wrong state is a forgery
    try
      client.CompleteAuthorization(a, 'error=access_denied&state=x');
      Check(false, 'forged error');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRequest, 'state mismatch');
    end;
    // an unknown error code is kept as text
    try
      client.CompleteAuthorization(a, 'error=custom_error&state=' + a.State);
      Check(false, 'custom error');
    except
      on E: EOAuth2 do
      begin
        CheckError(E, oeNone);
        CheckEqual(E.ErrorText, 'custom_error');
      end;
    end;
    try
      client.CompleteAuthorization(a, 'state=' + a.State);
      Check(false, 'no code');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRequest, 'no code in the redirection');
    end;
    CheckEqual(fFake.Count, 0, 'nothing sent before the checks pass');
    // success, with a matching iss
    fFake.Push(200, TOKEN_JSON);
    t := client.CompleteAuthorization(a, '?code=c%201&state=' + a.State +
      '&iss=' + UrlEncode(ISSUER));
    CheckEqual(t.AccessToken, 'at1');
    CheckEqual(t.TokenType, 'Bearer');
    CheckEqual(t.RefreshToken, 'rt1');
    CheckEqual(t.ExpiresIn, 3600);
    CheckEqual(fFake.Count, 1);
    CheckEqual(OAuth2FormValue(fFake.Bodies[0], 'code'), 'c 1');
    CheckEqual(OAuth2FormValue(fFake.Bodies[0], 'code_verifier'),
      a.CodeVerifier);
  finally
    client.Free;
  end;
  // iss is required when the server advertises it
  c := NewConfig;
  c.IssParameterSupported := true;
  client := TOAuth2Client.Create(c, fHttp);
  try
    a := client.BeginAuthorization;
    try
      client.CompleteAuthorization(a, 'code=c1&state=' + a.State);
      Check(false, 'missing iss');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRequest, 'missing iss parameter');
    end;
    try
      client.CompleteAuthorization(a, 'error=access_denied&state=' + a.State);
      Check(false, 'missing iss in error');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRequest, 'missing iss parameter');
    end;
    fFake.Push(200, TOKEN_JSON);
    t := client.CompleteAuthorization(a, 'c1', a.State, ISSUER);
    CheckEqual(t.AccessToken, 'at1');
  finally
    client.Free;
  end;
end;

procedure TTestOAuth2Client.CodeExchange;
var
  client: TOAuth2Client;
  t: TOAuth2TokenResponse;
  v, body: RawUtf8;
  n: integer;
begin
  v := OAuth2PkceVerifier;
  // public client: client_id in the body, no Authorization header
  client := NewClient;
  try
    fFake.Push(200, TOKEN_JSON);
    t := client.ExchangeCode('code1', v, 'http://127.0.0.1:4242/callback');
    CheckEqual(t.AccessToken, 'at1');
    CheckEqual(fFake.Methods[0], 'POST');
    CheckEqual(fFake.Urls[0], ISSUER + '/token');
    CheckEqual(fFake.ContentTypes[0], 'application/x-www-form-urlencoded');
    CheckEqual(fFake.Headers[0], '');
    body := fFake.Bodies[0];
    CheckEqual(OAuth2FormValue(body, 'grant_type'), 'authorization_code');
    CheckEqual(OAuth2FormValue(body, 'code'), 'code1');
    CheckEqual(OAuth2FormValue(body, 'redirect_uri'),
      'http://127.0.0.1:4242/callback');
    CheckEqual(OAuth2FormValue(body, 'code_verifier'), v);
    CheckEqual(OAuth2FormValue(body, 'client_id'), 'my app');
    CheckEqual(OAuth2FormValue(body, 'resource'), 'https://api.example.com/');
    CheckEqual(OAuth2FormValue(body, 'client_secret'), '');
    // RFC 6749 5.2 error response
    fFake.Push(400, '{"error":"invalid_grant","error_description":"used"}');
    try
      client.ExchangeCode('code1', v, 'http://127.0.0.1:4242/callback');
      Check(false, 'invalid_grant');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidGrant, 'used', 400);
    end;
    // an error without JSON
    fFake.Push(502, '<html>bad gateway</html>');
    try
      client.ExchangeCode('code1', v, 'http://127.0.0.1:4242/callback');
      Check(false, '502');
    except
      on E: EOAuth2 do
        CheckError(E, oeServerError, '', 502);
    end;
    // only Bearer tokens are understood
    fFake.Push(200, '{"access_token":"x","token_type":"MAC"}');
    try
      client.ExchangeCode('code1', v, 'http://127.0.0.1:4242/callback');
      Check(false, 'MAC');
    except
      on E: EOAuth2 do
        CheckError(E, oeUnsupportedTokenType);
    end;
    // "bearer" is case-insensitive (RFC 6749 5.1)
    fFake.Push(200, '{"access_token":"x","token_type":"bearer"}');
    t := client.ExchangeCode('code1', v, 'http://127.0.0.1:4242/callback');
    CheckEqual(t.TokenType, 'Bearer');
    // a transport failure
    try
      client.ExchangeCode('code1', v, 'http://127.0.0.1:4242/callback');
      Check(false, 'no response');
    except
      on E: EOAuth2 do
        CheckError(E, oeTemporarilyUnavailable, '', 0);
    end;
    // a missing verifier is refused before sending
    fFake.Count := 0;
    try
      client.ExchangeCode('code1', '', 'http://127.0.0.1:4242/callback');
      Check(false, 'no verifier');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRequest);
    end;
    CheckEqual(fFake.Count, 0);
  finally
    client.Free;
  end;
  // client_secret_basic: form-encoded id and secret in a Basic header
  client := NewClient('s3cr:t+', ocaSecretBasic);
  try
    fFake.Push(200, TOKEN_JSON);
    client.ExchangeCode('code2', v, 'http://127.0.0.1:4242/callback');
    CheckEqual(fFake.Headers[high(fFake.Headers)], 'Authorization: Basic ' +
      BinToBase64('my+app:s3cr%3At%2B'));
    body := fFake.Bodies[high(fFake.Bodies)];
    CheckEqual(OAuth2FormValue(body, 'client_id'), '');
    CheckEqual(OAuth2FormValue(body, 'client_secret'), '');
  finally
    client.Free;
  end;
  // ocaDefault with a secret is client_secret_basic too
  client := NewClient('pwd');
  try
    fFake.Push(200, TOKEN_JSON);
    client.ExchangeCode('code3', v, 'http://127.0.0.1:4242/callback');
    Check(IdemPChar(pointer(fFake.Headers[high(fFake.Headers)]),
      'AUTHORIZATION: BASIC '));
  finally
    client.Free;
  end;
  // client_secret_post: id and secret in the body
  client := NewClient('s3cr:t+', ocaSecretPost);
  try
    fFake.Push(200, TOKEN_JSON);
    client.ExchangeCode('code4', v, 'http://127.0.0.1:4242/callback');
    CheckEqual(fFake.Headers[high(fFake.Headers)], '');
    body := fFake.Bodies[high(fFake.Bodies)];
    CheckEqual(OAuth2FormValue(body, 'client_id'), 'my app');
    CheckEqual(OAuth2FormValue(body, 'client_secret'), 's3cr:t+');
    // client credentials grant
    fFake.Push(200, '{"access_token":"cc","token_type":"Bearer"}');
    CheckEqual(client.ClientCredentials.AccessToken, 'cc');
    body := fFake.Bodies[high(fFake.Bodies)];
    CheckEqual(OAuth2FormValue(body, 'grant_type'), 'client_credentials');
    CheckEqual(OAuth2FormValue(body, 'scope'), 'read write');
  finally
    client.Free;
  end;
  // the client credentials grant is for authenticated clients only
  client := NewClient('ignored', ocaNone);
  try
    n := fFake.Count;
    try
      client.ClientCredentials;
      Check(false, 'public client credentials');
    except
      on E: EOAuth2 do
        CheckError(E, oeUnauthorizedClient);
    end;
    CheckEqual(fFake.Count, n);
  finally
    client.Free;
  end;
  // client_secret_basic without a secret
  client := NewClient('', ocaSecretBasic);
  try
    try
      client.ExchangeCode('code5', v, 'http://127.0.0.1:4242/callback');
      Check(false, 'basic without secret');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidClient, 'no client_secret');
    end;
    CheckEqual(fFake.Count, n);
  finally
    client.Free;
  end;
end;

procedure TTestOAuth2Client.RefreshAndRevocation;
var
  client: TOAuth2Client;
  t: TOAuth2TokenResponse;
  body: RawUtf8;
begin
  client := NewClient;
  try
    // rotation: the new refresh token replaces the old one
    fFake.Push(200, '{"access_token":"at2","token_type":"Bearer",' +
      '"refresh_token":"rt2","expires_in":60}');
    t := client.Refresh('rt1', 'read');
    CheckEqual(t.AccessToken, 'at2');
    CheckEqual(t.RefreshToken, 'rt2');
    body := fFake.Bodies[0];
    CheckEqual(OAuth2FormValue(body, 'grant_type'), 'refresh_token');
    CheckEqual(OAuth2FormValue(body, 'refresh_token'), 'rt1');
    CheckEqual(OAuth2FormValue(body, 'scope'), 'read');
    CheckEqual(OAuth2FormValue(body, 'client_id'), 'my app');
    CheckEqual(OAuth2FormValue(body, 'resource'), 'https://api.example.com/');
    // no refresh token in the response: the old one is kept
    fFake.Push(200, '{"access_token":"at3","token_type":"Bearer"}');
    t := client.Refresh('rt2');
    CheckEqual(t.AccessToken, 'at3');
    CheckEqual(t.RefreshToken, 'rt2');
    CheckEqual(OAuth2FormValue(fFake.Bodies[1], 'scope'), '');
    // revocation (RFC 7009)
    fFake.Push(200, '');
    client.Revoke('rt2', 'refresh_token');
    CheckEqual(fFake.Urls[2], ISSUER + '/revoke');
    body := fFake.Bodies[2];
    CheckEqual(OAuth2FormValue(body, 'token'), 'rt2');
    CheckEqual(OAuth2FormValue(body, 'token_type_hint'), 'refresh_token');
    CheckEqual(OAuth2FormValue(body, 'client_id'), 'my app');
    fFake.Push(503, '');
    try
      client.Revoke('at3');
      Check(false, '503');
    except
      on E: EOAuth2 do
        CheckError(E, oeServerError, '', 503);
    end;
    fFake.Push(400, '{"error":"unsupported_token_type"}');
    try
      client.Revoke('at3', 'access_token');
      Check(false, 'unsupported_token_type');
    except
      on E: EOAuth2 do
        CheckError(E, oeUnsupportedTokenType, '', 400);
    end;
  finally
    client.Free;
  end;
end;

procedure TTestOAuth2Client.Introspection;
var
  client: TOAuth2Client;
  i: TOAuth2Introspection;
  body: RawUtf8;
  n: integer;
begin
  client := NewClient('secret');
  try
    // request body, endpoint and client_secret_basic authentication
    fFake.Push(200, '{"active":true,"scope":"read write","client_id":"app",' +
      '"sub":"alice","aud":"https://api.example.com/","iss":' +
      '"https://as.example.com","exp":2000003600,"iat":2000000000,' +
      '"token_type":"Bearer","jti":"j1","extension":{"a":1}}');
    i := client.Introspect('at1', 'access_token');
    CheckEqual(fFake.Methods[0], 'POST');
    CheckEqual(fFake.Urls[0], ISSUER + '/introspect');
    CheckEqual(fFake.ContentTypes[0], 'application/x-www-form-urlencoded');
    body := fFake.Bodies[0];
    CheckEqual(OAuth2FormValue(body, 'token'), 'at1');
    CheckEqual(OAuth2FormValue(body, 'token_type_hint'), 'access_token');
    CheckEqual(OAuth2FormValue(body, 'client_secret'), '');
    CheckEqual(fFake.Headers[0], 'Authorization: Basic ' +
      BinToBase64(UrlEncode('my app') + ':secret'));
    // decoding
    Check(i.Active);
    CheckEqual(i.Scope, 'read write');
    CheckEqual(i.ClientId, 'app');
    CheckEqual(i.Subject, 'alice');
    CheckEqual(RawUtf8ArrayToCsv(i.Audience), 'https://api.example.com/');
    CheckEqual(i.Issuer, ISSUER);
    CheckEqual(i.ExpiresAt, 2000003600);
    CheckEqual(i.IssuedAt, 2000000000);
    CheckEqual(i.TokenType, 'Bearer');
    CheckEqual(i.Jti, 'j1');
    // "aud" as an array, no hint
    fFake.Push(200, '{"active":true,"aud":["a","b",3]}');
    i := client.Introspect('rt1');
    CheckEqual(OAuth2FormValue(fFake.Bodies[1], 'token_type_hint'), '');
    Check(i.Active);
    CheckEqual(RawUtf8ArrayToCsv(i.Audience), 'a,b');
    CheckEqual(i.TokenType, '');
    CheckEqual(i.ExpiresAt, 0);
    // an inactive token: nothing else is kept
    fFake.Push(200, '{"active":false,"sub":"alice","scope":"read"}');
    i := client.Introspect('at2');
    Check(not i.Active);
    CheckEqual(i.Subject, '');
    CheckEqual(i.Scope, '');
    Check(i.Audience = nil);
    // an empty token is never sent
    i := client.Introspect('');
    Check(not i.Active);
    CheckEqual(fFake.Count, 3);
    // "active" must be a JSON boolean
    fFake.Push(200, '{"active":"true","sub":"alice"}');
    fFake.Push(200, '{"sub":"alice"}');
    fFake.Push(200, 'not json');
    fFake.Push(200, '[true]');
    fFake.Push(200, '{"ACTIVE":true,"sub":"alice"}'); // case-sensitive names
    for n := 1 to 5 do
      try
        client.Introspect('at3');
        Check(false, 'invalid response');
      except
        on E: EOAuth2 do
          CheckError(E, oeServerError, 'invalid introspection response', 200);
      end;
    // only JSON strings are decoded, with their exact (case-sensitive) name
    fFake.Push(200, '{"active":true,"SUB":"mallory","sub":"alice",' +
      '"Scope":"admin","scope":7,"aud":123,"token_type":true}');
    i := client.Introspect('at3');
    Check(i.Active);
    CheckEqual(i.Subject, 'alice');
    CheckEqual(i.Scope, '');
    CheckEqual(i.TokenType, '');
    Check(i.Audience = nil, 'numeric aud');
    fFake.Push(200, '{"active":true,"aud":[]}');
    Check(client.Introspect('at3').Audience = nil, 'empty aud');
    fFake.Push(200, '{"active":true,"aud":{"a":"b"}}');
    Check(client.Introspect('at3').Audience = nil, 'object aud');
    fFake.Push(200, '{"active":true,"aud":true,"AUD":"x"}');
    Check(client.Introspect('at3').Audience = nil, 'boolean aud');
    // server errors
    fFake.Push(401, '{"error":"invalid_client"}');
    try
      client.Introspect('at3');
      Check(false, '401');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidClient, '', 401);
    end;
    // the introspection endpoint has its own authentication methods
    client.ApplyMetadata(ISSUER, '{"issuer":"https://as.example.com",' +
      '"token_endpoint":"https://as.example.com/token",' +
      '"introspection_endpoint":"https://as.example.com/oauth/introspect",' +
      '"introspection_endpoint_auth_methods_supported":["client_secret_post"]}');
    CheckEqual(client.Config.IntrospectionEndpoint,
      ISSUER + '/oauth/introspect');
    fFake.Push(200, '{"active":false}');
    client.Introspect('at4');
    CheckEqual(fFake.Urls[high(fFake.Urls)], ISSUER + '/oauth/introspect');
    CheckEqual(fFake.Headers[high(fFake.Headers)], '');
    body := fFake.Bodies[high(fFake.Bodies)];
    CheckEqual(OAuth2FormValue(body, 'client_id'), 'my app');
    CheckEqual(OAuth2FormValue(body, 'client_secret'), 'secret');
    // no introspection endpoint in the metadata
    client.ApplyMetadata(ISSUER, '{"issuer":"https://as.example.com",' +
      '"token_endpoint":"https://as.example.com/token"}');
    CheckEqual(client.Config.IntrospectionEndpoint, '');
    try
      client.Introspect('at5');
      Check(false, 'no endpoint');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRequest, 'no introspection endpoint');
    end;
  finally
    client.Free;
  end;
end;

procedure TTestOAuth2Client.Discovery;
var
  client: TOAuth2Client;
  c: TOAuth2ClientConfig;
begin
  c := NewConfig('secret');
  c.Issuer := '';
  c.AuthorizationEndpoint := '';
  c.TokenEndpoint := '';
  c.RevocationEndpoint := '';
  c.RegistrationEndpoint := '';
  client := TOAuth2Client.Create(c, fHttp);
  try
    fFake.Push(200, METADATA_JSON);
    client.Discover(ISSUER);
    CheckEqual(fFake.Methods[0], 'GET');
    CheckEqual(fFake.Urls[0], ISSUER + '/.well-known/oauth-authorization-server');
    CheckEqual(client.Config.Issuer, ISSUER);
    CheckEqual(client.Config.AuthorizationEndpoint, ISSUER + '/authorize');
    CheckEqual(client.Config.TokenEndpoint, ISSUER + '/token');
    CheckEqual(client.Config.RevocationEndpoint, ISSUER + '/revoke');
    CheckEqual(client.Config.RegistrationEndpoint, ISSUER + '/register');
    Check(client.Config.IssParameterSupported);
    CheckEqual(client.Metadata, METADATA_JSON);
    // fallback to OpenID Connect discovery, with an issuer path
    fFake.Push(404, '');
    fFake.Push(200, '{"issuer":"https://as.example.com/t1",' +
      '"authorization_endpoint":"https://as.example.com/t1/auth",' +
      '"token_endpoint":"https://as.example.com/t1/token",' +
      '"token_endpoint_auth_methods_supported":["client_secret_post"]}');
    client.Discover('https://as.example.com/t1');
    CheckEqual(fFake.Urls[1],
      'https://as.example.com/.well-known/oauth-authorization-server/t1');
    CheckEqual(fFake.Urls[2],
      'https://as.example.com/t1/.well-known/openid-configuration');
    CheckEqual(client.Config.TokenEndpoint, 'https://as.example.com/t1/token');
    CheckEqual(client.Config.RevocationEndpoint, '');
    Check(not client.Config.IssParameterSupported);
    // only client_secret_post listed: used by ocaDefault
    fFake.Push(200, TOKEN_JSON);
    client.ExchangeCode('c', OAuth2PkceVerifier, 'https://app.example.com/cb');
    CheckEqual(fFake.Headers[3], '');
    CheckEqual(OAuth2FormValue(fFake.Bodies[3], 'client_secret'), 'secret');
    // issuer mismatch (RFC 8414 3.3)
    fFake.Push(200, METADATA_JSON);
    try
      client.Discover('https://other.example.com');
      Check(false, 'issuer mismatch');
    except
      on E: EOAuth2 do
        CheckError(E, oeServerError, 'the metadata issuer does not match');
    end;
    CheckEqual(client.Config.Issuer, 'https://as.example.com/t1', 'unchanged');
    // S256 is required when the methods are listed
    try
      client.ApplyMetadata(ISSUER, '{"issuer":"https://as.example.com",' +
        '"token_endpoint":"https://as.example.com/token",' +
        '"code_challenge_methods_supported":["plain"]}');
      Check(false, 'no S256');
    except
      on E: EOAuth2 do
        CheckError(E, oeServerError, 'the server does not support PKCE S256');
    end;
    // an endpoint which is not https is refused
    try
      client.ApplyMetadata(ISSUER, '{"issuer":"https://as.example.com",' +
        '"token_endpoint":"http://as.example.com/token"}');
      Check(false, 'http token endpoint');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRequest);
    end;
    // no metadata at all
    fFake.Push(404, '');
    fFake.Push(404, '');
    try
      client.Discover(ISSUER);
      Check(false, 'no metadata');
    except
      on E: EOAuth2 do
        CheckError(E, oeServerError, '', 404);
    end;
    // a loopback http issuer is allowed (development)
    client.ApplyMetadata('http://127.0.0.1:8080', '{"issuer":' +
      '"http://127.0.0.1:8080","token_endpoint":"http://127.0.0.1:8080/token"}');
    CheckEqual(client.Config.TokenEndpoint, 'http://127.0.0.1:8080/token');
    // the revocation endpoint has its own authentication methods
    client.ApplyMetadata(ISSUER, '{"issuer":"https://as.example.com",' +
      '"token_endpoint":"https://as.example.com/token",' +
      '"revocation_endpoint":"https://as.example.com/revoke",' +
      '"revocation_endpoint_auth_methods_supported":["client_secret_post"]}');
    fFake.Push(200, TOKEN_JSON);
    client.ExchangeCode('c', OAuth2PkceVerifier, 'https://app.example.com/cb');
    Check(IdemPChar(pointer(fFake.Headers[high(fFake.Headers)]),
      'AUTHORIZATION: BASIC '), 'token: default basic');
    fFake.Push(200, '');
    client.Revoke('at1');
    CheckEqual(fFake.Headers[high(fFake.Headers)], '');
    CheckEqual(OAuth2FormValue(fFake.Bodies[high(fFake.Bodies)],
      'client_secret'), 'secret');
  finally
    client.Free;
  end;
end;

procedure TTestOAuth2Client.Registration;
var
  client: TOAuth2Client;
  c: TOAuth2ClientConfig;
  r: TOAuth2Registration;
  meta: RawUtf8;
begin
  c := NewConfig;
  c.ClientId := '';
  client := TOAuth2Client.Create(c, fHttp);
  try
    meta := '{"client_name":"Test","redirect_uris":' +
      '["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none"}';
    fFake.Push(201, '{"client_id":"new-id","client_id_issued_at":1,' +
      '"token_endpoint_auth_method":"none",' +
      '"registration_access_token":"rat",' +
      '"registration_client_uri":"https://as.example.com/register/new-id"}');
    r := client.Register(meta, 'initial');
    CheckEqual(fFake.Methods[0], 'POST');
    CheckEqual(fFake.Urls[0], ISSUER + '/register');
    CheckEqual(fFake.ContentTypes[0], 'application/json');
    CheckEqual(fFake.Headers[0], 'Authorization: Bearer initial');
    CheckEqual(fFake.Bodies[0], meta);
    CheckEqual(r.ClientId, 'new-id');
    CheckEqual(r.ClientSecret, '');
    CheckEqual(r.TokenEndpointAuthMethod, 'none');
    CheckEqual(r.RegistrationAccessToken, 'rat');
    CheckEqual(r.RegistrationClientUri, ISSUER + '/register/new-id');
    CheckEqual(client.Config.ClientId, 'new-id');
    Check(client.Config.Auth = ocaNone);
    // a confidential client
    fFake.Push(201, '{"client_id":"id2","client_secret":"sec2",' +
      '"client_secret_expires_at":0,' +
      '"token_endpoint_auth_method":"client_secret_post"}');
    r := client.Register('{"client_name":"Test2"}');
    CheckEqual(fFake.Headers[1], '');
    CheckEqual(r.ClientSecret, 'sec2');
    CheckEqual(client.Config.ClientSecret, 'sec2');
    Check(client.Config.Auth = ocaSecretPost);
    // RFC 7591 3.2.2 error
    fFake.Push(400, '{"error":"invalid_redirect_uri",' +
      '"error_description":"bad uri"}');
    try
      client.Register(meta);
      Check(false, 'invalid_redirect_uri');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidRedirectUri, 'bad uri', 400);
    end;
    try
      client.Register('not json');
      Check(false, 'invalid metadata');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidClientMetadata);
    end;
    CheckEqual(fFake.Count, 3);
    // an authentication method this client can not use is refused
    fFake.Push(201, '{"client_id":"id3",' +
      '"token_endpoint_auth_method":"private_key_jwt"}');
    try
      client.Register('{"client_name":"Test3"}');
      Check(false, 'private_key_jwt');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidClientMetadata, '', 201);
    end;
    CheckEqual(client.Config.ClientId, 'id2', 'unchanged');
  finally
    client.Free;
  end;
end;

procedure TTestOAuth2Client.TokenHolder;
var
  holder: TOAuth2TokenHolder;
  t: TOAuth2TokenResponse;
  exp: TUnixTime;
begin
  holder := TOAuth2TokenHolder.Create(NewClient, {owned=}true);
  try
    holder.OnRenewed := OnRenewed;
    fRenewed := 0;
    Check(not holder.GetToken(t, exp));
    // far from its expiration: no request
    t.AccessToken := 'at1';
    t.TokenType := 'Bearer';
    t.ExpiresIn := 3600;
    t.RefreshToken := 'rt1';
    t.Scope := '';
    t.IdToken := '';
    holder.SetToken(t);
    CheckEqual(holder.AccessToken, 'at1');
    CheckEqual(fFake.Count, 0);
    // a stored token expiring within the skew: refreshed, the refresh
    // token rotated
    holder.SetToken(t, UnixTimeUtc + 30);
    fFake.Push(200, '{"access_token":"at2","token_type":"Bearer",' +
      '"expires_in":3600,"refresh_token":"rt2"}');
    CheckEqual(holder.AccessToken, 'at2');
    CheckEqual(fFake.Count, 1);
    CheckEqual(OAuth2FormValue(fFake.Bodies[0], 'refresh_token'), 'rt1');
    CheckEqual(fRenewed, 1);
    CheckEqual(holder.AccessToken, 'at2');
    CheckEqual(fFake.Count, 1);
    Check(holder.GetToken(t, exp));
    CheckEqual(t.RefreshToken, 'rt2');
    Check(exp >= UnixTimeUtc + 3590);
    // no skew: 30 seconds left are enough
    holder.RefreshSkew := 0;
    holder.SetToken(t, UnixTimeUtc + 30);
    CheckEqual(holder.AccessToken, 'at2');
    CheckEqual(fFake.Count, 1);
    holder.RefreshSkew := 60;
    // explicit invalidation, no refresh token in the response: kept
    holder.Invalidate;
    fFake.Push(200, '{"access_token":"at3","token_type":"Bearer"}');
    CheckEqual(holder.AccessToken, 'at3');
    CheckEqual(OAuth2FormValue(fFake.Bodies[1], 'refresh_token'), 'rt2');
    Check(holder.GetToken(t, exp));
    CheckEqual(t.RefreshToken, 'rt2');
    CheckEqual(exp, 0, 'no expires_in');
    CheckEqual(fRenewed, 2);
    // invalid_grant: the tokens are cleared
    holder.Invalidate;
    fFake.Push(400, '{"error":"invalid_grant"}');
    try
      holder.AccessToken;
      Check(false, 'invalid_grant');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidGrant, '', 400);
    end;
    Check(not holder.GetToken(t, exp));
    try
      holder.AccessToken;
      Check(false, 'no token');
    except
      on E: EOAuth2 do
        CheckError(E, oeInvalidGrant);
    end;
    CheckEqual(fFake.Count, 3);
  finally
    holder.Free;
  end;
  // client credentials renewal
  holder := TOAuth2TokenHolder.Create(NewClient('pwd'), {owned=}true);
  try
    holder.ClientCredentials := true;
    holder.Scope := 'jobs';
    fFake.Push(200, '{"access_token":"cc1","token_type":"Bearer",' +
      '"expires_in":3600}');
    CheckEqual(holder.AccessToken, 'cc1');
    CheckEqual(OAuth2FormValue(fFake.Bodies[3], 'grant_type'),
      'client_credentials');
    CheckEqual(OAuth2FormValue(fFake.Bodies[3], 'scope'), 'jobs');
    CheckEqual(holder.AccessToken, 'cc1');
    CheckEqual(fFake.Count, 4);
  finally
    holder.Free;
  end;
  // a short-lived token which can not be renewed is used until it expires
  holder := TOAuth2TokenHolder.Create(NewClient, {owned=}true);
  try
    t.AccessToken := 'short';
    t.ExpiresIn := 30;
    t.RefreshToken := '';
    holder.SetToken(t);
    CheckEqual(holder.AccessToken, 'short');
    CheckEqual(fFake.Count, 4);
    // the skew is capped to half the lifetime: no renewal storm
    t.RefreshToken := 'rt9';
    holder.SetToken(t);
    CheckEqual(holder.AccessToken, 'short', '30s left > 15s');
    CheckEqual(fFake.Count, 4);
    holder.SetToken(t, UnixTimeUtc + 10);
    fFake.Push(200, '{"access_token":"s2","token_type":"Bearer",' +
      '"expires_in":30}');
    fFake.Push(200, '{"access_token":"s3","token_type":"Bearer",' +
      '"expires_in":30}');
    CheckEqual(holder.AccessToken, 's2');
    CheckEqual(holder.AccessToken, 's2');
    CheckEqual(holder.AccessToken, 's2');
    CheckEqual(fFake.Count, 5, 'one renewal only');
  finally
    holder.Free;
  end;
end;

type
  /// play a browser which follows the redirection
  TBrowserThread = class(TThread)
  protected
    procedure Execute; override;
  public
    Status: integer;
  end;

procedure TBrowserThread.Execute;
var
  http: THttpClientSocket;
begin
  try
    http := THttpClientSocket.Open('127.0.0.1', '18082');
    try
      Status := http.Get('/callback?code=abc');
      if PosEx('close this window', http.Content) = 0 then
        Status := 0;
    finally
      http.Free;
    end;
  except
    Status := -1;
  end;
end;

procedure TTestOAuth2Client.LoopbackReceiver;
var
  browser: TBrowserThread;
  i: integer;
  ok: boolean;
  receiver: TOAuth2LoopbackReceiver;
  http: THttpClientSocket;
  client: TOAuth2Client;
  a: TOAuth2Authorization;
  t: TOAuth2TokenResponse;
  query: RawUtf8;
begin
  receiver := TOAuth2LoopbackReceiver.Create('18082'); // fixed loopback port
  try
    CheckEqual(receiver.Port, '18082');
    Check(receiver.Port <> '');
    CheckEqual(receiver.RedirectUri,
      'http://127.0.0.1:' + receiver.Port + '/callback');
    Check(not receiver.WaitFor(10, query), 'nothing received yet');
    client := NewClient;
    try
      a := client.BeginAuthorization('', receiver.RedirectUri);
      // play the browser, redirected by the authorization server
      http := THttpClientSocket.Open('127.0.0.1', receiver.Port);
      try
        CheckEqual(http.Get('/favicon.ico'), 404);
        CheckEqual(http.Post('/callback', 'x', 'text/plain'), 405);
        CheckEqual(http.Get('/callback?code=abc&state=' + a.State), 200);
        Check(PosEx('close this window', http.Content) > 0);
      finally
        http.Free;
      end;
      Check(receiver.WaitFor(5000, query));
      CheckEqual(query, 'code=abc&state=' + a.State);
      fFake.Push(200, TOKEN_JSON);
      t := client.CompleteAuthorization(a, query);
      CheckEqual(t.AccessToken, 'at1');
      CheckEqual(OAuth2FormValue(fFake.Bodies[0], 'redirect_uri'),
        receiver.RedirectUri);
      CheckEqual(OAuth2FormValue(fFake.Bodies[0], 'code'), 'abc');
    finally
      client.Free;
    end;
  finally
    receiver.Free;
  end;
  // the browser gets its page even if the receiver is freed after WaitFor
  for i := 1 to 20 do
  begin
    receiver := TOAuth2LoopbackReceiver.Create('18082');
    try
      browser := TBrowserThread.Create(false);
      ok := receiver.WaitFor(5000, query);
    finally
      receiver.Free; // at once: any check before would hide the race
    end;
    Check(ok);
    CheckEqual(query, 'code=abc');
    browser.WaitFor;
    CheckEqual(browser.Status, 200);
    browser.Free;
  end;
end;

function TTestOAuth2Client.OnServerRequest(
  Ctxt: THttpServerRequestAbstract): cardinal;
begin
  result := HTTP_SUCCESS;
  if Ctxt.Url = '/token' then
  begin
    // echo what the transport sent
    Ctxt.OutContent := JsonEncode([
      'method', Ctxt.Method,
      'accept', FindIniNameValueU(Ctxt.InHeaders, 'ACCEPT: '),
      'auth', FindIniNameValueU(Ctxt.InHeaders, 'AUTHORIZATION: '),
      'type', Ctxt.InContentType,
      'body', Ctxt.InContent]);
    Ctxt.OutContentType := JSON_CONTENT_TYPE;
  end
  else if Ctxt.Url = '/moved' then
  begin
    Ctxt.OutCustomHeaders := 'Location: http://127.0.0.1:1/token';
    result := HTTP_FOUND;
  end
  else if Ctxt.Url = '/big' then
    Ctxt.OutContent := StringOfChar(AnsiChar('x'), 70000)
  else
    result := HTTP_NOTFOUND;
end;

procedure TTestOAuth2Client.DefaultTransport;
var
  server: THttpServer;
  http: IOAuth2Http;
  root, response: RawUtf8;
  doc: TDocVariantData;
begin
  server := THttpServer.Create('127.0.0.1:18081', nil, nil, 'test', 2, 0);
  try
    server.OnRequest := OnServerRequest;
    server.WaitStarted(10);
    root := 'http://127.0.0.1:' + server.Sock.Port;
    http := TOAuth2Http.Create(5000, 65536);
    CheckEqual(http.Send('POST', root + '/token', 'Authorization: Basic eDp5',
      'a=1&b=2', 'application/x-www-form-urlencoded', response), 200);
    Check(doc.InitJson(response, JSON_FAST));
    CheckEqual(doc.U['method'], 'POST');
    CheckEqual(doc.U['accept'], 'application/json');
    CheckEqual(doc.U['auth'], 'Basic eDp5');
    CheckEqual(doc.U['type'], 'application/x-www-form-urlencoded');
    CheckEqual(doc.U['body'], 'a=1&b=2');
    // a redirection is returned as such, never followed
    CheckEqual(http.Send('GET', root + '/moved', '', '', '', response), 302);
    CheckEqual(http.Send('GET', root + '/none', '', '', '', response), 404);
    // a response larger than the limit is an error
    try
      http.Send('GET', root + '/big', '', '', '', response);
      Check(false, 'too large');
    except
      on E: EOAuth2 do
        CheckEqual(E.Description, 'response too large');
    end;
  finally
    server.Free;
  end;
end;

end.
