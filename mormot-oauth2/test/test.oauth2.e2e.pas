unit test.oauth2.e2e;

// - end-to-end tests: mormot.ext.oauth2.client against mormot.ext.oauth2.server
// over real HTTP on a fixed loopback port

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
  mormot.net.client,
  mormot.ext.oauth2,
  mormot.ext.oauth2.client,
  mormot.ext.oauth2.server;

type
  TTestOAuth2EndToEnd = class(TSynTestCase)
  protected
    fServer: TOAuth2Server;
    procedure OnAuthorize(Sender: TOAuth2Server;
      const Pending: TOAuth2PendingAuthorization;
      const Request: TOAuth2ServerRequest;
      var Response: TOAuth2ServerResponse);
    function FollowAuthorize(const Url: RawUtf8): RawUtf8;
  published
    procedure ClientAgainstServer;
  end;

implementation

const
  E2E_PORT = '18084'; // fixed loopback port: no firewall prompt
  E2E_ISSUER = 'http://127.0.0.1:' + E2E_PORT;
  E2E_RESOURCE = E2E_ISSUER + '/api';
  E2E_REDIRECT = 'http://127.0.0.1:18085/callback'; // captured, never served

{ TTestOAuth2EndToEnd }

procedure TTestOAuth2EndToEnd.OnAuthorize(Sender: TOAuth2Server;
  const Pending: TOAuth2PendingAuthorization;
  const Request: TOAuth2ServerRequest; var Response: TOAuth2ServerResponse);
var
  url: RawUtf8;
begin
  // the application would show its login and consent page here
  url := Sender.ApproveAuthorization(Pending.Id, 'alice',
    OAuth2ScopeJoin(Pending.Scopes));
  Response.Status := HTTP_FOUND;
  Response.ContentType := '';
  Response.Body := '';
  Response.Headers := 'Location: ' + url;
end;

function TTestOAuth2EndToEnd.FollowAuthorize(const Url: RawUtf8): RawUtf8;
var
  http: THttpClientSocket;
  location: RawUtf8;
  p: PtrInt;
begin
  // what the browser does: GET the authorization URL, read the redirection
  result := '';
  http := THttpClientSocket.Open('127.0.0.1', E2E_PORT);
  try
    CheckEqual(http.Get(copy(Url, length(E2E_ISSUER) + 1, maxInt), 5000),
      HTTP_FOUND, 'authorize redirects');
    location := http.Http.HeaderGetValue('LOCATION');
  finally
    http.Free;
  end;
  Check(IdemPChar(pointer(location), pointer(UpperCase(E2E_REDIRECT + '?'))),
    'redirected to the client');
  p := PosExChar('?', location);
  if p > 0 then
    result := copy(location, p + 1, maxInt);
end;

procedure TTestOAuth2EndToEnd.ClientAgainstServer;
var
  settings: TOAuth2ServerSettings;
  http: THttpServer;
  resource: TOAuth2ResourceServer;
  config: TOAuth2ClientConfig;
  client, api: TOAuth2Client;
  reg: TOAuth2Registration;
  i: TOAuth2Introspection;
  auth: TOAuth2Authorization;
  query: RawUtf8;
  t1, t2: TOAuth2TokenResponse;
  at: TOAuth2AccessToken;
begin
  settings := OAuth2ServerSettings(E2E_ISSUER);
  AddRawUtf8(settings.Resources, E2E_RESOURCE);
  AddRawUtf8(settings.ScopesSupported, 'read');
  AddRawUtf8(settings.ScopesSupported, 'write');
  settings.DynamicRegistration := true;
  AddRawUtf8(settings.RedirectAllowlist, 'http://127.0.0.1/callback');
  AddRawUtf8(settings.IntrospectionClients, 'api');
  fServer := TOAuth2Server.Create(settings, OAuth2JwtHS256('e2e test secret'));
  // a resource server in another process, allowed to introspect
  fServer.AddClient('api', 'api secret', oamSecretBasic,
    [ogtClientCredentials], [], []);
  resource := fServer.NewResourceServer(E2E_RESOURCE, ['read', 'write']);
  fServer.OnGrantRevoked := resource.GrantRevoked;
  fServer.OnAuthorize := OnAuthorize;
  http := THttpServer.Create('127.0.0.1:' + E2E_PORT, nil, nil, 'e2e', 2, 0);
  try
    http.OnRequest := fServer.Request;
    http.WaitStarted(10);
    Finalize(config);
    FillCharFast(config, SizeOf(config), 0);
    config.Issuer := E2E_ISSUER;
    config.RedirectUri := E2E_REDIRECT;
    config.Scope := 'read write';
    config.Resource := E2E_RESOURCE;
    client := TOAuth2Client.Create(config);
    config.ClientId := 'api';
    config.ClientSecret := 'api secret';
    api := TOAuth2Client.Create(config);
    try
      // RFC 8414 discovery, then RFC 7591 dynamic registration
      client.Discover;
      CheckEqual(client.Config.TokenEndpoint, E2E_ISSUER + '/oauth/token');
      Check(client.Config.IssParameterSupported, 'RFC 9207 advertised');
      reg := client.Register('{"client_name":"e2e","redirect_uris":["' +
        E2E_REDIRECT + '"],"grant_types":["authorization_code",' +
        '"refresh_token"],"token_endpoint_auth_method":"none"}');
      Check(reg.ClientId <> '', 'registered');
      CheckEqual(client.Config.ClientId, reg.ClientId);
      // authorization code flow with PKCE S256
      auth := client.BeginAuthorization;
      query := FollowAuthorize(auth.Url);
      CheckEqual(OAuth2FormValue(query, 'iss'), E2E_ISSUER);
      t1 := client.CompleteAuthorization(auth, query);
      Check(t1.AccessToken <> '', 'access token');
      Check(t1.RefreshToken <> '', 'refresh token');
      // the protected API accepts the bearer
      Check(resource.Verify('Bearer ' + t1.AccessToken, ['read'], at) = oeNone,
        'bearer accepted');
      CheckEqual(at.Subject, 'alice');
      CheckEqual(at.Audience, E2E_RESOURCE);
      CheckEqual(at.ClientId, reg.ClientId);
      Check(resource.Verify('Bearer ' + t1.AccessToken, ['admin'], at) =
        oeInsufficientScope, 'unknown scope refused');
      // a replayed code is refused
      try
        client.CompleteAuthorization(auth, query);
        Check(false, 'code replay must fail');
      except
        on E: EOAuth2 do
          Check(E.Error = oeInvalidGrant, 'replay is invalid_grant');
      end;
      // the replay revoked the grant: start again for the refresh part
      Check(resource.Verify('Bearer ' + t1.AccessToken, [], at) =
        oeInvalidToken, 'replay revoked the first grant');
      auth := client.BeginAuthorization;
      t1 := client.CompleteAuthorization(auth, FollowAuthorize(auth.Url));
      // refresh rotation
      t2 := client.Refresh(t1.RefreshToken);
      Check(t2.AccessToken <> t1.AccessToken, 'new access token');
      Check(t2.RefreshToken <> t1.RefreshToken, 'rotated refresh token');
      Check(resource.Verify('Bearer ' + t2.AccessToken, ['write'], at) = oeNone);
      // RFC 7662 introspection by the API, of the issued tokens
      api.Discover;
      CheckEqual(api.Config.IntrospectionEndpoint,
        E2E_ISSUER + '/oauth/introspect');
      i := api.Introspect(t2.AccessToken, 'access_token');
      Check(i.Active, 'access token active');
      CheckEqual(i.TokenType, 'Bearer');
      CheckEqual(i.Subject, 'alice');
      CheckEqual(i.ClientId, reg.ClientId);
      CheckEqual(i.Scope, 'read write');
      CheckEqual(i.Issuer, E2E_ISSUER);
      CheckEqual(length(i.Audience), 1);
      if i.Audience <> nil then
        CheckEqual(i.Audience[0], E2E_RESOURCE);
      CheckEqual(i.Jti, at.Jti);
      Check(i.ExpiresAt > i.IssuedAt);
      i := api.Introspect(t2.RefreshToken, 'refresh_token');
      Check(i.Active, 'refresh token active');
      CheckEqual(i.TokenType, '', 'not an access token');
      CheckEqual(i.Subject, 'alice');
      Check(not api.Introspect(t1.RefreshToken).Active, 'rotated refresh token');
      Check(not api.Introspect('garbage').Active, 'garbage');
      // a public client may not introspect
      try
        client.Introspect(t2.AccessToken);
        Check(false, 'public client must fail');
      except
        on E: EOAuth2 do
          Check((E.Error = oeInvalidClient) and
                (E.Status = 401), 'public client refused');
      end;
      // RFC 7009 revocation ends the grant for every token
      client.Revoke(t2.RefreshToken, 'refresh_token');
      Check(not api.Introspect(t2.AccessToken).Active, 'revoked access token');
      Check(not api.Introspect(t2.RefreshToken, 'refresh_token').Active,
        'revoked refresh token');
      Check(resource.Verify('Bearer ' + t2.AccessToken, [], at) =
        oeInvalidToken, 'revoked');
      try
        client.Refresh(t2.RefreshToken);
        Check(false, 'refresh after revocation must fail');
      except
        on E: EOAuth2 do
          Check(E.Error = oeInvalidGrant);
      end;
    finally
      api.Free;
      client.Free;
    end;
  finally
    http.Free;
    resource.Free;
    FreeAndNil(fServer);
  end;
end;

end.
