// - OAuth 2.1 client demo: discovery, dynamic registration, authorization
// code flow with PKCE through a loopback redirection, then one refresh
// - usage: oauth2.client.demo <issuer> [client_id [client_secret]] [-scope "a b"]
program oauth2.client.demo;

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
  mormot.core.json,
  {$ifdef OSPOSIX}
  mormot.lib.openssl11, // for TLS - Windows has its own
  {$endif OSPOSIX}
  mormot.ext.oauth2,
  mormot.ext.oauth2.client;

const
  /// how long the user has to authorize in the browser
  WAIT_MS = 5 * 60 * 1000;
  /// fixed loopback port of the redirection: the same firewall rule each run
  REDIRECT_PORT = '18090';

/// a token shortened for display: never print a whole token
function Masked(const Token: RawUtf8): RawUtf8;
begin
  if Token = '' then
    result := '(none)'
  else if length(Token) <= 12 then
    result := '***'
  else
    result := copy(Token, 1, 6) + '...' + copy(Token, length(Token) - 3, 4);
end;

procedure ShowToken(const Title: RawUtf8; const Token: TOAuth2TokenResponse);
begin
  ConsoleWrite(Title, ccLightGreen);
  ConsoleWrite('  access_token:  %', [Masked(Token.AccessToken)]);
  ConsoleWrite('  token_type:    %', [Token.TokenType]);
  ConsoleWrite('  expires_in:    %', [Token.ExpiresIn]);
  ConsoleWrite('  refresh_token: %', [Masked(Token.RefreshToken)]);
  ConsoleWrite('  scope:         %', [Token.Scope]);
  if Token.IdToken <> '' then
    ConsoleWrite('  id_token:      %', [Masked(Token.IdToken)]);
end;

procedure Run;
var
  config: TOAuth2ClientConfig;
  client: TOAuth2Client;
  receiver: TOAuth2LoopbackReceiver;
  reg: TOAuth2Registration;
  auth: TOAuth2Authorization;
  token: TOAuth2TokenResponse;
  issuer, query: RawUtf8;
  i, n: integer;
  args: TRawUtf8DynArray;
begin
  // parse the command line
  config.Scope := '';
  args := nil;
  i := 1;
  while i <= ParamCount do
  begin
    if (ParamStr(i) = '-scope') and
       (i < ParamCount) then
    begin
      inc(i);
      config.Scope := StringToUtf8(ParamStr(i));
    end
    else
      AddRawUtf8(args, StringToUtf8(ParamStr(i)));
    inc(i);
  end;
  n := length(args);
  if n = 0 then
  begin
    ConsoleWrite('usage: oauth2.client.demo <issuer> [client_id ' +
      '[client_secret]] [-scope "a b"]', ccYellow);
    exit;
  end;
  issuer := args[0];
  config.ClientId := '';
  config.ClientSecret := '';
  if n > 1 then
    config.ClientId := args[1];
  if n > 2 then
    config.ClientSecret := args[2];
  config.Auth := ocaDefault;
  config.Issuer := issuer;
  config.AuthorizationEndpoint := '';
  config.TokenEndpoint := '';
  config.RevocationEndpoint := '';
  config.RegistrationEndpoint := '';
  config.RedirectUri := '';
  config.Resource := '';
  config.ExtraAuthorizeParams := '';
  config.IssParameterSupported := false;
  client := TOAuth2Client.Create(config);
  try
    // 1. discovery (RFC 8414, then OpenID Connect)
    client.Discover;
    ConsoleWrite('Discovered %', [client.Config.Issuer], ccLightCyan);
    ConsoleWrite('  authorization: %', [client.Config.AuthorizationEndpoint]);
    ConsoleWrite('  token:         %', [client.Config.TokenEndpoint]);
    // 2. the loopback redirection receiver (RFC 8252 7.3)
    receiver := TOAuth2LoopbackReceiver.Create(REDIRECT_PORT);
    try
      ConsoleWrite('Listening on %', [receiver.RedirectUri], ccLightCyan);
      // 3. dynamic registration (RFC 7591) when no client_id was given
      if client.Config.ClientId = '' then
      begin
        reg := client.Register(JsonEncode([
          'client_name', 'mORMot OAuth2 client demo',
          'redirect_uris', '[', receiver.RedirectUri, ']',
          'grant_types', '[', 'authorization_code', 'refresh_token', ']',
          'response_types', '[', 'code', ']',
          'token_endpoint_auth_method', 'none']));
        ConsoleWrite('Registered client_id %', [reg.ClientId], ccLightCyan);
      end;
      // 4. authorization code flow with PKCE S256
      auth := client.BeginAuthorization('', receiver.RedirectUri);
      ConsoleWrite('Open this URL in your browser:', ccWhite);
      ConsoleWrite(auth.Url, ccYellow);
      if not receiver.WaitFor(WAIT_MS, query) then
      begin
        ConsoleWrite('No redirection received in time', ccLightRed);
        exit;
      end;
    finally
      receiver.Free;
    end;
    token := client.CompleteAuthorization(auth, query);
    ShowToken('Token response:', token);
    // 5. refresh once
    if token.RefreshToken <> '' then
    begin
      token := client.Refresh(token.RefreshToken);
      ShowToken('Refreshed:', token);
    end
    else
      ConsoleWrite('No refresh token was issued', ccLightGray);
  finally
    client.Free;
  end;
end;

begin
  try
    Run;
  except
    on E: Exception do
    begin
      ConsoleWrite('%: %', [E.ClassType, E.Message], ccLightRed);
      ExitCode := 1;
    end;
  end;
end.
