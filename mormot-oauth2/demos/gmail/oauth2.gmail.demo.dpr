// - Gmail connector demo on TOAuth2Client: signs in with Google in the browser,
// keeps the refresh token encrypted for the next runs, then lists the last
// messages of the inbox
// - usage: oauth2.gmail.demo <client_secret.json> [count | -logout]
// where <client_secret.json> is the file of a "Desktop app" OAuth client, as
// downloaded from the Google Cloud console - see the README for the setup
program oauth2.gmail.demo;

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
  mormot.core.variants,
  mormot.crypt.core,
  {$ifdef OSPOSIX}
  mormot.lib.openssl11, // for TLS - Windows has its own
  {$endif OSPOSIX}
  mormot.ext.oauth2,
  mormot.ext.oauth2.client;

const
  GOOGLE_ISSUER = 'https://accounts.google.com';
  GMAIL_API = 'https://gmail.googleapis.com/gmail/v1/users/me/';
  /// the smallest scope which can read and search the messages
  GMAIL_SCOPE = 'https://www.googleapis.com/auth/gmail.readonly';
  /// how long the user has to authorize in the browser
  WAIT_MS = 5 * 60 * 1000;
  /// fixed loopback port of the redirection: the same firewall rule each run
  REDIRECT_PORT = '18090';

type
  EGmail = class(ESynException);

  /// what a connector adds to TOAuth2Client: the settings of the provider, the
  // storage of the tokens, and the calls to its API
  TGmailConnector = class
  protected
    fHttp: IOAuth2Http;
    fClient: TOAuth2Client;
    fTokens: TOAuth2TokenHolder;
    fTokenFile: TFileName;
    procedure SaveToken(Sender: TOAuth2TokenHolder;
      const Token: TOAuth2TokenResponse; ExpiresAt: TUnixTime);
    function LoadToken: boolean;
    procedure SignIn;
    function Get(const Path: RawUtf8): variant;
  public
    constructor Create(const ClientId: RawUtf8; const ClientSecret: SpiUtf8);
    destructor Destroy; override;
    /// use the stored refresh token, or sign in with the browser
    procedure Connect;
    /// revoke the stored refresh token, and forget it
    procedure SignOut;
    /// write the last messages of the inbox to the console
    procedure ListMessages(Count: integer);
  end;

constructor TGmailConnector.Create(const ClientId: RawUtf8;
  const ClientSecret: SpiUtf8);
var
  config: TOAuth2ClientConfig;
begin
  FillCharFast(config, SizeOf(config), 0);
  config.ClientId := ClientId;
  config.ClientSecret := ClientSecret;
  config.Issuer := GOOGLE_ISSUER;
  config.Scope := GMAIL_SCOPE;
  // Google only issues a refresh token with those two parameters
  config.ExtraAuthorizeParams := 'access_type=offline&prompt=consent';
  fTokenFile := GetSystemPath(spUserData) + 'oauth2.gmail.demo.token';
  fHttp := TOAuth2Http.Create;
  fClient := TOAuth2Client.Create(config, fHttp);
  fTokens := TOAuth2TokenHolder.Create(fClient);
  fTokens.OnRenewed := SaveToken;
  fClient.Discover;
end;

destructor TGmailConnector.Destroy;
begin
  fTokens.Free;
  fClient.Free;
  inherited Destroy;
end;

procedure TGmailConnector.SaveToken(Sender: TOAuth2TokenHolder;
  const Token: TOAuth2TokenResponse; ExpiresAt: TUnixTime);
begin
  // the access token is short-lived: only the refresh token is worth storing
  if Token.RefreshToken <> '' then
    if not FileFromString(CryptDataForCurrentUser(Token.RefreshToken,
        fClient.Config.ClientId, {encrypt=}true), fTokenFile) then
      raise EGmail.CreateUtf8('Unable to write %', [fTokenFile]);
end;

function TGmailConnector.LoadToken: boolean;
var
  token: TOAuth2TokenResponse;
begin
  FillCharFast(token, SizeOf(token), 0);
  // returns '' if the file was written by another user or for another client
  token.RefreshToken := CryptDataForCurrentUser(StringFromFile(fTokenFile),
    fClient.Config.ClientId, {encrypt=}false);
  result := token.RefreshToken <> '';
  if result then
    fTokens.SetToken(token); // no access token yet: renewed at first use
end;

procedure TGmailConnector.SignIn;
var
  receiver: TOAuth2LoopbackReceiver;
  auth: TOAuth2Authorization;
  token: TOAuth2TokenResponse;
  query: RawUtf8;
begin
  receiver := TOAuth2LoopbackReceiver.Create(REDIRECT_PORT);
  try
    auth := fClient.BeginAuthorization('', receiver.RedirectUri);
    ConsoleWrite('Open this URL in your browser:', ccWhite);
    ConsoleWrite(auth.Url, ccYellow);
    if not receiver.WaitFor(WAIT_MS, query) then
      raise EGmail.CreateU('No redirection received in time');
  finally
    receiver.Free;
  end;
  token := fClient.CompleteAuthorization(auth, query);
  fTokens.SetToken(token);
  SaveToken(fTokens, token, 0);
end;

procedure TGmailConnector.Connect;
begin
  if LoadToken then
    try
      fTokens.AccessToken;
      exit;
    except
      on E: EOAuth2 do
        if E.Error <> oeInvalidGrant then
          raise;
        // expired or revoked, e.g. after 7 days for an application in "Testing"
    end;
  SignIn;
end;

procedure TGmailConnector.SignOut;
var
  token: TOAuth2TokenResponse;
  expires: TUnixTime;
begin
  if LoadToken then
  begin
    fTokens.GetToken(token, expires);
    try
      fClient.Revoke(token.RefreshToken, 'refresh_token');
    except
      on E: EOAuth2 do
        if E.Status <> HTTP_BADREQUEST then // 400 = was already revoked
          raise;
    end;
    fTokens.Clear;
  end;
  DeleteFile(fTokenFile);
end;

function TGmailConnector.Get(const Path: RawUtf8): variant;
var
  response, error: RawUtf8;
  status: integer;
  retried: boolean;
begin
  retried := false;
  repeat
    // AccessToken renews the token when it is about to expire
    status := fHttp.Send('GET', GMAIL_API + Path,
      'Authorization: Bearer ' + fTokens.AccessToken, '', '', response);
    if (status <> HTTP_UNAUTHORIZED) or
       retried then
      break;
    fTokens.Invalidate; // refused before its time: renew it, once
    retried := true;
  until false;
  result := _JsonFast(response);
  if status = HTTP_SUCCESS then
    exit;
  error := VariantToUtf8(_Safe(result)^.GetValueByPath('error.message'));
  raise EGmail.CreateUtf8('Gmail answered %: %', [status, error]);
end;

/// the text of a message comes from anyone: no control char to the terminal
function Printable(const Text: RawUtf8): RawUtf8;
var
  i: PtrInt;
begin
  result := Text;
  for i := 1 to length(result) do
    if (result[i] < ' ') or
       (result[i] = #127) then
      result[i] := ' ';
end;

procedure TGmailConnector.ListMessages(Count: integer);
var
  profile, list, msg: variant;
  ids, headers: PDocVariantData;
  name, value, from, subject, date: RawUtf8;
  i, j: PtrInt;
begin
  profile := Get('profile');
  ConsoleWrite('Inbox of %',
    [Printable(_Safe(profile)^.U['emailAddress'])], ccLightGreen);
  list := Get(FormatUtf8('messages?labelIds=INBOX&maxResults=%', [Count]));
  ids := _Safe(list)^.A['messages'];
  if ids^.Count = 0 then
    ConsoleWrite('  no message', ccLightGray);
  for i := 0 to ids^.Count - 1 do
  begin
    // the list has only identifiers: ask for the headers of each message
    msg := Get(FormatUtf8('messages/%?format=metadata&metadataHeaders=From&' +
      'metadataHeaders=Subject&metadataHeaders=Date',
      [ids^._[i]^.U['id']]));
    from := '';
    subject := '';
    date := '';
    headers := _Safe(msg)^.O['payload']^.A['headers'];
    for j := 0 to headers^.Count - 1 do
    begin
      name := headers^._[j]^.U['name'];
      value := Printable(headers^._[j]^.U['value']);
      if PropNameEquals(name, 'From') then
        from := value
      else if PropNameEquals(name, 'Subject') then
        subject := value
      else if PropNameEquals(name, 'Date') then
        date := value;
    end;
    ConsoleWrite(subject, ccWhite);
    ConsoleWrite('  % - %', [from, date], ccLightGray);
  end;
end;

procedure Run;
var
  gmail: TGmailConnector;
  json: RawUtf8;
  settings: variant;
  installed: PDocVariantData;
  count: integer;
  logout: boolean;
begin
  if (ParamCount < 1) or
     (ParamCount > 2) then
  begin
    ConsoleWrite('usage: oauth2.gmail.demo <client_secret.json> ' +
      '[count | -logout]', ccYellow);
    exit;
  end;
  json := StringFromFile(ParamStr(1));
  settings := _JsonFast(json);
  installed := _Safe(settings)^.O['installed'];
  if installed^.U['client_id'] = '' then
    raise EGmail.CreateUtf8('% is not the JSON file of a "Desktop app" client',
      [ParamStr(1)]);
  logout := ParamStr(2) = '-logout';
  count := StrToIntDef(ParamStr(2), 10);
  if count < 1 then
    count := 1
  else if count > 100 then
    count := 100;
  gmail := TGmailConnector.Create(
    installed^.U['client_id'], installed^.U['client_secret']);
  try
    if logout then
    begin
      gmail.SignOut;
      ConsoleWrite('Signed out', ccLightGreen);
    end
    else
    begin
      gmail.Connect;
      gmail.ListMessages(count);
    end;
  finally
    gmail.Free;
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
