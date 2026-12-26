unit mormot.ext.oauth2.clients;

// -----------------------------------------------------------------------------
// the clients met by an authorization server open to AI applications (MCP) -
// pure mORMot 2
// - redirect URIs of ChatGPT, Claude, VS Code, Cursor and local tools, for the
// allowlist of TOAuth2Server
// - TOAuth2ClientDocuments resolves the client_id which is the https URL of its
// own metadata: OAuth Client ID Metadata Documents, i.e. the IETF draft
// draft-ietf-oauth-client-id-metadata-document used by the MCP specification
// - these URLs come from anonymous requests: TOAuth2SafeHttps only connects to
// public addresses, follows no redirection, and bounds the size and the time
// of a response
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
  mormot.core.data,
  mormot.core.json,
  mormot.core.variants,
  mormot.core.threads,
  mormot.core.log,
  mormot.crypt.core,
  mormot.net.sock,
  mormot.net.http,
  mormot.net.dns,
  {$ifdef OSPOSIX}
  mormot.lib.openssl11, // the TLS layer of TCrtSocket
  {$endif OSPOSIX}
  mormot.ext.oauth2,
  mormot.ext.oauth2.server;


{ ************ Redirect URIs of the AI applications }

const
  /// the redirect URI of Claude on the web, desktop and mobile
  OAUTH2_REDIRECT_CLAUDE = 'https://claude.ai/api/mcp/auth_callback';
  /// the stable redirect URI of ChatGPT, for a server with RFC 9207 "iss", as
  // TOAuth2Server
  OAUTH2_REDIRECT_CHATGPT =
    'https://chatgpt.com/connector_platform_oauth_redirect';
  /// the other redirect URIs of ChatGPT, one per connection
  OAUTH2_REDIRECT_CHATGPT_ANY = 'https://chatgpt.com/connector/oauth/*';
  /// the redirect URI of VS Code through its web site
  OAUTH2_REDIRECT_VSCODE = 'https://vscode.dev/redirect';
  /// the loopback redirect URI of VS Code, on any port
  OAUTH2_REDIRECT_VSCODE_LOCAL = 'http://127.0.0.1/';
  /// the redirect URI of the Cursor web agents
  OAUTH2_REDIRECT_CURSOR = 'https://www.cursor.com/agents/mcp/oauth/callback';
  /// the redirect URIs of command line tools as Claude Code, on any port
  OAUTH2_REDIRECT_LOCALHOST = 'http://localhost/callback';
  OAUTH2_REDIRECT_LOOPBACK = 'http://127.0.0.1/callback';

/// all the OAUTH2_REDIRECT_* above, for TOAuth2ServerSettings.RedirectAllowlist
// - these URIs belong to their vendors, which may change them: check their
// documentation, and prefer your own list if you only expect some of them
function OAuth2AiRedirectUris: TRawUtf8DynArray;


{ ************ Bounded HTTPS client, for URLs which can't be trusted }

/// true if this IPv4 or IPv6 text address is a public unicast address
// - false for private, loopback, link-local, shared, documentation, multicast
// or reserved addresses (RFC 6890), for IPv6 addresses embedding an IPv4 one,
// and for any text which is not an address
function OAuth2IsPublicIP(const Ip: RawUtf8): boolean;

type
  /// why TOAuth2SafeHttps.Get got no HTTP response
  // - ohfNotPublic: the host has a non-public address, and was not connected
  TOAuth2HttpsFailure = (
    ohfNone,
    ohfNotResolved,
    ohfNotPublic,
    ohfConnection,
    ohfCertificate,
    ohfTimeout,
    ohfTooLarge,
    ohfInvalid);

const
  /// the TOAuth2HttpsFailure as text, for the logs
  OAUTH2_HTTPS_FAILURE_TEXT: array[TOAuth2HttpsFailure] of RawUtf8 = (
    '',
    'host not resolved',
    'not a public address',
    'connection failed',
    'TLS or certificate error',
    'timeout',
    'response too large',
    'invalid response');

type
  /// the response of TOAuth2SafeHttps.Get
  TOAuth2HttpsResponse = record
    /// the HTTP status, 0 on failure
    Status: integer;
    /// the response body, for Status = 200 only
    Body: RawUtf8;
    /// the response headers
    Headers: RawUtf8;
    /// the reason if Status = 0
    Failure: TOAuth2HttpsFailure;
  end;

  /// abort the connections of TOAuth2SafeHttps at their deadline
  // - a socket timeout is per operation: a server sending one byte at a time
  // would never reach it
  TOAuth2HttpsWatchdog = class(TThread)
  protected
    fSafe: TLightLock;
    fEvent: TSynEvent;
    fSocket: array of TCrtSocket;
    fDeadline: array of Int64;
    procedure Execute; override;
  public
    /// start the thread
    constructor Create; reintroduce;
    /// stop the thread
    destructor Destroy; override;
    /// abort aSocket once GetTickCount64 reaches aDeadline
    procedure Watch(aSocket: TCrtSocket; aDeadline: Int64);
    /// to be called before the handle of aSocket is released, maybe twice
    procedure Unwatch(aSocket: TCrtSocket);
  end;

  /// a HTTPS GET client for URLs given by anonymous callers
  // - every address of the host is resolved first, and all must be public; the
  // connection is then made to these very addresses, never resolved again, and
  // the connected one is checked once more (no DNS rebinding)
  // - port 443 only, with a valid certificate for the host
  // - never follows a redirection: it is returned as any other status
  // - the headers and the body are bounded, and so is the total time, DNS and
  // TLS included
  // - THttpClientSocket is not used on purpose: it resolves the host by itself
  // - thread-safe once its properties are set
  TOAuth2SafeHttps = class(TSynPersistent)
  protected
    fDnsServers: TRawUtf8DynArray;
    fUserAgent: RawUtf8;
    fMaxSize: integer;
    fTimeoutMS: integer;
    fPort: RawUtf8;       // always '443', but in the tests
    fTls: TNetTlsContext; // the system defaults, but in the tests
    fSafe: TLightLock;
    fWatchdog: TOAuth2HttpsWatchdog;
    // OAuth2IsPublicIP(), only overriden by the tests
    function AllowedIP(const Ip: RawUtf8): boolean; virtual;
    // the addresses of a host from the DNS servers
    function Resolve(const Host: RawUtf8; Deadline: Int64;
      out Ips: TRawUtf8DynArray): boolean; virtual;
    procedure SetMaxSize(Value: integer);
    function Watchdog: TOAuth2HttpsWatchdog;
    procedure Request(const Host, Target: RawUtf8;
      const Ips: TRawUtf8DynArray; Deadline: Int64;
      var Response: TOAuth2HttpsResponse);
  public
    /// initialize the client
    // - aDnsServers is a CSV of the DNS servers to ask, '' for the ones of the
    // system
    constructor Create(const aDnsServers: RawUtf8 = ''); reintroduce;
    /// finalize the client
    destructor Destroy; override;
    /// GET https://Host + Target
    // - never raises: see Status and Failure of the response
    function Get(const Host, Target: RawUtf8): TOAuth2HttpsResponse; virtual;
    /// the User-Agent header, 'mORMot-OAuth2' by default
    property UserAgent: RawUtf8
      read fUserAgent write fUserAgent;
    /// the largest body accepted - 5120 bytes by default, as recommended for a
    // Client ID Metadata Document, and 1 MB at most
    property MaxSize: integer
      read fMaxSize write SetMaxSize;
    /// the longest total time of a request - 5000 ms by default
    property TimeoutMS: integer
      read fTimeoutMS write fTimeoutMS;
  end;


{ ************ Client ID Metadata Documents }

/// '' if ClientId may be the URL of a Client ID Metadata Document, else why not
// - https on a domain name, with a path other than '/', without port, user
// information, query, fragment nor dot segments, 512 characters at most
// - stricter than the draft, which tolerates a port and a query
function OAuth2ClientDocumentUrlError(const ClientId: RawUtf8): RawUtf8;

/// decode and validate the document fetched at the ClientId URL
// - fills Client.Name (the host if there is no "client_name"), RedirectUris and
// GrantTypes on ocdValid, or the Reason otherwise
// - only public clients: a document declaring a shared secret is invalid, and
// one which only supports private_key_jwt can't be used
// - redirect URIs of another kind than the ones of TOAuth2Server, as
// 'cursor://...', are ignored if there is at least a supported one
function OAuth2ClientDocumentParse(const ClientId, Json: RawUtf8;
  out Client: TOAuth2ClientInfo;
  out Reason: RawUtf8): TOAuth2ClientDocumentResult;

type
  /// a number of events per minute for each key, in a fixed amount of memory
  // - keys sharing a slot share its count: a few keys may be limited too soon,
  // none is ever forgotten; the slots are not predictable by the callers
  TOAuth2RateLimiter = class(TSynPersistent)
  protected
    fSafe: TLightLock;
    fSeed: RawUtf8;
    fMinute: array[word] of cardinal;
    fCount: array[word] of integer;
  public
    /// initialize the limiter
    constructor Create; override;
    /// count one event of Key - false if there were MaxPerMinute already
    // - MaxPerMinute <= 0 means no limit
    function Accept(const Key: RawUtf8; MaxPerMinute: integer;
      TickCount64: Int64): boolean;
  end;

  /// the IOAuth2ClientResolver of Client ID Metadata Documents
  // - e.g. to accept any MCP client, or only the ones of some hosts:
  // ! server.ClientResolver := TOAuth2ClientDocuments.Create([]);
  // ! server.ClientResolver := TOAuth2ClientDocuments.Create(
  // !   ['claude.ai', 'chatgpt.com', 'vscode.dev']);
  // - the fetches are bounded by TOAuth2SafeHttps, and limited per URL, per
  // remote IP and per host since anyone may ask for one; a limited fetch is
  // ocdUnavailable, so that a stored document is still used
  // - an error or an invalid document is never cached
  // - thread-safe once its properties are set
  TOAuth2ClientDocuments = class(TInterfacedObject, IOAuth2ClientResolver)
  protected
    fHttps: TOAuth2SafeHttps;
    fAllowedHosts: TRawUtf8DynArray;
    fLimiter: TOAuth2RateLimiter;
    fActive: integer;
    fMaxActive: integer;
    fMaxPerUrl: integer;
    fMaxPerIP: integer;
    fMaxPerHost: integer;
    fMinCacheSeconds: integer;
    fMaxCacheSeconds: integer;
    fDefaultCacheSeconds: integer;
    function HostAllowed(const Host: RawUtf8): boolean;
    function CacheSecondsOf(const Headers: RawUtf8): integer;
  public
    /// initialize the resolver
    // - aAllowedHosts are the only hosts whose documents are accepted, e.g.
    // 'claude.ai', or '.example.com' for its subdomains - [] for any public host
    // - aHttps is owned, a new TOAuth2SafeHttps if nil
    constructor Create(const aAllowedHosts: array of RawUtf8;
      aHttps: TOAuth2SafeHttps = nil); reintroduce;
    /// finalize the resolver
    destructor Destroy; override;
    /// IOAuth2ClientResolver implementation
    function Resolve(const ClientId, RemoteIP: RawUtf8;
      out Client: TOAuth2ClientInfo; out CacheSeconds: integer;
      out Reason: RawUtf8): TOAuth2ClientDocumentResult;
    /// the HTTPS client, e.g. to change its limits
    property Https: TOAuth2SafeHttps
      read fHttps;
    /// how many fetches may run at once, each one in the thread of its HTTP
    // request - 4 by default, 0 for no limit
    property MaxActive: integer
      read fMaxActive write fMaxActive;
    /// how many fetches per minute of the same URL - 5 by default
    property MaxPerUrl: integer
      read fMaxPerUrl write fMaxPerUrl;
    /// how many fetches per minute for the same remote IP - 10 by default
    // - behind a reverse proxy, the HTTP server shall know the actual IP
    property MaxPerIP: integer
      read fMaxPerIP write fMaxPerIP;
    /// how many fetches per minute from the same host - 60 by default
    property MaxPerHost: integer
      read fMaxPerHost write fMaxPerHost;
    /// the shortest time a document is used without a new fetch, whatever its
    // Cache-Control - 300 seconds by default
    property MinCacheSeconds: integer
      read fMinCacheSeconds write fMinCacheSeconds;
    /// the longest time a document is used without a new fetch, whatever its
    // Cache-Control - 86400 seconds (1 day) by default
    property MaxCacheSeconds: integer
      read fMaxCacheSeconds write fMaxCacheSeconds;
    /// how long a document without any Cache-Control max-age is used without a
    // new fetch - 3600 seconds by default
    property DefaultCacheSeconds: integer
      read fDefaultCacheSeconds write fDefaultCacheSeconds;
  end;


implementation


{ ************ Redirect URIs of the AI applications }

function OAuth2AiRedirectUris: TRawUtf8DynArray;
begin
  result := TRawUtf8DynArrayFrom([
    OAUTH2_REDIRECT_CLAUDE,
    OAUTH2_REDIRECT_CHATGPT,
    OAUTH2_REDIRECT_CHATGPT_ANY,
    OAUTH2_REDIRECT_VSCODE,
    OAUTH2_REDIRECT_VSCODE_LOCAL,
    OAUTH2_REDIRECT_CURSOR,
    OAUTH2_REDIRECT_LOCALHOST,
    OAUTH2_REDIRECT_LOOPBACK]);
end;


{ ************ Bounded HTTPS client }

function IsPublicIP4(b: PByteArray): boolean;
begin
  result := false;
  case b[0] of
    0, 10, 127:
      exit;
    100:
      if b[1] in [64..127] then
        exit; // shared address space
    169:
      if b[1] = 254 then
        exit; // link-local
    172:
      if b[1] in [16..31] then
        exit;
    192:
      if ((b[1] = 0) and (b[2] in [0, 2])) or // IETF protocols, TEST-NET-1
         ((b[1] = 88) and (b[2] = 99)) or     // 6to4 relay anycast
         (b[1] = 168) then
        exit;
    198:
      if (b[1] in [18, 19]) or                // benchmarking
         ((b[1] = 51) and (b[2] = 100)) then  // TEST-NET-2
        exit;
    203:
      if (b[1] = 0) and
         (b[2] = 113) then                    // TEST-NET-3
        exit;
    224..255:
      exit; // multicast, reserved, broadcast
  end;
  result := true;
end;

function IsPublicIP6(b: PByteArray): boolean;
begin
  result := false;
  if b[0] and $e0 <> $20 then
    exit; // 2000::/3 is the only global unicast range
  case b[0] of
    $20:
      case b[1] of
        $01:
          if (b[2] < 2) or                         // 2001::/23 IETF protocols
             ((b[2] = $0d) and (b[3] = $b8)) then  // documentation
            exit;
        $02:
          exit; // 2002::/16 6to4 embeds an IPv4 address
      end;
    $3f:
      if (b[1] = $ff) and
         (b[2] < $10) then
        exit; // documentation
  end;
  result := true;
end;

function OAuth2IsPublicIP(const Ip: RawUtf8): boolean;
var
  i: PtrInt;
  bin: THash128;
begin
  result := false;
  if (Ip = '') or
     (Ip[1] = '[') then // NetIsIP6() accepts an URI notation
    exit;
  // NetIsIP4() tolerates some text after the address: only digits and dots here
  for i := 1 to length(Ip) do
    if not (Ip[i] in ['0'..'9', '.']) then
    begin
      if NetIsIP6(pointer(Ip), @bin) then
        result := IsPublicIP6(@bin);
      exit;
    end;
  if NetIsIP4(pointer(Ip), @bin) then
    result := IsPublicIP4(@bin);
end;


{ TOAuth2HttpsWatchdog }

constructor TOAuth2HttpsWatchdog.Create;
begin
  fEvent := TSynEvent.Create;
  inherited Create({suspended=}false);
end;

destructor TOAuth2HttpsWatchdog.Destroy;
begin
  Terminate;
  fEvent.SetEvent;
  inherited Destroy; // WaitFor
  fEvent.Free;
end;

procedure TOAuth2HttpsWatchdog.Execute;
var
  i: PtrInt;
  idle: boolean;
  tix: Int64;
begin
  SetCurrentThreadName('oauth2 https watchdog');
  while not Terminated do
  begin
    fSafe.Lock;
    idle := fSocket = nil;
    fSafe.UnLock;
    if idle then
      fEvent.WaitForEver
    else
      fEvent.WaitFor(20);
    if Terminated then
      break;
    tix := GetTickCount64;
    fSafe.Lock; // Unwatch() is called before a socket is released
    try
      for i := 0 to high(fSocket) do
        if fDeadline[i] <= tix then
          fSocket[i].Abort; // any blocking call returns
    finally
      fSafe.UnLock;
    end;
  end;
end;

procedure TOAuth2HttpsWatchdog.Watch(aSocket: TCrtSocket; aDeadline: Int64);
var
  n: PtrInt;
begin
  fSafe.Lock;
  try
    n := length(fSocket);
    SetLength(fSocket, n + 1);
    SetLength(fDeadline, n + 1);
    fSocket[n] := aSocket;
    fDeadline[n] := aDeadline;
  finally
    fSafe.UnLock;
  end;
  fEvent.SetEvent;
end;

procedure TOAuth2HttpsWatchdog.Unwatch(aSocket: TCrtSocket);
var
  i, n: PtrInt;
begin
  fSafe.Lock;
  try
    n := length(fSocket) - 1;
    for i := 0 to n do
      if fSocket[i] = aSocket then
      begin
        fSocket[i] := fSocket[n];
        fDeadline[i] := fDeadline[n];
        SetLength(fSocket, n);
        SetLength(fDeadline, n);
        break;
      end;
  finally
    fSafe.UnLock;
  end;
end;


{ TOAuth2HttpsSocket }

type
  EOAuth2SafeHttps = class(ESynException);

  // a TCrtSocket connected to a given address, not to a host name
  TOAuth2HttpsSocket = class(TCrtSocket)
  public
    // a read error also closes the socket: the watchdog shall never abort a
    // handle which the system may have given to another connection
    Watchdog: TOAuth2HttpsWatchdog;
    procedure Close; override;
    function ConnectTo(const Address: TNetAddr; TimeoutMS: integer): boolean;
    function PeerIP: RawUtf8;
    procedure StartTls(const Host, Port: RawUtf8);
  end;

procedure TOAuth2HttpsSocket.Close;
begin
  if Watchdog <> nil then
    Watchdog.Unwatch(self);
  inherited Close;
end;

function TOAuth2HttpsSocket.ConnectTo(const Address: TNetAddr;
  TimeoutMS: integer): boolean;
var
  sock: TNetSocket;
begin
  result := false;
  sock := Address.NewSocket(nlTcp);
  if sock = nil then
    exit;
  if Address.SocketConnect(sock, TimeoutMS) <> nrOk then
  begin
    sock.Close;
    exit;
  end;
  // attach the connected socket, as TCrtSocket does for an accepted one
  OpenBind('', '', {bind=}false, {tls=}true, nlTcp, sock);
  result := true;
end;

function TOAuth2HttpsSocket.PeerIP: RawUtf8;
var
  addr: TNetAddr;
begin
  result := '';
  if SockIsDefined and
     (fSock.GetPeer(addr) = nrOk) then
    addr.IP(result);
end;

procedure TOAuth2HttpsSocket.StartTls(const Host, Port: RawUtf8);
begin
  // the host is needed for the SNI and the certificate check
  fServer := Host;
  fPort := Port;
  TLS.HostNamesCsv := Host;
  DoTlsAfter(cstaConnect);
end;


{ TOAuth2SafeHttps }

const
  HTTPS_HEADERS_MAX = 16384;
  HTTPS_DNS_TIMEOUT_MS = 1000;

constructor TOAuth2SafeHttps.Create(const aDnsServers: RawUtf8);
begin
  inherited Create;
  CsvToRawUtf8DynArray(pointer(aDnsServers), fDnsServers, ',', {trim=}true);
  fUserAgent := 'mORMot-OAuth2';
  fMaxSize := 5120;
  fTimeoutMS := 5000;
  fPort := '443';
  InitNetTlsContext(fTls); // system trust store, certificate checked
end;

destructor TOAuth2SafeHttps.Destroy;
begin
  fWatchdog.Free;
  inherited Destroy;
end;

procedure TOAuth2SafeHttps.SetMaxSize(Value: integer);
begin
  if Value < 0 then
    Value := 0
  else if Value > 1 shl 20 then
    Value := 1 shl 20; // it is allocated for each request
  fMaxSize := Value;
end;

function TOAuth2SafeHttps.Watchdog: TOAuth2HttpsWatchdog;
begin
  fSafe.Lock;
  try
    if fWatchdog = nil then
      fWatchdog := TOAuth2HttpsWatchdog.Create;
    result := fWatchdog;
  finally
    fSafe.UnLock;
  end;
end;

function TOAuth2SafeHttps.AllowedIP(const Ip: RawUtf8): boolean;
begin
  result := OAuth2IsPublicIP(Ip);
end;

function TOAuth2SafeHttps.Resolve(const Host: RawUtf8; Deadline: Int64;
  out Ips: TRawUtf8DynArray): boolean;
var
  servers: TRawUtf8DynArray;

  procedure Query(RR: TDnsResourceRecord);
  var
    res: TDnsResult;
    left: Int64;
    i, j: PtrInt;
  begin
    for i := 0 to high(servers) do
    begin
      left := Deadline - GetTickCount64;
      if left <= 0 then
        exit;
      // DnsQuery() may wait several times for its timeout
      if left > HTTPS_DNS_TIMEOUT_MS * 3 then
        left := HTTPS_DNS_TIMEOUT_MS * 3;
      if not DnsQuery(Host, res, RR, servers[i], (left + 2) div 3) then
        continue;
      for j := 0 to high(res.Answer) do
        if (res.Answer[j].QType = RR) and
           (res.Answer[j].Text <> '') then
          AddRawUtf8(Ips, res.Answer[j].Text);
      exit;
    end;
  end;

begin
  servers := fDnsServers;
  if servers = nil then
    servers := GetDnsAddresses;
  Query(drrA);
  Query(drrAAAA);
  result := Ips <> nil;
end;

function TOAuth2SafeHttps.Get(const Host,
  Target: RawUtf8): TOAuth2HttpsResponse;
var
  deadline: Int64;
  ips: TRawUtf8DynArray;
  i: PtrInt;
begin
  result.Status := 0;
  result.Body := '';
  result.Headers := '';
  result.Failure := ohfNotResolved;
  deadline := GetTickCount64 + fTimeoutMS;
  try
    if not Resolve(Host, deadline, ips) then
      exit;
    // a single internal address is enough to refuse the host
    result.Failure := ohfNotPublic;
    for i := 0 to high(ips) do
      if not AllowedIP(ips[i]) then
        exit;
    result.Failure := ohfConnection;
    Request(Host, Target, ips, deadline, result);
    result.Failure := ohfNone;
  except
    on E: Exception do
    begin
      result.Status := 0;
      result.Body := '';
      result.Headers := '';
      if (GetTickCount64 >= deadline) and
         (result.Failure in [ohfConnection, ohfCertificate]) then
        result.Failure := ohfTimeout;
      TSynLog.Add.Log(sllDebug, 'Get %: % % [%]', [Host,
        OAUTH2_HTTPS_FAILURE_TEXT[result.Failure], E.ClassType, E.Message], self);
    end;
  end;
end;

procedure TOAuth2SafeHttps.Request(const Host, Target: RawUtf8;
  const Ips: TRawUtf8DynArray; Deadline: Int64;
  var Response: TOAuth2HttpsResponse);
var
  sock: TOAuth2HttpsSocket;
  addr: TNetAddr;
  buffer: RawByteString;
  buf: PUtf8Char;
  size, len, n, i, body: integer;
  expected: Int64;
  value: RawUtf8;
  res: TNetResult;
  closed: boolean;

  procedure Fail(Failure: TOAuth2HttpsFailure; const Msg: RawUtf8);
  begin
    Response.Failure := Failure;
    raise EOAuth2SafeHttps.CreateU(Msg);
  end;

  function TimeLeft: integer;
  begin
    result := Deadline - GetTickCount64;
    if result <= 0 then
      Fail(ohfTimeout, 'deadline reached');
  end;

  procedure ReadFailed(Failure: TOAuth2HttpsFailure; const Msg: RawUtf8);
  begin
    if res in [nrTimeout, nrRetry] then
      Failure := ohfTimeout; // may be some ms before the deadline
    TimeLeft;                // or aborted by the watchdog
    Fail(Failure, Msg);
  end;

begin
  // nothing is ever read beyond this buffer
  size := HTTPS_HEADERS_MAX + fMaxSize + 1;
  FastNewRawByteString(buffer, size);
  buf := pointer(buffer);
  sock := TOAuth2HttpsSocket.Create(fTimeoutMS);
  try
    sock.TLS := fTls;
    // connect to the first address which answers, with its own timeout
    for i := 0 to high(Ips) do
      if (addr.SetFrom(Ips[i], fPort, nlTcp) = nrOk) and
         sock.ConnectTo(addr, TimeLeft) then
        break;
    if not sock.SockIsDefined then
      Fail(ohfConnection, 'no address accepted the connection');
    if not AllowedIP(sock.PeerIP) then
      Fail(ohfNotPublic, 'connected to a non-public address');
    Response.Failure := ohfCertificate;
    n := TimeLeft;
    sock.ReceiveTimeout := n;
    sock.SendTimeout := n;
    sock.Watchdog := Watchdog;
    sock.Watchdog.Watch(sock, Deadline); // until Close
    sock.StartTls(Host, fPort);
    Response.Failure := ohfConnection;
    // HTTP/1.0: no chunked response, the body ends with the connection
    if fPort = '443' then
      value := Host
    else
      value := Host + ':' + fPort;
    sock.SockSendLine(['GET ', Target, ' HTTP/1.0']);
    sock.SockSendLine(['Host: ', value]);
    sock.SockSendLine(['User-Agent: ', fUserAgent]);
    sock.SockSendLine(['Accept: application/json']);
    sock.SockSendLine(['Connection: close']);
    sock.SockSendCRLF;
    sock.SockSendFlush;
    // the status line and the headers
    len := 0;
    body := 0;
    closed := false;
    repeat
      n := size - len;
      sock.ReceiveTimeout := TimeLeft;
      if not sock.TrySockRecv(@buf[len], n, {stopbefore=}true, @res) then
        ReadFailed(ohfInvalid, 'no HTTP response');
      i := len - 3; // the end of the headers may be split between two reads
      if i < 0 then
        i := 0;
      inc(len, n);
      while i + 4 <= len do
        if PCardinal(@buf[i])^ = $0a0d0a0d then
        begin
          body := i + 4;
          break;
        end
        else
          inc(i);
      if (body = 0) and
         (len >= HTTPS_HEADERS_MAX) then
        Fail(ohfTooLarge, 'headers too large');
    until body <> 0;
    if body > HTTPS_HEADERS_MAX then
      Fail(ohfTooLarge, 'headers too large');
    // e.g. 'HTTP/1.1 200 OK' - the reason is optional
    if (body < 16) or
       not CompareMem(buf, PAnsiChar('HTTP/1.'), 7) or
       not (buf[7] in ['0', '1']) or
       (buf[8] <> ' ') or
       not (buf[9] in ['1'..'9']) or
       not (buf[10] in ['0'..'9']) or
       not (buf[11] in ['0'..'9']) or
       not (buf[12] in [' ', #13]) then
      Fail(ohfInvalid, 'not an HTTP/1.x response');
    Response.Status := GetCardinal(@buf[9]);
    FastSetString(Response.Headers, buf, body);
    if Response.Status <> HTTP_SUCCESS then
      exit; // its body is never used, nor its Location followed
    if FindNameValue(Response.Headers, 'TRANSFER-ENCODING:', value) and
       (value <> '') then
      Fail(ohfInvalid, 'unexpected Transfer-Encoding');
    expected := -1;
    if FindNameValue(Response.Headers, 'CONTENT-LENGTH:', value) and
       (value <> '') then
    begin
      if not ToInt64(TrimU(value), expected) or
         (expected < 0) then
        Fail(ohfInvalid, 'invalid Content-Length');
      if expected > fMaxSize then
        Fail(ohfTooLarge, 'Content-Length too large');
    end;
    // the body, up to Content-Length or the end of the connection
    while not closed and
          (len - body <= fMaxSize) and
          ((expected < 0) or
           (len - body < expected)) do
    begin
      n := size - len;
      if n > fMaxSize + 1 - (len - body) then
        n := fMaxSize + 1 - (len - body);
      sock.ReceiveTimeout := TimeLeft;
      if sock.TrySockRecv(@buf[len], n, {stopbefore=}true, @res) then
        inc(len, n)
      else
      begin
        if res <> nrClosed then
          ReadFailed(ohfConnection, 'connection lost');
        TimeLeft; // aborted by the watchdog
        closed := true;
      end;
    end;
    dec(len, body);
    if (expected >= 0) and
       (len > expected) then
      len := expected; // ignore anything after the body
    if len > fMaxSize then
      Fail(ohfTooLarge, 'body too large');
    if len < expected then
      Fail(ohfInvalid, 'truncated body');
    FastSetString(Response.Body, @buf[body], len);
  finally
    sock.Free; // calls Close
  end;
end;


{ ************ Client ID Metadata Documents }

const
  DOC_REDIRECT_URIS_MAX = 32;
  DOC_CLIENT_NAME_MAX = 100; // as a dynamic registration

// a domain name with a top level one: no IP address in any notation
function IsDomainName(const Host: RawUtf8): boolean;
var
  i, label_: PtrInt;
begin
  result := false;
  if length(Host) > 253 then
    exit;
  label_ := 0; // position of the last '.'
  for i := 1 to length(Host) do
    case Host[i] of
      'a'..'z', '0'..'9':
        ;
      '-':
        if i = label_ + 1 then
          exit;
      '.':
        begin
          if (i = label_ + 1) or
             (i - label_ > 64) then
            exit;
          label_ := i;
        end;
    else
      exit;
    end;
  result := (label_ > 0) and
            (length(Host) - label_ >= 2) and
            (Host[label_ + 1] in ['a'..'z']);
end;

// split a client_id into its host and path
function SplitDocumentUrl(const ClientId: RawUtf8;
  out Host, Target: RawUtf8): boolean;
var
  i: PtrInt;
begin
  result := false;
  // no space, control character, query, fragment, user information, dot
  // segment nor uppercase host
  if (copy(ClientId, 1, 8) <> 'https://') or
     (OAuth2RedirectUriError(ClientId) <> '') then
    exit;
  i := PosEx('/', ClientId, 9);
  Host := copy(ClientId, 9, i - 9);
  Target := copy(ClientId, i, maxInt);
  result := IsDomainName(Host) and // so no port either
            (Target <> '/') and
            (PosI('%2E', Target) = 0); // an encoded dot segment
end;

function OAuth2ClientDocumentUrlError(const ClientId: RawUtf8): RawUtf8;
var
  host, target: RawUtf8;
begin
  if SplitDocumentUrl(ClientId, host, target) then
    result := ''
  else
    result := 'expected an https URL on a domain name, with a path, without ' +
      'port, user information, query, fragment nor dot segment';
end;

function OAuth2ClientDocumentParse(const ClientId, Json: RawUtf8;
  out Client: TOAuth2ClientInfo;
  out Reason: RawUtf8): TOAuth2ClientDocumentResult;
var
  doc: TDocVariantData;
  id, method, name, host, target: RawUtf8;
  list: TRawUtf8DynArray;
  present, none: boolean;
  i: PtrInt;
begin
  result := ocdInvalid;
  if not SplitDocumentUrl(ClientId, host, target) then
  begin
    Reason := OAuth2ClientDocumentUrlError(ClientId);
    exit;
  end;
  if not IsValidUtf8(Json) or
     not IsValidJson(Json, {strict=}true) or // InitJson() ignores what follows
     not doc.InitJson(Json, JSON_FAST + [dvoNameCaseSensitive]) or
     (doc.Kind <> dvObject) then
  begin
    Reason := 'not a JSON object';
    exit;
  end;
  if not OAuth2JsonText(doc, 'client_id', id) or
     (id = '') then
  begin
    Reason := 'no client_id';
    exit;
  end;
  if id <> ClientId then // simple string comparison, never normalized
  begin
    Reason := 'client_id is not the URL of the document';
    result := ocdMismatch;
    exit;
  end;
  // a public document can't hold any secret
  if (doc.GetValueIndex('client_secret') >= 0) or
     (doc.GetValueIndex('client_secret_expires_at') >= 0) then
  begin
    Reason := 'a client_secret is published';
    exit;
  end;
  if not OAuth2JsonTexts(doc, 'token_endpoint_auth_methods_supported', list,
       present) or
     not OAuth2JsonText(doc, 'token_endpoint_auth_method', method) then
  begin
    Reason := 'invalid token_endpoint_auth_method';
    exit;
  end;
  if method <> '' then
  begin
    if present and
       (FindRawUtf8(list, method) < 0) then
    begin
      Reason := 'inconsistent token_endpoint_auth_method';
      exit;
    end;
    AddRawUtf8(list, method, {nodup=}true);
  end;
  none := list = nil; // the RFC 7591 default does not apply
  for i := 0 to high(list) do
    if copy(list[i], 1, 14) = 'client_secret_' then
    begin
      Reason := 'a shared secret can not be used';
      exit;
    end
    else if list[i] = OAUTH2_AUTH_METHOD_TEXT[oamNone] then
      none := true;
  if not none then
  begin
    Reason := 'only public clients are supported';
    exit;
  end;
  // the redirect URIs we support, e.g. without 'cursor://...'
  if not OAuth2JsonTexts(doc, 'redirect_uris', list, present) or
     (length(list) > DOC_REDIRECT_URIS_MAX) then
  begin
    Reason := 'invalid redirect_uris';
    exit;
  end;
  for i := 0 to high(list) do
    if OAuth2RedirectUriError(list[i]) = '' then
      AddRawUtf8(Client.RedirectUris, list[i], {nodup=}true);
  if Client.RedirectUris = nil then
  begin
    Reason := 'no supported redirect_uris';
    exit;
  end;
  // other grant types are for other servers: ignored
  if not OAuth2JsonTexts(doc, 'grant_types', list, present) or
     (present and
      (FindRawUtf8(list,
        OAUTH2_GRANT_TYPE_TEXT[ogtAuthorizationCode]) < 0)) then
  begin
    Reason := 'grant_types without authorization_code';
    exit;
  end;
  Client.GrantTypes := [ogtAuthorizationCode];
  if not present or
     (FindRawUtf8(list, OAUTH2_GRANT_TYPE_TEXT[ogtRefreshToken]) >= 0) then
    include(Client.GrantTypes, ogtRefreshToken);
  if not OAuth2JsonTexts(doc, 'response_types', list, present) or
     (present and
      (FindRawUtf8(list, 'code') < 0)) then
  begin
    Reason := 'response_types without code';
    exit;
  end;
  if not OAuth2JsonText(doc, 'client_name', name) or
     OAuth2HasControlChar(name) or
     (length(name) > DOC_CLIENT_NAME_MAX) then
  begin
    Reason := 'invalid client_name';
    exit;
  end;
  name := TrimU(name);
  if name = '' then
    name := host;
  Client.ClientId := ClientId;
  Client.SecretHash := '';
  Client.AuthMethod := oamNone;
  Client.Scopes := nil;
  Client.Name := name;
  Client.IsDynamic := true;
  Client.CreatedAt := 0;
  Client.UsedAt := 0;
  Client.DocumentFetchedAt := 0;
  Client.DocumentExpiresAt := 0;
  result := ocdValid;
end;


{ TOAuth2RateLimiter }

constructor TOAuth2RateLimiter.Create;
begin
  inherited Create;
  fSeed := OAuth2RandomToken;
end;

function TOAuth2RateLimiter.Accept(const Key: RawUtf8; MaxPerMinute: integer;
  TickCount64: Int64): boolean;
var
  slot: PtrUInt;
  minute: cardinal;
  dig: TSha256Digest;
begin
  result := true;
  if MaxPerMinute <= 0 then
    exit;
  // a keyed cryptographic hash: nobody can aim at the slot of someone else
  dig := Sha256Digest(fSeed + Key);
  slot := PWord(@dig)^;
  minute := TickCount64 div 60000 + 1;
  fSafe.Lock;
  if fMinute[slot] <> minute then
  begin
    fMinute[slot] := minute;
    fCount[slot] := 0;
  end;
  result := fCount[slot] < MaxPerMinute;
  if result then
    inc(fCount[slot]);
  fSafe.UnLock;
end;


{ TOAuth2ClientDocuments }

constructor TOAuth2ClientDocuments.Create(
  const aAllowedHosts: array of RawUtf8; aHttps: TOAuth2SafeHttps);
var
  i: PtrInt;
begin
  inherited Create;
  fHttps := aHttps; // owned, even if we raise below
  for i := 0 to high(aAllowedHosts) do
  begin
    if not IsDomainName(copy(aAllowedHosts[i],
         1 + ord(copy(aAllowedHosts[i], 1, 1) = '.'), maxInt)) then
      raise EOAuth2Server.CreateUtf8('%.Create: invalid host %',
        [self, aAllowedHosts[i]]);
    AddRawUtf8(fAllowedHosts, aAllowedHosts[i], {nodup=}true);
  end;
  if fHttps = nil then
    fHttps := TOAuth2SafeHttps.Create;
  fLimiter := TOAuth2RateLimiter.Create;
  fMaxActive := 4;
  fMaxPerUrl := 5;
  fMaxPerIP := 10;
  fMaxPerHost := 60;
  fMinCacheSeconds := 300;
  fMaxCacheSeconds := SecsPerDay;
  fDefaultCacheSeconds := 3600;
end;

destructor TOAuth2ClientDocuments.Destroy;
begin
  fLimiter.Free;
  fHttps.Free;
  inherited Destroy;
end;

function TOAuth2ClientDocuments.HostAllowed(const Host: RawUtf8): boolean;
var
  i, n: PtrInt;
begin
  result := true;
  if fAllowedHosts = nil then
    exit;
  for i := 0 to high(fAllowedHosts) do
    if fAllowedHosts[i][1] <> '.' then
    begin
      if Host = fAllowedHosts[i] then
        exit;
    end
    else
    begin
      n := length(fAllowedHosts[i]);
      if (length(Host) > n) and
         (copy(Host, length(Host) - n + 1, n) = fAllowedHosts[i]) then
        exit;
    end;
  result := false;
end;

function TOAuth2ClientDocuments.CacheSecondsOf(const Headers: RawUtf8): integer;
var
  value, item: RawUtf8;
  p: PUtf8Char;
  seconds: Int64;
begin
  seconds := fDefaultCacheSeconds;
  if FindNameValue(Headers, 'CACHE-CONTROL:', value) then
  begin
    p := pointer(value);
    while p <> nil do
    begin
      item := LowerCase(TrimU(GetNextItem(p)));
      if (item = 'no-store') or
         (item = 'no-cache') then
      begin
        seconds := 0;
        break;
      end
      else if copy(item, 1, 8) = 'max-age=' then
        if not ToInt64(copy(item, 9, maxInt), seconds) then
          seconds := fDefaultCacheSeconds;
    end;
  end;
  if seconds > fMaxCacheSeconds then
    seconds := fMaxCacheSeconds;
  if seconds < fMinCacheSeconds then
    seconds := fMinCacheSeconds;
  result := seconds;
end;

function TOAuth2ClientDocuments.Resolve(const ClientId, RemoteIP: RawUtf8;
  out Client: TOAuth2ClientInfo; out CacheSeconds: integer;
  out Reason: RawUtf8): TOAuth2ClientDocumentResult;
var
  host, target: RawUtf8;
  resp: TOAuth2HttpsResponse;
  tix: Int64;
begin
  CacheSeconds := 0;
  result := ocdInvalid;
  if not SplitDocumentUrl(ClientId, host, target) then
  begin
    Reason := OAuth2ClientDocumentUrlError(ClientId);
    exit;
  end;
  if not HostAllowed(host) then
  begin
    Reason := 'host not allowed';
    exit;
  end;
  result := ocdUnavailable;
  Reason := 'too many fetches';
  // the caller first: it can't use up the limits of the others once refused
  tix := GetTickCount64;
  if ((RemoteIP <> '') and
      not fLimiter.Accept('ip:' + RemoteIP, fMaxPerIP, tix)) or
     not fLimiter.Accept('url:' + ClientId, fMaxPerUrl, tix) or
     not fLimiter.Accept('host:' + host, fMaxPerHost, tix) then
    exit;
  try
    if (InterlockedIncrement(fActive) > fMaxActive) and
       (fMaxActive > 0) then
      exit;
    resp := fHttps.Get(host, target);
  finally
    InterlockedDecrement(fActive);
  end;
  if resp.Status = HTTP_SUCCESS then
  begin
    result := OAuth2ClientDocumentParse(ClientId, resp.Body, Client, Reason);
    if result = ocdValid then
      CacheSeconds := CacheSecondsOf(resp.Headers);
  end
  else if resp.Status <> 0 then
    FormatUtf8('HTTP status %', [resp.Status], Reason)
  else
  begin
    FormatUtf8('fetch failed: %', [OAUTH2_HTTPS_FAILURE_TEXT[resp.Failure]], Reason);
    if resp.Failure in [ohfNotPublic, ohfTooLarge] then
      result := ocdInvalid;
  end;
end;


end.
