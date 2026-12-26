unit mormot.ext.oauth2;

// -----------------------------------------------------------------------------
// OAuth 2.1 shared building blocks, for mormot.ext.oauth2.client and
// mormot.ext.oauth2.server - pure mORMot 2, no transport
// - RFC 6749 errors and token responses, RFC 7636 PKCE (S256 only),
// redirect URI rules (RFC 8252 native apps, RFC 9700 best practices),
// RFC 8414 well-known paths, scopes, secure random tokens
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
  mormot.core.json,
  mormot.core.variants,
  mormot.crypt.core;


{ ************ Errors and token responses (RFC 6749 section 5) }

type
  /// the RFC 6749 / RFC 7009 / RFC 7591 / RFC 6750 error codes
  TOAuth2Error = (
    oeNone,
    oeInvalidRequest,
    oeInvalidClient,
    oeInvalidGrant,
    oeUnauthorizedClient,
    oeUnsupportedGrantType,
    oeInvalidScope,
    oeAccessDenied,
    oeUnsupportedResponseType,
    oeServerError,
    oeTemporarilyUnavailable,
    oeUnsupportedTokenType,
    oeInvalidRedirectUri,
    oeInvalidClientMetadata,
    oeInvalidTarget,
    oeInvalidToken,
    oeInsufficientScope);

  /// raised by the client when the server answered an OAuth 2 error
  EOAuth2 = class(Exception)
  protected
    fError: TOAuth2Error;
    fErrorText: RawUtf8;
    fDescription: RawUtf8;
    fStatus: integer;
  public
    /// initialize from a decoded OAuth 2 error response
    constructor CreateOAuth2(aError: TOAuth2Error; const aErrorText,
      aDescription: RawUtf8; aStatus: integer);
    /// the decoded error, oeNone if the server sent an unknown code
    property Error: TOAuth2Error read fError;
    /// the "error" member as sent by the server
    property ErrorText: RawUtf8 read fErrorText;
    /// the "error_description" member, if any
    property Description: RawUtf8 read fDescription;
    /// the HTTP status of the response, 0 if not from HTTP
    property Status: integer read fStatus;
  end;

  /// a successful RFC 6749 5.1 token response
  TOAuth2TokenResponse = record
    AccessToken: RawUtf8;
    TokenType: RawUtf8;
    /// seconds, 0 if not sent
    ExpiresIn: integer;
    RefreshToken: RawUtf8;
    Scope: RawUtf8;
    /// OpenID Connect id_token, if the server sent one
    IdToken: RawUtf8;
  end;

const
  /// the "error" text of each TOAuth2Error
  OAUTH2_ERROR_TEXT: array[TOAuth2Error] of RawUtf8 = (
    '',
    'invalid_request',
    'invalid_client',
    'invalid_grant',
    'unauthorized_client',
    'unsupported_grant_type',
    'invalid_scope',
    'access_denied',
    'unsupported_response_type',
    'server_error',
    'temporarily_unavailable',
    'unsupported_token_type',
    'invalid_redirect_uri',
    'invalid_client_metadata',
    'invalid_target',
    'invalid_token',
    'insufficient_scope');

  /// the usual HTTP status of an error of the token endpoint (RFC 6749 5.2)
  OAUTH2_ERROR_STATUS: array[TOAuth2Error] of integer = (
    200, 400, 401, 400, 400, 400, 400, 403, 400, 500, 503, 400, 400, 400,
    400, 401, 403);

/// decode an "error" text into its TOAuth2Error, oeNone if unknown
function OAuth2ErrorFromText(const Text: RawUtf8): TOAuth2Error;

/// the JSON body of an OAuth 2 error response, e.g.
// '{"error":"invalid_grant","error_description":"..."}'
function OAuth2ErrorJson(Error: TOAuth2Error;
  const Description: RawUtf8 = ''): RawUtf8;

/// the JSON body of a RFC 6749 5.1 token response - only the non-empty
// members, "token_type" defaulting to "Bearer"
function OAuth2TokenJson(const Token: TOAuth2TokenResponse): RawUtf8;

/// decode a token endpoint response
// - returns oeNone and fills Token on success, else the error with its
// "error_description" in Description (oeServerError if the JSON is invalid
// or if "access_token" is missing)
function OAuth2ParseTokenJson(const Json: RawUtf8;
  out Token: TOAuth2TokenResponse; out Description: RawUtf8): TOAuth2Error;


{ ************ PKCE (RFC 7636), S256 only - "plain" is never allowed }

const
  /// the only PKCE method of OAuth 2.1
  OAUTH2_PKCE_S256 = 'S256';

/// a new random code_verifier: 43 characters of base64url (256-bit)
function OAuth2PkceVerifier: RawUtf8;

/// the S256 code_challenge of a code_verifier: base64url(sha256(verifier))
function OAuth2PkceChallenge(const Verifier: RawUtf8): RawUtf8;

/// true if Verifier is a valid RFC 7636 4.1 code_verifier: 43..128
// characters of [A-Z a-z 0-9 - . _ ~]
function OAuth2PkceVerifierValid(const Verifier: RawUtf8): boolean;

/// true if Verifier is valid and its S256 challenge equals Challenge
// - the comparison is constant-time
function OAuth2PkceVerify(const Verifier, Challenge: RawUtf8): boolean;


{ ************ Secure random tokens and constant-time comparison }

/// a new random opaque token: base64url of Bytes cryptographic random bytes
// (TAesPrng) - 32 bytes give 43 characters
function OAuth2RandomToken(Bytes: integer = 32): RawUtf8;

/// the stored form of a secret token: base64url(sha256(Token))
// - store this, never the token itself; compare with OAuth2SameText
function OAuth2TokenHash(const Token: RawUtf8): RawUtf8;

/// constant-time comparison of two texts (for secrets and hashes)
function OAuth2SameText(const A, B: RawUtf8): boolean;


{ ************ Scopes (RFC 6749 3.3) }

const
  /// the longest space-delimited scope, in characters
  // - the values are deduplicated one against the others: an unbounded scope
  // would cost a quadratic time
  OAUTH2_SCOPE_MAX_LENGTH = 4096;

/// split a space-delimited scope into its distinct values, in their order
// - returns false if a value has a forbidden character (outside
// %x21 / %x23-5B / %x5D-7E) or if Scope is longer than
// OAUTH2_SCOPE_MAX_LENGTH - Scopes is then nil
function OAuth2ScopeSplit(const Scope: RawUtf8;
  out Scopes: TRawUtf8DynArray): boolean;

/// join scope values with single spaces
function OAuth2ScopeJoin(const Scopes: TRawUtf8DynArray): RawUtf8;

/// true if every value of Requested is in Allowed
function OAuth2ScopeSubset(const Requested, Allowed: TRawUtf8DynArray): boolean;


{ ************ Redirect URIs (RFC 6749 3.1.2, RFC 8252, RFC 9700) }

const
  /// the longest redirect URI (or allowlist entry), in characters
  OAUTH2_REDIRECT_URI_MAX_LENGTH = 512;
  /// the longest variable segment of a prefix entry
  OAUTH2_REDIRECT_SEGMENT_MAX_LENGTH = 128;

/// '' if Uri is a valid absolute redirect URI, else why not
// - https, or http on a loopback host (127.0.0.1, [::1], localhost) only;
// a path is required, except for the root of an http loopback host
// ('http://127.0.0.1:33418'); no user information, query, fragment, space,
// control character, '..' nor '.' segment; lowercase scheme and authority
// - private-use schemes ('myapp://') are refused: http(s) only
function OAuth2RedirectUriError(const Uri: RawUtf8): RawUtf8;

/// '' if Entry is a valid allowlist entry, else why not
// - an entry is either an EXACT redirect URI, or a PREFIX ending with '/*'
// which matches the text before '*' followed by ONE path segment of
// 1..OAUTH2_REDIRECT_SEGMENT_MAX_LENGTH characters of [A-Za-z0-9._~-]
function OAuth2RedirectEntryError(const Entry: RawUtf8): RawUtf8;

/// true if Uri matches the exact (non-prefix) redirect URI Pattern
// - equal byte-for-byte, or - RFC 8252 7.3 - Pattern is a URI on a loopback
// host WITHOUT a port and Uri has the same scheme, host and path with any
// port (1..65535, decimal, no leading zero); no path and '/' are then the
// same root
function OAuth2RedirectSame(const Pattern, Uri: RawUtf8): boolean;

/// true if Uri is a valid redirect URI matching one entry of Allowlist
function OAuth2RedirectAllowed(const Allowlist: TRawUtf8DynArray;
  const Uri: RawUtf8): boolean;

/// the host of a valid redirect URI (lowercase, without port), '' if invalid
function OAuth2RedirectHost(const Uri: RawUtf8): RawUtf8;


{ ************ Well-known metadata paths (RFC 8414, RFC 9728) }

const
  /// the RFC 8414 well-known document of an authorization server
  OAUTH2_WELL_KNOWN_AS = '/.well-known/oauth-authorization-server';
  /// the OpenID Connect Discovery well-known document
  OAUTH2_WELL_KNOWN_OPENID = '/.well-known/openid-configuration';
  /// the RFC 9728 well-known document of a protected resource
  OAUTH2_WELL_KNOWN_RESOURCE = '/.well-known/oauth-protected-resource';

/// the well-known paths a client may probe for the authorization server of
// an issuer or resource whose path is aPath (e.g. '' or '/mcp')
// - aServer: the RFC 8414 root document and its path-inserted form
// '/.well-known/oauth-authorization-server/mcp' (RFC 8414 3.1)
// - aOpenId: '/.well-known/openid-configuration', its path-inserted form and
// the path-appended '/mcp/.well-known/openid-configuration'
procedure OAuth2WellKnownPaths(const aPath: RawUtf8;
  out aServer, aOpenId: TRawUtf8DynArray);

/// the RFC 8414 3.1 metadata URL of an issuer: the well-known path inserted
// between the origin and the issuer path, e.g. 'https://a.com/t1' ->
// 'https://a.com/.well-known/oauth-authorization-server/t1'
function OAuth2MetadataUrl(const Issuer: RawUtf8): RawUtf8;


{ ************ Form and query helpers }

/// encode a value as application/x-www-form-urlencoded
// - as UrlEncode(), but a NUL byte is encoded as %00 instead of ending the
// text: what is sent is the whole value
function OAuth2FormEncode(const Text: RawUtf8): RawUtf8;

/// decode an application/x-www-form-urlencoded name or value
// - as UrlDecode(), but a text holding a raw NUL byte, which is not
// form-urlencoded, is returned as it is instead of being cut at this byte:
// it is never mistaken for the value before the NUL
function OAuth2FormDecode(const Text: RawUtf8): RawUtf8;

/// encode name/value pairs as application/x-www-form-urlencoded, skipping
// the pairs whose value is '' - e.g. OAuth2Form(['a','1','b',''])='a=1'
function OAuth2Form(const NameValuePairs: array of RawUtf8): RawUtf8;

/// the value of Name in an application/x-www-form-urlencoded body or URL
// query (with or without its leading '?'), decoded; '' if absent
// - Found is false if absent, and Duplicated true if the name appears more
// than once (RFC 6749 3.1: such a request must be refused)
function OAuth2FormValue(const Form, Name: RawUtf8; out Found,
  Duplicated: boolean): RawUtf8; overload;

/// the value of Name in a form or query, '' if absent or duplicated
function OAuth2FormValue(const Form, Name: RawUtf8): RawUtf8; overload;

/// append a query string to an URL, with '?' or '&' as needed
function OAuth2AppendQuery(const Url, Query: RawUtf8): RawUtf8;


{ ************ JSON metadata helpers (RFC 7591, RFC 8414) }

/// true if Text contains a character below #32
function OAuth2HasControlChar(const Text: RawUtf8): boolean;

/// read "Name": "text" of a JSON object
// - an absent or null member is Value = '', any other type returns false
function OAuth2JsonText(const Doc: TDocVariantData; const Name: RawUtf8;
  out Value: RawUtf8): boolean;

/// read "Name": ["text", ...] of a JSON object
// - an absent member is Present = false, any other type returns false
function OAuth2JsonTexts(const Doc: TDocVariantData; const Name: RawUtf8;
  out Values: TRawUtf8DynArray; out Present: boolean): boolean;


implementation


{ ************ Errors and token responses }

constructor EOAuth2.CreateOAuth2(aError: TOAuth2Error; const aErrorText,
  aDescription: RawUtf8; aStatus: integer);
begin
  fError := aError;
  fErrorText := aErrorText;
  fDescription := aDescription;
  fStatus := aStatus;
  if aDescription <> '' then
    inherited CreateFmt('OAuth2 %s: %s',
      [Utf8ToString(aErrorText), Utf8ToString(aDescription)])
  else
    inherited CreateFmt('OAuth2 %s (HTTP %d)',
      [Utf8ToString(aErrorText), aStatus]);
end;

function OAuth2ErrorFromText(const Text: RawUtf8): TOAuth2Error;
begin
  if Text <> '' then
    for result := succ(oeNone) to high(result) do
      if OAUTH2_ERROR_TEXT[result] = Text then
        exit;
  result := oeNone;
end;

function OAuth2ErrorJson(Error: TOAuth2Error;
  const Description: RawUtf8): RawUtf8;
begin
  if Error = oeNone then
    Error := oeServerError;
  if Description = '' then
    result := JsonEncode(['error', OAUTH2_ERROR_TEXT[Error]])
  else
    result := JsonEncode(['error', OAUTH2_ERROR_TEXT[Error],
      'error_description', Description]);
end;

function OAuth2TokenJson(const Token: TOAuth2TokenResponse): RawUtf8;
var
  w: TJsonWriter;
  tmp: TTextWriterStackBuffer;
  tokentype: RawUtf8;
begin
  tokentype := Token.TokenType;
  if tokentype = '' then
    tokentype := 'Bearer';
  w := TJsonWriter.CreateOwnedStream(tmp);
  try
    w.AddShort('{"access_token":');
    w.AddJsonString(Token.AccessToken);
    w.AddShort(',"token_type":');
    w.AddJsonString(tokentype);
    if Token.ExpiresIn > 0 then
    begin
      w.AddShort(',"expires_in":');
      w.Add(Token.ExpiresIn);
    end;
    if Token.RefreshToken <> '' then
    begin
      w.AddShort(',"refresh_token":');
      w.AddJsonString(Token.RefreshToken);
    end;
    if Token.Scope <> '' then
    begin
      w.AddShort(',"scope":');
      w.AddJsonString(Token.Scope);
    end;
    if Token.IdToken <> '' then
    begin
      w.AddShort(',"id_token":');
      w.AddJsonString(Token.IdToken);
    end;
    w.Add('}');
    w.SetText(result);
  finally
    w.Free;
  end;
end;

function OAuth2ParseTokenJson(const Json: RawUtf8;
  out Token: TOAuth2TokenResponse; out Description: RawUtf8): TOAuth2Error;
var
  doc: TDocVariantData;
  err: RawUtf8;
begin
  Finalize(Token);
  Token.ExpiresIn := 0;
  Description := '';
  if not doc.InitJson(Json, JSON_FAST) or
     (doc.Kind <> dvObject) then
  begin
    Description := 'invalid JSON response';
    result := oeServerError;
    exit;
  end;
  err := doc.U['error'];
  if err <> '' then
  begin
    Description := doc.U['error_description'];
    result := OAuth2ErrorFromText(err);
    if result = oeNone then
    begin
      result := oeServerError;
      Description := err + ': ' + Description;
    end;
    exit;
  end;
  Token.AccessToken := doc.U['access_token'];
  if Token.AccessToken = '' then
  begin
    Description := 'no access_token in the response';
    result := oeServerError;
    exit;
  end;
  Token.TokenType := doc.U['token_type'];
  Token.ExpiresIn := doc.I['expires_in'];
  Token.RefreshToken := doc.U['refresh_token'];
  Token.Scope := doc.U['scope'];
  Token.IdToken := doc.U['id_token'];
  result := oeNone;
end;


{ ************ PKCE }

function OAuth2PkceVerifier: RawUtf8;
begin
  result := OAuth2RandomToken(32);
end;

function OAuth2PkceChallenge(const Verifier: RawUtf8): RawUtf8;
var
  digest: TSha256Digest;
begin
  digest := Sha256Digest(Verifier);
  result := BinToBase64uri(@digest, SizeOf(digest));
  FillZero(digest);
end;

function OAuth2PkceVerifierValid(const Verifier: RawUtf8): boolean;
var
  i: PtrInt;
begin
  result := false;
  if (length(Verifier) < 43) or
     (length(Verifier) > 128) then
    exit;
  for i := 1 to length(Verifier) do
    if not (Verifier[i] in ['A'..'Z', 'a'..'z', '0'..'9', '-', '.', '_', '~']) then
      exit;
  result := true;
end;

function OAuth2PkceVerify(const Verifier, Challenge: RawUtf8): boolean;
begin
  result := OAuth2PkceVerifierValid(Verifier) and
            (Challenge <> '') and
            OAuth2SameText(OAuth2PkceChallenge(Verifier), Challenge);
end;


{ ************ Secure random tokens }

function OAuth2RandomToken(Bytes: integer): RawUtf8;
var
  bin: RawByteString;
begin
  if Bytes < 16 then
    Bytes := 16;
  bin := TAesPrng.Main.FillRandom(Bytes);
  result := BinToBase64uri(bin);
  FillZero(bin);
end;

function OAuth2TokenHash(const Token: RawUtf8): RawUtf8;
var
  digest: TSha256Digest;
begin
  digest := Sha256Digest(Token);
  result := BinToBase64uri(@digest, SizeOf(digest));
end;

function OAuth2SameText(const A, B: RawUtf8): boolean;
begin
  result := (length(A) = length(B)) and
            ((A = '') or
             IsEqual(pointer(A)^, pointer(B)^, length(A)));
end;


{ ************ Scopes }

function IsScopeChar(c: AnsiChar): boolean;
begin
  result := (c = #$21) or
            ((c >= #$23) and (c <= #$5B)) or
            ((c >= #$5D) and (c <= #$7E));
end;

function OAuth2ScopeSplit(const Scope: RawUtf8;
  out Scopes: TRawUtf8DynArray): boolean;
var
  i, b: PtrInt;
  v: RawUtf8;
begin
  result := false;
  Scopes := nil;
  if length(Scope) > OAUTH2_SCOPE_MAX_LENGTH then
    exit;
  i := 1;
  while i <= length(Scope) do
  begin
    while (i <= length(Scope)) and
          (Scope[i] = ' ') do
      inc(i);
    b := i;
    while (i <= length(Scope)) and
          (Scope[i] <> ' ') do
    begin
      if not IsScopeChar(Scope[i]) then
      begin
        Scopes := nil;
        exit;
      end;
      inc(i);
    end;
    if i > b then
    begin
      v := copy(Scope, b, i - b);
      AddRawUtf8(Scopes, v, {noduplicate=}true, {casesensitive=}true);
    end;
  end;
  result := true;
end;

function OAuth2ScopeJoin(const Scopes: TRawUtf8DynArray): RawUtf8;
begin
  result := RawUtf8ArrayToCsv(Scopes, ' ');
end;

function OAuth2ScopeSubset(const Requested, Allowed: TRawUtf8DynArray): boolean;
var
  i: PtrInt;
begin
  result := false;
  for i := 0 to high(Requested) do
    if FindRawUtf8(Allowed, Requested[i]) < 0 then
      exit;
  result := true;
end;


{ ************ Redirect URIs }

function IsLoopbackHost(const Host: RawUtf8): boolean;
begin
  result := (Host = '127.0.0.1') or
            (Host = '[::1]') or
            (Host = 'localhost');
end;

function IsPort(const Value: RawUtf8): boolean;
var
  i, port: PtrInt;
begin
  result := false;
  if (Value = '') or
     (length(Value) > 5) or
     (Value[1] = '0') then
    exit;
  port := 0;
  for i := 1 to length(Value) do
    if Value[i] in ['0'..'9'] then
      port := port * 10 + ord(Value[i]) - ord('0')
    else
      exit;
  result := port <= 65535;
end;

/// split an absolute http(s) redirect URL: false if not a valid one
function SplitUrl(const Uri: RawUtf8; out Scheme, Authority, Host,
  Path: RawUtf8): boolean;
var
  i, b, e: PtrInt;
begin
  result := false;
  if (Uri = '') or
     (length(Uri) > OAUTH2_REDIRECT_URI_MAX_LENGTH) then
    exit;
  for i := 1 to length(Uri) do
    if (Uri[i] <= ' ') or
       (Uri[i] >= #127) or
       (Uri[i] in ['#', '?', '\', '"', '<', '>', '`', '{', '}', '|', '^']) then
      exit;
  if IdemPChar(pointer(Uri), 'HTTPS://') then
    Scheme := 'https'
  else if IdemPChar(pointer(Uri), 'HTTP://') then
    Scheme := 'http'
  else
    exit;
  // the scheme as written must be lowercase: an exact comparison follows
  if copy(Uri, 1, length(Scheme) + 3) <> Scheme + '://' then
    exit;
  b := length(Scheme) + 4;
  e := b;
  while (e <= length(Uri)) and
        (Uri[e] <> '/') do
    inc(e);
  Authority := copy(Uri, b, e - b);
  if (Authority = '') or
     (PosExChar('@', Authority) > 0) or
     (Authority <> LowerCase(Authority)) then
    exit;
  Path := copy(Uri, e, maxInt);
  if (Path <> '') and
     ((Path[1] <> '/') or
      (PosEx('/../', Path + '/') > 0) or
      (PosEx('/./', Path + '/') > 0)) then
    exit;
  // host = authority without its port
  if Authority[1] = '[' then
  begin
    i := PosExChar(']', Authority);
    if i = 0 then
      exit;
    Host := copy(Authority, 1, i);
  end
  else
  begin
    i := PosExChar(':', Authority);
    if i > 0 then
      Host := copy(Authority, 1, i - 1)
    else
      Host := Authority;
  end;
  // after the host: nothing, or ':' and a port (1..65535, no leading zero)
  if (length(Authority) > length(Host)) and
     ((Authority[length(Host) + 1] <> ':') or
      not IsPort(copy(Authority, length(Host) + 2, maxInt))) then
    exit;
  if Host = '' then
    exit;
  if (Scheme = 'http') and
     not IsLoopbackHost(Host) then
    exit; // a public redirect URI is https
  if (Path = '') and
     (Scheme <> 'http') then
    exit; // no path at all: the root of an http loopback host only
  result := true;
end;

function OAuth2RedirectUriError(const Uri: RawUtf8): RawUtf8;
var
  scheme, authority, host, path: RawUtf8;
begin
  if SplitUrl(Uri, scheme, authority, host, path) then
    result := ''
  else
    result := 'expected an absolute https URL with a path (http only on a ' +
      'loopback host, where the path is optional), with a valid port if ' +
      'any, without user information, query, fragment nor space';
end;

function OAuth2RedirectEntryError(const Entry: RawUtf8): RawUtf8;
var
  base, scheme, authority, host, path: RawUtf8;
begin
  if (Entry <> '') and
     (Entry[length(Entry)] = '*') then
  begin
    base := copy(Entry, 1, length(Entry) - 1);
    if PosExChar('*', base) > 0 then
      result := 'a single final "*" is allowed'
    else if (base = '') or
            (base[length(base)] <> '/') then
      result := 'a prefix ends with "/*"'
    else if not SplitUrl(base, scheme, authority, host, path) then
      result := OAuth2RedirectUriError(base)
    else if path = '/' then
      result := 'a prefix needs a path, e.g. "https://host/callback/*"'
    else
      result := '';
  end
  else if PosExChar('*', Entry) > 0 then
    result := 'a "*" is only allowed at the end of a prefix'
  else
    result := OAuth2RedirectUriError(Entry);
end;

function IsSegment(const Value: RawUtf8): boolean;
var
  i: PtrInt;
begin
  result := false;
  if (Value = '') or
     (length(Value) > OAUTH2_REDIRECT_SEGMENT_MAX_LENGTH) or
     (Value = '.') or
     (Value = '..') then
    exit;
  for i := 1 to length(Value) do
    if not (Value[i] in ['A'..'Z', 'a'..'z', '0'..'9', '.', '_', '~', '-']) then
      exit;
  result := true;
end;

/// the path compared by the any-port loopback rule: no path is the root
function RootPath(const Path: RawUtf8): RawUtf8;
begin
  if Path = '' then
    result := '/'
  else
    result := Path;
end;

function OAuth2RedirectSame(const Pattern, Uri: RawUtf8): boolean;
var
  ps, pa, ph, pp, us, ua, uh, up: RawUtf8;
begin
  result := (Pattern <> '') and
            (Pattern = Uri) and
            SplitUrl(Uri, us, ua, uh, up);
  if result or
     not SplitUrl(Pattern, ps, pa, ph, pp) or
     not IsLoopbackHost(ph) or
     (pa <> ph) or // the pattern names a port: exact only
     not SplitUrl(Uri, us, ua, uh, up) then
    exit;
  result := (us = ps) and
            (uh = ph) and
            (RootPath(up) = RootPath(pp)) and
            (length(ua) > length(uh) + 1) and
            (ua[length(uh) + 1] = ':') and
            IsPort(copy(ua, length(uh) + 2, maxInt));
end;

function OAuth2RedirectAllowed(const Allowlist: TRawUtf8DynArray;
  const Uri: RawUtf8): boolean;
var
  i: PtrInt;
  entry, base: RawUtf8;
begin
  result := false;
  if OAuth2RedirectUriError(Uri) <> '' then
    exit;
  for i := 0 to high(Allowlist) do
  begin
    entry := Allowlist[i];
    if OAuth2RedirectEntryError(entry) <> '' then
      continue;
    if entry[length(entry)] = '*' then
    begin
      base := copy(entry, 1, length(entry) - 1);
      if (length(Uri) > length(base)) and
         (copy(Uri, 1, length(base)) = base) and
         IsSegment(copy(Uri, length(base) + 1, maxInt)) then
        result := true;
    end
    else if OAuth2RedirectSame(entry, Uri) then
      result := true; // exact, or RFC 8252 any loopback port
    if result then
      exit;
  end;
end;

function OAuth2RedirectHost(const Uri: RawUtf8): RawUtf8;
var
  scheme, authority, path: RawUtf8;
begin
  if not SplitUrl(Uri, scheme, authority, result, path) then
    result := '';
end;


{ ************ Well-known metadata paths }

procedure OAuth2WellKnownPaths(const aPath: RawUtf8;
  out aServer, aOpenId: TRawUtf8DynArray);
var
  path: RawUtf8;
begin
  aServer := nil;
  aOpenId := nil;
  AddRawUtf8(aServer, OAUTH2_WELL_KNOWN_AS);
  AddRawUtf8(aOpenId, OAUTH2_WELL_KNOWN_OPENID);
  path := aPath;
  while (path <> '') and
        (path[length(path)] = '/') do
    SetLength(path, length(path) - 1);
  if path = '' then
    exit;
  if path[1] <> '/' then
    path := '/' + path;
  AddRawUtf8(aServer, OAUTH2_WELL_KNOWN_AS + path);
  AddRawUtf8(aOpenId, OAUTH2_WELL_KNOWN_OPENID + path);
  AddRawUtf8(aOpenId, path + OAUTH2_WELL_KNOWN_OPENID);
end;

function OAuth2MetadataUrl(const Issuer: RawUtf8): RawUtf8;
var
  p: PtrInt;
  origin, path: RawUtf8;
begin
  p := PosEx('://', Issuer);
  if p = 0 then
  begin
    result := '';
    exit;
  end;
  p := PosEx('/', Issuer, p + 3);
  if p = 0 then
  begin
    origin := Issuer;
    path := '';
  end
  else
  begin
    origin := copy(Issuer, 1, p - 1);
    path := copy(Issuer, p, maxInt);
    while (path <> '') and
          (path[length(path)] = '/') do
      SetLength(path, length(path) - 1);
  end;
  result := origin + OAUTH2_WELL_KNOWN_AS + path;
end;


{ ************ Form and query helpers }

function OAuth2FormEncode(const Text: RawUtf8): RawUtf8;
var
  w: TTextWriter;
  tmp: TTextWriterStackBuffer;
  i, b: PtrInt;
begin
  if PosExChar(#0, Text) = 0 then
  begin
    result := UrlEncode(Text);
    exit;
  end;
  // UrlEncode() stops at a NUL byte: encode what is around each of them
  w := TTextWriter.CreateOwnedStream(tmp);
  try
    b := 1;
    for i := 1 to length(Text) + 1 do
      if (i > length(Text)) or
         (Text[i] = #0) then
      begin
        if i > b then
          w.AddString(UrlEncode(copy(Text, b, i - b)));
        if i <= length(Text) then
          w.AddShort('%00');
        b := i + 1;
      end;
    w.SetText(result);
  finally
    w.Free;
  end;
end;

function OAuth2FormDecode(const Text: RawUtf8): RawUtf8;
begin
  // UrlDecode() stops at a NUL byte
  if PosExChar(#0, Text) = 0 then
    result := UrlDecode(Text)
  else
    result := Text;
end;

function OAuth2Form(const NameValuePairs: array of RawUtf8): RawUtf8;
var
  i: PtrInt;
begin
  result := '';
  i := 0;
  while i < high(NameValuePairs) do
  begin
    if NameValuePairs[i + 1] <> '' then
    begin
      if result <> '' then
        result := result + '&';
      result := result + UrlEncodeName(NameValuePairs[i]) + '=' +
        OAuth2FormEncode(NameValuePairs[i + 1]);
    end;
    inc(i, 2);
  end;
end;

function OAuth2FormValue(const Form, Name: RawUtf8; out Found,
  Duplicated: boolean): RawUtf8;
var
  p, b, e, eq: PtrInt;
  key: RawUtf8;
begin
  result := '';
  Found := false;
  Duplicated := false;
  p := 1;
  if (Form <> '') and
     (Form[1] = '?') then
    p := 2;
  while p <= length(Form) do
  begin
    b := p;
    e := p;
    while (e <= length(Form)) and
          (Form[e] <> '&') do
      inc(e);
    eq := b;
    while (eq < e) and
          (Form[eq] <> '=') do
      inc(eq);
    key := OAuth2FormDecode(copy(Form, b, eq - b));
    if key = Name then
      if Found then
      begin
        Duplicated := true;
        result := '';
        exit;
      end
      else
      begin
        Found := true;
        if eq < e then
          result := OAuth2FormDecode(copy(Form, eq + 1, e - eq - 1));
      end;
    p := e + 1;
  end;
end;

function OAuth2FormValue(const Form, Name: RawUtf8): RawUtf8;
var
  found, duplicated: boolean;
begin
  result := OAuth2FormValue(Form, Name, found, duplicated);
end;

function OAuth2AppendQuery(const Url, Query: RawUtf8): RawUtf8;
begin
  if Query = '' then
    result := Url
  else if PosExChar('?', Url) > 0 then
    result := Url + '&' + Query
  else
    result := Url + '?' + Query;
end;

{ ************ JSON metadata helpers }

function OAuth2HasControlChar(const Text: RawUtf8): boolean;
var
  i: PtrInt;
begin
  result := true;
  for i := 1 to length(Text) do
    if Text[i] < ' ' then
      exit;
  result := false;
end;

function OAuth2JsonText(const Doc: TDocVariantData; const Name: RawUtf8;
  out Value: RawUtf8): boolean;
var
  i: integer;
begin
  i := Doc.GetValueIndex(Name);
  result := (i < 0) or
            VarIsEmptyOrNull(Doc.Values[i]);
  if not result and
     VarIsString(Doc.Values[i]) then
  begin
    VariantToUtf8(Doc.Values[i], Value);
    result := true;
  end;
end;

function OAuth2JsonTexts(const Doc: TDocVariantData; const Name: RawUtf8;
  out Values: TRawUtf8DynArray; out Present: boolean): boolean;
var
  i, j: integer;
  arr: PDocVariantData;
begin
  i := Doc.GetValueIndex(Name);
  Present := i >= 0;
  result := not Present;
  if result or
     not _SafeArray(Doc.Values[i], arr) then
    exit;
  SetLength(Values, arr^.Count);
  for j := 0 to arr^.Count - 1 do
    if VarIsString(arr^.Values[j]) then
      VariantToUtf8(arr^.Values[j], Values[j])
    else
      exit;
  result := true;
end;


end.
