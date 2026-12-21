unit test.oauth2.core;

// - tests of mormot.ext.oauth2 (shared building blocks)

{$I mormot.defines.inc}

interface

uses
  sysutils,
  mormot.core.base,
  mormot.core.unicode,
  mormot.core.text,
  mormot.core.test,
  mormot.ext.oauth2;

type
  TTestOAuth2Core = class(TSynTestCase)
  published
    procedure Errors;
    procedure TokenJson;
    procedure Pkce;
    procedure RandomTokens;
    procedure Scopes;
    procedure RedirectUris;
    procedure WellKnown;
    procedure Forms;
  end;

implementation

{ TTestOAuth2Core }

procedure TTestOAuth2Core.Errors;
var
  e: TOAuth2Error;
begin
  for e := succ(oeNone) to high(e) do
    CheckEqual(ord(OAuth2ErrorFromText(OAUTH2_ERROR_TEXT[e])), ord(e));
  Check(OAuth2ErrorFromText('nope') = oeNone);
  Check(OAuth2ErrorFromText('') = oeNone);
  CheckEqual(OAuth2ErrorJson(oeInvalidGrant), '{"error":"invalid_grant"}');
  CheckEqual(OAuth2ErrorJson(oeInvalidRequest, 'bad "x"'),
    '{"error":"invalid_request","error_description":"bad \"x\""}');
  CheckEqual(OAUTH2_ERROR_STATUS[oeInvalidClient], 401);
end;

procedure TTestOAuth2Core.TokenJson;
var
  t, t2: TOAuth2TokenResponse;
  json, desc: RawUtf8;
begin
  t.AccessToken := 'at';
  t.TokenType := '';
  t.ExpiresIn := 3600;
  t.RefreshToken := 'rt';
  t.Scope := 'a b';
  t.IdToken := '';
  json := OAuth2TokenJson(t);
  CheckEqual(json, '{"access_token":"at","token_type":"Bearer",' +
    '"expires_in":3600,"refresh_token":"rt","scope":"a b"}');
  Check(OAuth2ParseTokenJson(json, t2, desc) = oeNone);
  CheckEqual(t2.AccessToken, 'at');
  CheckEqual(t2.TokenType, 'Bearer');
  CheckEqual(t2.ExpiresIn, 3600);
  CheckEqual(t2.RefreshToken, 'rt');
  CheckEqual(t2.Scope, 'a b');
  Check(OAuth2ParseTokenJson('{"error":"invalid_grant",' +
    '"error_description":"expired"}', t2, desc) = oeInvalidGrant);
  CheckEqual(desc, 'expired');
  Check(OAuth2ParseTokenJson('{"error":"custom"}', t2, desc) = oeServerError);
  Check(OAuth2ParseTokenJson('not json', t2, desc) = oeServerError);
  Check(OAuth2ParseTokenJson('{"token_type":"Bearer"}', t2, desc) =
    oeServerError);
end;

procedure TTestOAuth2Core.Pkce;
var
  v: RawUtf8;
begin
  // RFC 7636 appendix B
  CheckEqual(OAuth2PkceChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'),
    'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  Check(OAuth2PkceVerify('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
    'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'));
  Check(not OAuth2PkceVerify('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
    'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN'));
  Check(not OAuth2PkceVerify('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk', ''));
  v := OAuth2PkceVerifier;
  CheckEqual(length(v), 43);
  Check(OAuth2PkceVerifierValid(v));
  Check(OAuth2PkceVerify(v, OAuth2PkceChallenge(v)));
  Check(not OAuth2PkceVerifierValid('short'));
  Check(not OAuth2PkceVerifierValid(RawUtf8(StringOfChar('a', 129))));
  Check(OAuth2PkceVerifierValid(RawUtf8(StringOfChar('a', 128))));
  Check(not OAuth2PkceVerifierValid(RawUtf8(StringOfChar('a', 42)) + '+'));
end;

procedure TTestOAuth2Core.RandomTokens;
var
  a, b: RawUtf8;
begin
  a := OAuth2RandomToken;
  b := OAuth2RandomToken;
  CheckEqual(length(a), 43);
  Check(a <> b);
  CheckEqual(length(OAuth2RandomToken(8)), 22); // min 16 bytes
  CheckEqual(OAuth2TokenHash('abc'), 'ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0');
  Check(OAuth2SameText(a, a));
  Check(not OAuth2SameText(a, b));
  Check(not OAuth2SameText(a, a + 'x'));
  Check(OAuth2SameText('', ''));
  Check(not OAuth2SameText('', 'x'));
end;

procedure TTestOAuth2Core.Scopes;
var
  s, allowed: TRawUtf8DynArray;
begin
  Check(OAuth2ScopeSplit('  read write read  ', s));
  CheckEqual(length(s), 2);
  CheckEqual(OAuth2ScopeJoin(s), 'read write');
  Check(OAuth2ScopeSplit('', s));
  CheckEqual(length(s), 0);
  Check(not OAuth2ScopeSplit('a "b"', s));
  Check(s = nil);
  Check(not OAuth2ScopeSplit('a\b', s));
  Check(OAuth2ScopeSplit('read', s));
  Check(OAuth2ScopeSplit('read write admin', allowed));
  Check(OAuth2ScopeSubset(s, allowed));
  Check(OAuth2ScopeSplit('read delete', s));
  Check(not OAuth2ScopeSubset(s, allowed));
  Check(OAuth2ScopeSubset(nil, allowed));
end;

procedure TTestOAuth2Core.RedirectUris;
var
  allow: TRawUtf8DynArray;
begin
  CheckEqual(OAuth2RedirectUriError('https://app.example.com/cb'), '');
  CheckEqual(OAuth2RedirectUriError('http://127.0.0.1:33418'), '');
  CheckEqual(OAuth2RedirectUriError('http://localhost:8080/callback'), '');
  CheckEqual(OAuth2RedirectUriError('http://[::1]:8080/callback'), '');
  Check(OAuth2RedirectUriError('http://app.example.com/cb') <> '');
  Check(OAuth2RedirectUriError('https://app.example.com') <> '');
  Check(OAuth2RedirectUriError('https://app.example.com/cb?x=1') <> '');
  Check(OAuth2RedirectUriError('https://app.example.com/cb#f') <> '');
  Check(OAuth2RedirectUriError('https://user@app.example.com/cb') <> '');
  Check(OAuth2RedirectUriError('https://App.example.com/cb') <> '');
  Check(OAuth2RedirectUriError('HTTPS://app.example.com/cb') <> '');
  Check(OAuth2RedirectUriError('https://app.example.com/a/../b') <> '');
  Check(OAuth2RedirectUriError('https://app.example.com:0/cb') <> '');
  Check(OAuth2RedirectUriError('https://app.example.com:65536/cb') <> '');
  Check(OAuth2RedirectUriError('myapp://callback') <> '');
  Check(OAuth2RedirectUriError('') <> '');
  CheckEqual(OAuth2RedirectEntryError('https://chat.example.com/oauth/*'), '');
  Check(OAuth2RedirectEntryError('https://chat.example.com/oauth*') <> '');
  Check(OAuth2RedirectEntryError('https://chat.example.com/*') <> '');
  Check(OAuth2RedirectEntryError('https://*.example.com/cb') <> '');
  // exact
  Check(OAuth2RedirectSame('https://a.com/cb', 'https://a.com/cb'));
  Check(not OAuth2RedirectSame('https://a.com/cb', 'https://a.com/cb2'));
  Check(not OAuth2RedirectSame('https://a.com/cb', 'https://a.com:8443/cb'));
  // RFC 8252 7.3 any loopback port
  Check(OAuth2RedirectSame('http://localhost/callback',
    'http://localhost:51234/callback'));
  Check(not OAuth2RedirectSame('http://localhost/callback',
    'http://127.0.0.1:51234/callback'));
  Check(not OAuth2RedirectSame('http://localhost/callback',
    'http://localhost:51234/other'));
  Check(not OAuth2RedirectSame('http://localhost:8080/callback',
    'http://localhost:51234/callback'));
  Check(OAuth2RedirectSame('http://127.0.0.1/', 'http://127.0.0.1:33418'));
  Check(OAuth2RedirectSame('http://127.0.0.1/', 'http://127.0.0.1:33418/'));
  Check(not OAuth2RedirectSame('http://127.0.0.1/', 'http://127.0.0.1:33418/x'));
  // allowlist
  allow := nil;
  AddRawUtf8(allow, 'https://chat.example.com/oauth/*');
  AddRawUtf8(allow, 'http://localhost/callback');
  AddRawUtf8(allow, 'not valid');
  Check(OAuth2RedirectAllowed(allow, 'https://chat.example.com/oauth/abc-1'));
  Check(not OAuth2RedirectAllowed(allow, 'https://chat.example.com/oauth/'));
  Check(not OAuth2RedirectAllowed(allow, 'https://chat.example.com/oauth/a/b'));
  Check(not OAuth2RedirectAllowed(allow, 'https://chat.example.com/oauth/..'));
  Check(not OAuth2RedirectAllowed(allow, 'https://chat.example.com/oauth/a%2F'));
  Check(OAuth2RedirectAllowed(allow, 'http://localhost:4242/callback'));
  Check(not OAuth2RedirectAllowed(allow, 'https://evil.example.com/oauth/x'));
  Check(not OAuth2RedirectAllowed(nil, 'https://chat.example.com/oauth/x'));
  CheckEqual(OAuth2RedirectHost('https://a.com:8443/cb'), 'a.com');
  CheckEqual(OAuth2RedirectHost('http://[::1]:80/cb'), '[::1]');
  CheckEqual(OAuth2RedirectHost('bad'), '');
end;

procedure TTestOAuth2Core.WellKnown;
var
  s, o: TRawUtf8DynArray;
begin
  OAuth2WellKnownPaths('', s, o);
  CheckEqual(length(s), 1);
  CheckEqual(length(o), 1);
  OAuth2WellKnownPaths('/mcp/', s, o);
  CheckEqual(RawUtf8ArrayToCsv(s), '/.well-known/oauth-authorization-server,' +
    '/.well-known/oauth-authorization-server/mcp');
  CheckEqual(RawUtf8ArrayToCsv(o), '/.well-known/openid-configuration,' +
    '/.well-known/openid-configuration/mcp,/mcp/.well-known/openid-configuration');
  CheckEqual(OAuth2MetadataUrl('https://a.com'),
    'https://a.com/.well-known/oauth-authorization-server');
  CheckEqual(OAuth2MetadataUrl('https://a.com/t1/'),
    'https://a.com/.well-known/oauth-authorization-server/t1');
  CheckEqual(OAuth2MetadataUrl('nope'), '');
end;

procedure TTestOAuth2Core.Forms;
var
  found, dup: boolean;
begin
  CheckEqual(OAuth2Form(['grant_type', 'authorization_code', 'code', 'a b+c',
    'state', '']), 'grant_type=authorization_code&code=a+b%2Bc');
  CheckEqual(OAuth2FormValue('a=1&b=x%20y&c=', 'b'), 'x y');
  CheckEqual(OAuth2FormValue('?a=1&b=2', 'a'), '1');
  CheckEqual(OAuth2FormValue('a=1+2', 'a'), '1 2');
  CheckEqual(OAuth2FormValue('a=1&b=2', 'z', found, dup), '');
  Check(not found);
  CheckEqual(OAuth2FormValue('a=1&c=&b=2', 'c', found, dup), '');
  Check(found);
  Check(not dup);
  CheckEqual(OAuth2FormValue('a=1&a=2', 'a', found, dup), '');
  Check(dup);
  CheckEqual(OAuth2AppendQuery('https://a.com/cb', 'code=1'),
    'https://a.com/cb?code=1');
  CheckEqual(OAuth2AppendQuery('https://a.com/cb?x=1', 'code=1'),
    'https://a.com/cb?x=1&code=1');
  CheckEqual(OAuth2AppendQuery('https://a.com/cb', ''), 'https://a.com/cb');
end;

end.
