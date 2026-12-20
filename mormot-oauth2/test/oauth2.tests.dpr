// - console test runner for mormot.ext.oauth2
program oauth2.tests;

{$I mormot.defines.inc}

{$ifdef OSWINDOWS}
  {$apptype console}
{$endif OSWINDOWS}

uses
  {$I mormot.uses.inc}
  sysutils,
  mormot.core.os,
  mormot.core.log,
  mormot.core.test,
  test.oauth2.core,
  test.oauth2.client,
  test.oauth2.server;

type
  TOAuth2Tests = class(TSynTestsLogged)
  published
    procedure OAuth2;
  end;

procedure TOAuth2Tests.OAuth2;
begin
  AddCase([
    TTestOAuth2Core,
    TTestOAuth2Client,
    TTestOAuth2Server
  ]);
end;

begin
  SetExecutableVersion('1.0.0');
  with TOAuth2Tests.Create('mORMot OAuth2 Tests') do
  try
    ExitCode := ord(not Run);
  finally
    Free;
  end;
end.
