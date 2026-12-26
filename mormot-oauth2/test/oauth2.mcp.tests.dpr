// - console test runner for mormot.ext.oauth2.mcp
// - needs the src folder of https://github.com/landrix/mormot2-ai
program oauth2.mcp.tests;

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
  test.oauth2.mcp;

type
  TOAuth2McpTests = class(TSynTestsLogged)
  published
    procedure OAuth2;
  end;

procedure TOAuth2McpTests.OAuth2;
begin
  AddCase([
    TTestOAuth2Mcp
  ]);
end;

begin
  SetExecutableVersion('1.0.0');
  with TOAuth2McpTests.Create('mORMot OAuth2 MCP Tests') do
  try
    ExitCode := ord(not Run);
  finally
    Free;
  end;
end.
