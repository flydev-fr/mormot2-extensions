unit test.oauth2.server;

// - tests of mormot.ext.oauth2.server

{$I mormot.defines.inc}

interface

uses
  sysutils,
  mormot.core.base,
  mormot.core.test;

type
  TTestOAuth2Server = class(TSynTestCase)
  published
    procedure Placeholder;
  end;

implementation

procedure TTestOAuth2Server.Placeholder;
begin
  Check(true);
end;

end.
