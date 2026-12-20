unit test.oauth2.client;

// - tests of mormot.ext.oauth2.client

{$I mormot.defines.inc}

interface

uses
  sysutils,
  mormot.core.base,
  mormot.core.test;

type
  TTestOAuth2Client = class(TSynTestCase)
  published
    procedure Placeholder;
  end;

implementation

procedure TTestOAuth2Client.Placeholder;
begin
  Check(true);
end;

end.
