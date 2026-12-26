// - regression tests for mormot.ext.mcp
unit test.mcp.core;

interface

{$I mormot.defines.inc}

uses
  sysutils,
  classes,
  mormot.core.base,
  mormot.core.os,
  mormot.core.unicode,
  mormot.core.text,
  mormot.core.datetime,
  mormot.core.buffers,
  mormot.core.rtti,
  mormot.core.variants,
  mormot.core.json,
  mormot.core.test,
  mormot.ext.mcp;

type
  TCalcParams = packed record
    A: integer;
    B: integer;
    Enabled: boolean;
    Name: RawUtf8;
  end;

  TCalcTool = class(TMcpToolBase<TCalcParams>)
  protected
    function ExecuteTyped(const aParams: TCalcParams;
      const aAuthCtx: TMcpAuthContext): variant; override;
  end;

  TDatesParams = packed record
    Moment: TDateTime;
    Day: TDate;
    Stamp: TUnixTime;
    Ratio: double;
    Small: byte;
    List: TIntegerDynArray;
  end;

  TDatesTool = class(TMcpToolBase<TDatesParams>)
  protected
    function ExecuteTyped(const aParams: TDatesParams;
      const aAuthCtx: TMcpAuthContext): variant; override;
  end;

  TLineParams = packed record
    Sku: RawUtf8;
    Qty: integer;
  end;
  TLineParamsDynArray = array of TLineParams;

  TOrderParams = packed record
    Customer: TLineParams;
    Lines: TLineParamsDynArray;
    Tags: TRawUtf8DynArray;
    Ratios: TDoubleDynArray;
    Extra: variant;
  end;

  TOrderTool = class(TMcpToolBase<TOrderParams>)
  protected
    function ExecuteTyped(const aParams: TOrderParams;
      const aAuthCtx: TMcpAuthContext): variant; override;
  end;

  {$ifndef FPC} // the mORMot RTTI text has no name for those types
  TColor = (colRed, colGreen, colBlue);
  TColors = set of TColor;
  // named types, since the RTTI of anonymous ones is incomplete
  TLastColor = colGreen..colBlue;
  TLastColors = set of TLastColor;
  TPair = array[0..1] of integer;

  TColorParams = packed record
    Color: TColor;
    Colors: TColors;
    Groups: array of TColors;
    Last: TLastColors;
    Pair: TPair;
  end;

  TColorTool = class(TMcpToolBase<TColorParams>)
  protected
    function ExecuteTyped(const aParams: TColorParams;
      const aAuthCtx: TMcpAuthContext): variant; override;
  end;

  TSignedParams = packed record
    Tiny: ShortInt;
    Short: SmallInt;
  end;

  TSignedTool = class(TMcpToolBase<TSignedParams>)
  protected
    function ExecuteTyped(const aParams: TSignedParams;
      const aAuthCtx: TMcpAuthContext): variant; override;
  end;
  {$endif FPC}

  // not an ESynException
  ETestFailure = class(Exception);

  TFailingTool = class(TMcpToolBase<TCalcParams>)
  protected
    function ExecuteTyped(const aParams: TCalcParams;
      const aAuthCtx: TMcpAuthContext): variant; override;
  end;

  TVersionResource = class(TMcpResourceBase)
  protected
    function GetContent: RawUtf8; override;
  end;

  TAuthTool = class(TMcpToolBase<TCalcParams>)
  protected
    function ExecuteTyped(const aParams: TCalcParams;
      const aAuthCtx: TMcpAuthContext): variant; override;
  end;

  TFailingResource = class(TMcpResourceBase)
  protected
    function GetContent: RawUtf8; override;
  end;

  TTestMcpCore = class(TSynTestCase)
  protected
    procedure EnsureCalcParamsRtti;
    function CallTool(aServer: TMcpServer; const aName, aArguments: RawUtf8;
      out aText: RawUtf8): boolean;
    procedure CheckRefused(aServer: TMcpServer; const aName, aArguments,
      aContains: RawUtf8);
    function VariantToInt64Loose(const V: variant; out aValue: Int64): boolean;
    procedure CheckErrorResponse(const aResponse: RawUtf8;
      aExpectedCode: integer; const aMessageContains: RawUtf8);
    function DocPropType(const props: PDocVariantData;
      const propName: RawUtf8): RawUtf8;
  published
    procedure SchemaFromRecord;
    procedure JsonRpcProcessor;
    procedure ServerToolsResources;
    procedure ResponseBuilderTextAndFile;
    procedure ServerNotActive;
    procedure BadRequests;
    procedure NotificationsNoResponse;
    procedure RequestIds;
    procedure TrailingContent;
    procedure SessionIsNotAuthentication;
    procedure InvalidArguments;
    procedure DateArguments;
    procedure NestedArguments;
    {$ifndef FPC}
    procedure EnumArguments;
    {$endif FPC}
    procedure ProtocolVersions;
    procedure ToolExceptions;
  end;

implementation

{ TCalcTool }

function TCalcTool.ExecuteTyped(const aParams: TCalcParams;
  const aAuthCtx: TMcpAuthContext): variant;
var
  builder: TMcpResponseBuilder;
begin
  builder := TMcpResponseBuilder.Create;
  try
    builder.AddText(FormatUtf8('% + % = %', [aParams.A, aParams.B, aParams.A + aParams.B]));
    result := builder.Build;
  finally
    builder.Free;
  end;
end;

{ TDatesTool }

function TDatesTool.ExecuteTyped(const aParams: TDatesParams;
  const aAuthCtx: TMcpAuthContext): variant;
begin
  result := _ObjFast(['content', _ArrFast([_ObjFast(['type', 'text', 'text',
    FormatUtf8('% % % % % %', [DateTimeToIso8601Text(aParams.Moment),
      DateToIso8601Text(aParams.Day), Int64(aParams.Stamp), DoubleToStr(aParams.Ratio), aParams.Small,
      length(aParams.List)])])])]);
end;

{ TFailingTool }

{$ifndef FPC}
function TSignedTool.ExecuteTyped(const aParams: TSignedParams;
  const aAuthCtx: TMcpAuthContext): variant;
var
  builder: TMcpResponseBuilder;
begin
  builder := TMcpResponseBuilder.Create;
  try
    result := builder.AddText(FormatUtf8('% %',
      [aParams.Tiny, aParams.Short])).Build;
  finally
    builder.Free;
  end;
end;
{$endif FPC}

function TFailingTool.ExecuteTyped(const aParams: TCalcParams;
  const aAuthCtx: TMcpAuthContext): variant;
begin
  raise ETestFailure.Create('it "failed"');
end;

{ TFailingResource }

function TAuthTool.ExecuteTyped(const aParams: TCalcParams;
  const aAuthCtx: TMcpAuthContext): variant;
var
  builder: TMcpResponseBuilder;
begin
  builder := TMcpResponseBuilder.Create;
  try
    result := builder.AddText(FormatUtf8('auth=% user=[%] session=[%]',
      [BOOL_UTF8[aAuthCtx.IsAuthenticated], aAuthCtx.UserID,
       aAuthCtx.SessionID])).Build;
  finally
    builder.Free;
  end;
end;

function TFailingResource.GetContent: RawUtf8;
begin
  raise ETestFailure.Create('unreadable');
end;

{ TVersionResource }

function TVersionResource.GetContent: RawUtf8;
begin
  result := '{"version":"1.0.0","protocol":"MCP"}';
end;

{ TTestMcpCore }

procedure TTestMcpCore.EnsureCalcParamsRtti;
begin
  //{$ifndef HASEXTRECORDRTTI}
  if not RecordHasFields(TypeInfo(TCalcParams)) then
    Rtti.RegisterFromText(TypeInfo(TCalcParams),
      'A,B:integer Enabled:boolean Name:RawUtf8');
  //{$endif HASEXTRECORDRTTI}
end;

function TTestMcpCore.VariantToInt64Loose(const V: variant; out aValue: Int64): boolean;
var
  d: double;
  s: RawUtf8;
  wasString: boolean;
begin
  result := VariantToInt64(V, aValue);
  if result then
    exit;
  if VariantToDouble(V, d) then
  begin
    aValue := trunc(d);
    exit(true);
  end;
  VariantToUtf8(V, s, wasString);
  s := TrimU(s);
  if s = '' then
    exit(false);
  if ToInt64(s, aValue) then
    exit(true);
  if ToDouble(s, d) then
  begin
    aValue := trunc(d);
    exit(true);
  end;
  result := false;
end;

procedure TTestMcpCore.CheckErrorResponse(const aResponse: RawUtf8;
  aExpectedCode: integer; const aMessageContains: RawUtf8);
var
  doc, errDoc: PDocVariantData;
  docVar, errVar: variant;
  code: integer;
  code64: Int64;
  okCode: boolean;
  msg: RawUtf8;
begin
  docVar := _JsonFast(aResponse);
  doc := _Safe(docVar);
  errVar := doc^.GetValueOrNull('error');
  errDoc := _Safe(errVar);
  Check(errDoc^.IsObject);
  okCode := VariantToInt64Loose(errDoc^.GetValueOrDefault('code', 0), code64);
  if okCode then
    code := integer(code64)
  else
    code := 0;
  if aExpectedCode <> 0 then
    CheckEqual(code, aExpectedCode)
  else
    Check(code <> 0);
  if aMessageContains <> '' then
  begin
    errDoc^.GetAsRawUtf8('message', msg);
    Check(PosEx(aMessageContains, msg) > 0);
  end;
end;

function TTestMcpCore.DocPropType(const props: PDocVariantData;
  const propName: RawUtf8): RawUtf8;
var
  prop: variant;
  propDoc: PDocVariantData;
begin
  result := '';
  if (props = nil) or not props^.IsObject then
    exit;
  prop := props^.GetValueOrNull(propName);
  propDoc := _Safe(prop);
  if propDoc^.IsObject then
    propDoc^.GetAsRawUtf8('type', result);
end;

procedure TTestMcpCore.SchemaFromRecord;
var
  schema: variant;
  doc, props, req: PDocVariantData;
  propsVar: variant;
  typ: RawUtf8;
begin
  EnsureCalcParamsRtti;
  schema := TMcpSchemaGenerator.GenerateSchema(TypeInfo(TCalcParams));
  doc := _Safe(schema);
  Check(doc^.IsObject);
  Check(doc^.GetAsRawUtf8('type', typ));
  CheckEqual(typ, 'object');

  propsVar := doc^.GetValueOrNull('properties');
  props := _Safe(propsVar);
  Check(props^.IsObject);
  CheckEqual(DocPropType(props, 'a'), 'integer');
  CheckEqual(DocPropType(props, 'b'), 'integer');
  CheckEqual(DocPropType(props, 'enabled'), 'boolean');
  CheckEqual(DocPropType(props, 'name'), 'string');
end;

procedure TTestMcpCore.JsonRpcProcessor;
var
  proc: TMcpJsonRpcProcessor;
  method: RawUtf8;
  params, requestId: variant;
  ok: boolean;
  response: RawUtf8;
  doc, resultDoc: PDocVariantData;
  responseVar, resultVar: variant;
  jsonrpc: RawUtf8;
  v: variant;
  okFlag: boolean;
begin
  proc := TMcpJsonRpcProcessor.Create('TestServer', '1.0');
  try
    ok := proc.ParseRequest('{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}',
      method, params, requestId);
    Check(ok);
    CheckEqual(method, 'ping');
    Check(VariantToIntegerDef(requestId, 0) = 1);

    v := _ObjFast(['ok', true]);
    response := proc.CreateSuccessResponse(requestId, v);
    responseVar := _JsonFast(response);
    doc := _Safe(responseVar);
    Check(doc^.GetAsRawUtf8('jsonrpc', jsonrpc));
    CheckEqual(jsonrpc, '2.0');
    resultVar := doc^.GetValueOrNull('result');
    resultDoc := _Safe(resultVar);
    Check(resultDoc^.IsObject);
    Check(resultDoc^.GetAsBoolean('ok', okFlag));
    Check(okFlag);
  finally
    proc.Free;
  end;
end;

procedure TTestMcpCore.ServerToolsResources;
var
  server: TMcpServer;
  tool: IMcpTool;
  res: IMcpResource;
  response: RawUtf8;
  doc, resultDoc, listDoc, itemDoc, contentDoc: PDocVariantData;
  responseVar, resultVar, listVar, contentVar, itemVar: variant;
  toolName: RawUtf8;
  tmp: RawUtf8;
begin
  EnsureCalcParamsRtti;
  server := TMcpServer.Create('TestServer', '1.0');
  try
    tool := TCalcTool.Create('calc', 'Add two numbers');
    res := TVersionResource.Create('version://info', 'Version',
      'Server version information', 'application/json');
    server.RegisterTool(tool);
    server.RegisterResource(res);
    server.Start;

    response := server.ExecuteRequest(
      '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}');
    responseVar := _JsonFast(response);
    doc := _Safe(responseVar);
    resultVar := doc^.GetValueOrNull('result');
    resultDoc := _Safe(resultVar);
    listVar := resultDoc^.GetValueOrNull('tools');
    listDoc := _Safe(listVar);
    Check(listDoc^.IsArray);
    Check(listDoc^.Count >= 1);
    itemVar := listDoc^.Values[0];
    itemDoc := _Safe(itemVar);
    Check(itemDoc^.GetAsRawUtf8('name', toolName));
    CheckEqual(toolName, 'calc');

    response := server.ExecuteRequest(
      '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"calc",' +
      '"arguments":{"a":5,"b":3,"enabled":true,"name":"x"}}}');
    responseVar := _JsonFast(response);
    doc := _Safe(responseVar);
    resultVar := doc^.GetValueOrNull('result');
    resultDoc := _Safe(resultVar);
    contentVar := resultDoc^.GetValueOrNull('content');
    contentDoc := _Safe(contentVar);
    Check(contentDoc^.IsArray);
    Check(contentDoc^.Count = 1);
    itemVar := contentDoc^.Values[0];
    itemDoc := _Safe(itemVar);
    Check(itemDoc^.GetAsRawUtf8('type', tmp));
    CheckEqual(tmp, 'text');
    Check(itemDoc^.GetAsRawUtf8('text', tmp));
    CheckEqual(tmp, '5 + 3 = 8');

    response := server.ExecuteRequest(
      '{"jsonrpc":"2.0","id":3,"method":"resources/list","params":{}}');
    responseVar := _JsonFast(response);
    doc := _Safe(responseVar);
    resultVar := doc^.GetValueOrNull('result');
    resultDoc := _Safe(resultVar);
    listVar := resultDoc^.GetValueOrNull('resources');
    listDoc := _Safe(listVar);
    Check(listDoc^.IsArray);
    Check(listDoc^.Count = 1);
    itemVar := listDoc^.Values[0];
    itemDoc := _Safe(itemVar);
    Check(itemDoc^.GetAsRawUtf8('uri', tmp));
    CheckEqual(tmp, 'version://info');

    response := server.ExecuteRequest(
      '{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"version://info"}}');
    responseVar := _JsonFast(response);
    doc := _Safe(responseVar);
    resultVar := doc^.GetValueOrNull('result');
    resultDoc := _Safe(resultVar);
    listVar := resultDoc^.GetValueOrNull('contents');
    listDoc := _Safe(listVar);
    Check(listDoc^.IsArray);
    itemVar := listDoc^.Values[0];
    itemDoc := _Safe(itemVar);
    Check(itemDoc^.GetAsRawUtf8('uri', tmp));
    CheckEqual(tmp, 'version://info');
    Check(itemDoc^.GetAsRawUtf8('text', tmp));
    Check(tmp <> '');
  finally
    server.Free;
  end;
end;

procedure TTestMcpCore.ResponseBuilderTextAndFile;
var
  builder: TMcpResponseBuilder;
  response: variant;
  doc, contentDoc, itemDoc, resDoc: PDocVariantData;
  contentVar, itemVar: variant;
  tmpFile: TFileName;
  content: RawByteString;
  base64: RawUtf8;
  tmp: RawUtf8;
begin
  tmpFile := TemporaryFileName;
  content := 'mcp-test';
  Check(FileFromString(content, tmpFile));
  try
    builder := TMcpResponseBuilder.Create;
    try
      builder.AddText('hello');
      builder.AddFile(StringToUtf8(tmpFile));
      response := builder.Build;
    finally
      builder.Free;
    end;

    doc := _Safe(response);
    contentVar := doc^.GetValueOrNull('content');
    contentDoc := _Safe(contentVar);
    if CheckFailed(contentDoc^.IsArray, 'content not array') then
      exit;
    if CheckFailed(contentDoc^.Count >= 2, 'content count < 2') then
      exit;

    itemVar := contentDoc^.Values[0];
    if CheckFailed(_Safe(itemVar, itemDoc), 'content[0] not object') then
      exit;
    Check(itemDoc^.GetAsRawUtf8('type', tmp));
    CheckEqual(tmp, 'text');
    Check(itemDoc^.GetAsRawUtf8('text', tmp));
    CheckEqual(tmp, 'hello');

    itemVar := contentDoc^.Values[1];
    if CheckFailed(_Safe(itemVar, itemDoc), 'content[1] not object') then
      exit;
    Check(itemDoc^.GetAsRawUtf8('type', tmp));
    CheckEqual(tmp, 'resource');
    base64 := BinToBase64(content);
    CheckEqual(itemDoc^.Count, 2, 'only type and resource');
    if CheckFailed(itemDoc^.GetAsDocVariant('resource', resDoc), 'resource') then
      exit;
    CheckEqual(resDoc^.U['blob'], base64);
    Check(resDoc^.U['mimeType'] <> '');
    CheckEqual(resDoc^.U['uri'],
      'file:///' + UrlEncodeName(ExtractNameU(StringToUtf8(tmpFile))));
    Check(tmp <> '');
  finally
    DeleteFile(tmpFile);
  end;
end;

procedure TTestMcpCore.ServerNotActive;
var
  server: TMcpServer;
  response: RawUtf8;
  doc, errDoc: PDocVariantData;
  docVar, errVar: variant;
  code: integer;
begin
  server := TMcpServer.Create('TestServer', '1.0');
  try
    response := server.ExecuteRequest(
      '{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}');
    docVar := _JsonFast(response);
    doc := _Safe(docVar);
    errVar := doc^.GetValueOrNull('error');
    errDoc := _Safe(errVar);
    Check(errDoc^.IsObject);
    code := errDoc^.GetValueOrDefault('code', 0);
    Check(code = JSONRPC_INTERNAL_ERROR);
  finally
    server.Free;
  end;
end;

procedure TTestMcpCore.BadRequests;
var
  server: TMcpServer;
  tool: IMcpTool;
  res: IMcpResource;
  response: RawUtf8;
begin
  EnsureCalcParamsRtti;
  server := TMcpServer.Create('TestServer', '1.0');
  try
    tool := TCalcTool.Create('calc', 'Add two numbers');
    res := TVersionResource.Create('version://info', 'Version',
      'Server version information', 'application/json');
    server.RegisterTool(tool);
    server.RegisterResource(res);
    server.Start;

    response := server.ExecuteRequest('{');
    CheckErrorResponse(response, JSONRPC_PARSE_ERROR, '');

    response := server.ExecuteRequest('{"jsonrpc":"2.0","id":1}');
    CheckErrorResponse(response, JSONRPC_INVALID_REQUEST, '');

    response := server.ExecuteRequest('{"jsonrpc":"2.0","id":2,"method":"nope"}');
    CheckErrorResponse(response, JSONRPC_METHOD_NOT_FOUND, 'Method not found');

    response := server.ExecuteRequest(
      '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{}}');
    CheckErrorResponse(response, JSONRPC_INVALID_PARAMS, 'Missing tool name');

    response := server.ExecuteRequest(
      '{"jsonrpc":"2.0","id":3,"method":"tools/call"}');
    CheckErrorResponse(response, JSONRPC_INVALID_PARAMS, 'Missing tool name');

    response := server.ExecuteRequest(
      '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"missing","arguments":{}}}');
    CheckErrorResponse(response, JSONRPC_INVALID_PARAMS, 'Tool not found');

    response := server.ExecuteRequest(
      '{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{}}');
    CheckErrorResponse(response, JSONRPC_INVALID_PARAMS, 'Missing uri');

    response := server.ExecuteRequest(
      '{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"missing://info"}}');
    CheckErrorResponse(response, MCP_RESOURCE_NOT_FOUND, 'Resource not found');
  finally
    server.Free;
  end;
end;

function TTestMcpCore.CallTool(aServer: TMcpServer;
  const aName, aArguments: RawUtf8; out aText: RawUtf8): boolean;
var
  response: variant;
  res, content: PDocVariantData;
begin
  // returns true on success, and false if isError is set
  response := _JsonFast(aServer.ExecuteRequest(FormatUtf8(
    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":' +
    '{"name":"%","arguments":%}}', [aName, aArguments])));
  result := false;
  if CheckFailed(_Safe(response)^.GetAsDocVariant('result', res), 'result') or
     CheckFailed(res^.GetAsArray('content', content), 'content') or
     CheckFailed(content^.Count = 1, 'count') then
    exit;
  Check(_Safe(content^.Values[0])^.GetAsRawUtf8('text', aText));
  if res^.GetAsBoolean('isError', result) then
    result := not result
  else
    result := true;
end;

procedure TTestMcpCore.CheckRefused(aServer: TMcpServer;
  const aName, aArguments, aContains: RawUtf8);
var
  text: RawUtf8;
begin
  Check(not CallTool(aServer, aName, aArguments, text), aArguments);
  CheckUtf8(PosEx(aContains, text) > 0, '% -> %', [aArguments, text]);
end;

procedure TTestMcpCore.InvalidArguments;
var
  server: TMcpServer;
  calc: TCalcTool;
  text: RawUtf8;
begin
  EnsureCalcParamsRtti;
  server := TMcpServer.Create('TestServer', '1.0');
  try
    server.RegisterTool(TCalcTool.Create('calc', 'Add two numbers'));
    calc := TCalcTool.Create('optional', 'Add two numbers');
    calc.MarkOptional(['B', 'enabled', 'name']);
    server.RegisterTool(calc);
    server.Start;
    // regular calls
    Check(CallTool(server, 'calc', '{"a":5,"b":3,"enabled":true,"name":"x"}', text));
    CheckEqual(text, '5 + 3 = 8');
    Check(CallTool(server, 'calc', '{"A":"5","B":-3,"Enabled":false,"Name":""}', text));
    CheckEqual(text, '5 + -3 = 2');
    // the tool should never run with values which were not supplied
    CheckRefused(server, 'calc', '{"a":"x"}', 'a (expected integer)');
    CheckRefused(server, 'calc', '{"a":"x"}', 'missing arguments: b, enabled, name');
    CheckRefused(server, 'calc', '{}', 'missing arguments: a, b, enabled, name');
    CheckRefused(server, 'calc', 'null', 'missing arguments: a, b, enabled, name');
    CheckRefused(server, 'calc', '[1,2]', 'JSON object');
    CheckRefused(server, 'calc', '"abc"', 'JSON object');
    CheckRefused(server, 'calc', '{"a":1.5,"b":3,"enabled":true,"name":"x"}', 'a (');
    CheckRefused(server, 'calc', '{"a":null,"b":3,"enabled":true,"name":"x"}', 'a (');
    CheckRefused(server, 'calc', '{"a":true,"b":3,"enabled":true,"name":"x"}', 'a (');
    CheckRefused(server, 'calc', '{"a":[1],"b":3,"enabled":true,"name":"x"}', 'a (');
    CheckRefused(server, 'calc', '{"a":1,"b":4294967297,"enabled":true,"name":"x"}',
      'b (expected 32-bit integer)');
    CheckRefused(server, 'calc', '{"a":1,"b":3,"enabled":"maybe","name":"x"}',
      'enabled (expected boolean)');
    CheckRefused(server, 'calc', '{"a":1,"A":"x","b":3,"enabled":true,"name":"x"}', 'a (');
    // omitted optional arguments are 0
    Check(CallTool(server, 'optional', '{"a":7}', text));
    CheckEqual(text, '7 + 0 = 7');
    CheckRefused(server, 'optional', '{"b":7}', 'missing arguments: a');
    CheckRefused(server, 'optional', '{"a":7,"b":"x"}', 'b (expected integer)');
    text := VariantToUtf8(_Safe(calc.GetInputSchema)^.GetValueOrNull('required'));
    CheckEqual(text, '["a"]');
  finally
    server.Free;
  end;
end;

procedure TTestMcpCore.DateArguments;
const
  REST = ',"day":"2026-12-26","stamp":1798274400,' +
    '"ratio":0.123456789,"small":255,"list":[1,2]}';
  EXPECTED = ' 2026-12-26 1798274400 0.123456789 255 2';
var
  server: TMcpServer;
  schema: variant;
  props: PDocVariantData;
  text: RawUtf8;
begin
  if not RecordHasFields(TypeInfo(TDatesParams)) then
    Rtti.RegisterFromText(TypeInfo(TDatesParams), 'Moment:TDateTime Day:TDate ' +
      'Stamp:TUnixTime Ratio:double Small:byte List:TIntegerDynArray');
  schema := TMcpSchemaGenerator.GenerateSchema(TypeInfo(TDatesParams));
  Check(_Safe(schema)^.GetAsDocVariant('properties', props));
  CheckEqual(DocPropType(props, 'moment'), 'string');
  CheckEqual(DocPropType(props, 'day'), 'string');
  CheckEqual(DocPropType(props, 'stamp'), 'integer');
  CheckEqual(DocPropType(props, 'ratio'), 'number');
  CheckEqual(DocPropType(props, 'list'), 'array');
  server := TMcpServer.Create('TestServer', '1.0');
  try
    server.RegisterTool(TDatesTool.Create('dates', 'Return the dates'));
    server.Start;
    Check(CallTool(server, 'dates', '{"moment":"2026-12-26T10:20:30"' + REST, text));
    CheckEqual(text, '2026-12-26T10:20:30' + EXPECTED);
    Check(CallTool(server, 'dates', '{"moment":46382.5' + REST, text));
    CheckEqual(text, '2026-12-26T12:00:00' + EXPECTED);
    CheckRefused(server, 'dates', '{"moment":"tomorrow"' + REST, 'moment (');
    CheckRefused(server, 'dates', '{"moment":true' + REST, 'moment (');
    CheckRefused(server, 'dates', '{"moment":"2026-12-26","day":"2026-12-26",' +
      '"stamp":1,"ratio":"x","small":256,"list":[]}',
      'ratio (expected number), small (expected integer in 0..255)');
    CheckRefused(server, 'dates', '{"moment":"2026-12-26","day":"2026-12-26",' +
      '"stamp":1,"ratio":1,"small":1,"list":5}', 'invalid');
    {$ifndef FPC}
    server.RegisterTool(TSignedTool.Create('signed', 'Return the numbers'));
    Check(CallTool(server, 'signed', '{"tiny":127,"short":32767}', text));
    CheckEqual(text, '127 32767');
    CheckRefused(server, 'signed', '{"tiny":200,"short":-1}',
      'tiny (expected integer in 0..127), short (expected integer in 0..32767)');
    {$endif FPC}
  finally
    server.Free;
  end;
end;

function TOrderTool.ExecuteTyped(const aParams: TOrderParams;
  const aAuthCtx: TMcpAuthContext): variant;
var
  i, n: PtrInt;
begin
  n := 0;
  for i := 0 to high(aParams.Lines) do
    inc(n, aParams.Lines[i].Qty);
  result := _ObjFast(['content', _ArrFast([_ObjFast(['type', 'text', 'text',
    FormatUtf8('% % % % %', [aParams.Customer.Sku, length(aParams.Lines), n,
      length(aParams.Tags), length(aParams.Ratios)])])])]);
end;

procedure TTestMcpCore.NestedArguments;
const
  LINE = '{"type":"object","properties":{"sku":{"type":"string"},' +
    '"qty":{"type":"integer"}},"required":["sku","qty"]}';
  CUSTOMER = '{"customer":{"sku":"c","qty":1},';
  REST = '"tags":["a","b"],"ratios":[1,2.5],"extra":{"any":[1]}}';
var
  server: TMcpServer;
  tool: TOrderTool;
  text: RawUtf8;
begin
  if not RecordHasFields(TypeInfo(TLineParams)) then
    Rtti.RegisterFromText(TypeInfo(TLineParams), 'Sku:RawUtf8 Qty:integer');
  Rtti.RegisterType(TypeInfo(TLineParamsDynArray));
  if not RecordHasFields(TypeInfo(TOrderParams)) then
    Rtti.RegisterFromText(TypeInfo(TOrderParams), 'Customer:TLineParams ' +
      'Lines:TLineParamsDynArray Tags:TRawUtf8DynArray Ratios:TDoubleDynArray ' +
      'Extra:variant');
  CheckEqual(VariantSaveJson(TMcpSchemaGenerator.GenerateSchema(
    TypeInfo(TOrderParams))), '{"type":"object","properties":{"customer":' +
    LINE + ',"lines":{"type":"array","items":' + LINE + '},"tags":{"type":' +
    '"array","items":{"type":"string"}},"ratios":{"type":"array","items":' +
    '{"type":"number"}},"extra":{}},"required":["customer","lines","tags",' +
    '"ratios","extra"]}');
  server := TMcpServer.Create('TestServer', '1.0');
  try
    server.RegisterTool(TOrderTool.Create('order', 'Count the lines'));
    tool := TOrderTool.Create('optional', 'Count the lines');
    tool.MarkOptional(['lines.qty', 'Customer.Qty', 'tags', 'ratios', 'extra']);
    server.RegisterTool(tool);
    server.Start;
    Check(CallTool(server, 'order', CUSTOMER +
      '"lines":[{"sku":"a","qty":2},{"Sku":"b","Qty":"3"}],' + REST, text));
    CheckEqual(text, 'c 2 5 2 2');
    Check(CallTool(server, 'order', CUSTOMER + '"lines":[],' + REST, text));
    CheckEqual(text, 'c 0 0 2 2');
    // the wrong item is named
    CheckRefused(server, 'order', CUSTOMER +
      '"lines":[{"sku":"a","qty":2},{"sku":"b","qty":"x"}],' + REST,
      'lines[1].qty (expected integer)');
    CheckRefused(server, 'order', CUSTOMER +
      '"lines":[{"sku":"a","qty":2},{"sku":"b"}],' + REST,
      'missing arguments: lines[1].qty');
    CheckRefused(server, 'order', CUSTOMER + '"lines":[5],' + REST,
      'lines[0] (expected object)');
    CheckRefused(server, 'order', CUSTOMER + '"lines":{"sku":"a","qty":2},' +
      REST, 'lines (expected array)');
    CheckRefused(server, 'order', CUSTOMER + '"lines":null,' + REST,
      'lines (expected array)');
    CheckRefused(server, 'order', '{"customer":[],"lines":[],' + REST,
      'customer (expected object)');
    CheckRefused(server, 'order', '{"customer":{},"lines":[],' + REST,
      'missing arguments: customer.sku, customer.qty');
    CheckRefused(server, 'order', CUSTOMER +
      '"lines":[],"tags":[],"ratios":[1,"x"],"extra":1}',
      'ratios[1] (expected number)');
    // optional nested fields
    Check(CallTool(server, 'optional',
      '{"customer":{"sku":"c"},"lines":[{"sku":"a"}]}', text));
    CheckEqual(text, 'c 1 0 0 0');
    CheckRefused(server, 'optional',
      '{"customer":{"sku":"c"},"lines":[{"qty":1}]}',
      'missing arguments: lines[0].sku');
    CheckEqual(VariantSaveJson(TMcpSchemaGenerator.ArgumentsError(
      TypeInfo(TOrderParams), _JsonFast(CUSTOMER + '"lines":[],' + REST))), '""');
  finally
    server.Free;
  end;
end;

{$ifndef FPC}

function TColorTool.ExecuteTyped(const aParams: TColorParams;
  const aAuthCtx: TMcpAuthContext): variant;
begin
  result := _ObjFast(['content', _ArrFast([_ObjFast(['type', 'text', 'text',
    FormatUtf8('% %', [ord(aParams.Color), byte(aParams.Colors)])])])]);
end;

procedure TTestMcpCore.EnumArguments;
const
  NAMES = '["colRed","colGreen","colBlue"]';
  RED = '{"color":"colRed","colors":';
var
  server: TMcpServer;
  tool: TColorTool;
  text: RawUtf8;
begin
  CheckEqual(VariantSaveJson(TMcpSchemaGenerator.GenerateSchema(
    TypeInfo(TColorParams))), '{"type":"object","properties":{"color":' +
    '{"type":"string","enum":' + NAMES + '},"colors":{"type":"array",' +
    '"items":{"type":"string","enum":' + NAMES + '}},"groups":{"type":' +
    '"array","items":{"type":"array","items":{"type":"string","enum":' +
    NAMES + '}}},"last":{"type":"array","items":{"type":"string","enum":' +
    '["colGreen","colBlue"]}},"pair":{"type":"array","items":{"type":' +
    '"integer"},"minItems":2,"maxItems":2}},' +
    '"required":["color","colors","groups","last","pair"]}');
  server := TMcpServer.Create('TestServer', '1.0');
  try
    tool := TColorTool.Create('color', 'Return the values');
    tool.MarkOptional(['groups', 'last', 'pair']);
    server.RegisterTool(tool);
    server.Start;
    Check(CallTool(server, 'color',
      '{"color":"colBlue","colors":["colRed","colBlue"]}', text));
    CheckEqual(text, '2 5');
    Check(CallTool(server, 'color', '{"color":1,"colors":[]}', text));
    CheckEqual(text, '1 0');
    CheckRefused(server, 'color', '{"color":"pink","colors":[]}',
      'color (expected one of colRed, colGreen, colBlue)');
    CheckRefused(server, 'color', '{"color":3,"colors":[]}', 'color (');
    CheckRefused(server, 'color', '{"color":"colRed","colors":["pink"]}',
      'colors[0] (expected one of colRed');
    CheckRefused(server, 'color', RED + '"colRed,pink"}',
      'colors (expected array)');
    CheckRefused(server, 'color', RED + '[],"groups":[["colRed"],["pink"]]}',
      'groups[1][0] (expected one of');
    CheckRefused(server, 'color', RED + '[],"last":["colRed"]}',
      'last[0] (expected one of colGreen, colBlue)');
    CheckRefused(server, 'color', RED + '[],"pair":[1]}',
      'pair (expected array of 2 items)');
    CheckRefused(server, 'color', RED + '[],"pair":[1,"x"]}',
      'pair[1] (expected integer)');
    Check(CallTool(server, 'color', RED + '["colGreen"],"groups":[["colRed"]],' +
      '"last":["colBlue"],"pair":[1,2]}', text));
    CheckEqual(text, '0 2');
  finally
    server.Free;
  end;
end;

{$endif FPC}

procedure TTestMcpCore.ProtocolVersions;
var
  server: TMcpServer;
  i: PtrInt;

  procedure Test(const aParams, aExpected: RawUtf8);
  var
    res: variant;
    version: RawUtf8;
  begin
    res := _Safe(_JsonFast(server.ExecuteRequest('{"jsonrpc":"2.0","id":1,' +
      '"method":"initialize","params":' + aParams + '}')))^.
        GetValueOrNull('result');
    Check(_Safe(res)^.GetAsRawUtf8('protocolVersion', version), 'version');
    CheckEqual(version, aExpected, aParams);
  end;

begin
  server := TMcpServer.Create('TestServer', '1.0');
  try
    server.Start;
    // a supported version is returned as such
    for i := 0 to high(MCP_PROTOCOL_VERSIONS) do
      Test(FormatUtf8('{"protocolVersion":"%"}', [MCP_PROTOCOL_VERSIONS[i]]),
        MCP_PROTOCOL_VERSIONS[i]);
    // or the latest one is proposed
    Test('{"protocolVersion":"2026-07-28"}', '2025-11-25');
    Test('{"protocolVersion":"1.0"}', '2025-11-25');
    Test('{"protocolVersion":5}', '2025-11-25');
    Test('{}', '2025-11-25');
  finally
    server.Free;
  end;
end;

procedure TTestMcpCore.ToolExceptions;
var
  server: TMcpServer;
begin
  EnsureCalcParamsRtti;
  server := TMcpServer.Create('TestServer', '1.0');
  try
    server.RegisterTool(TFailingTool.Create('fail', 'Always fail'));
    server.RegisterResource(TFailingResource.Create('fail://', 'f', '', ''));
    server.Start;
    CheckRefused(server, 'fail', '{"a":5,"b":3,"enabled":true,"name":"x"}',
      'it "failed"');
    CheckErrorResponse(server.ExecuteRequest('{"jsonrpc":"2.0","id":1,' +
      '"method":"resources/read","params":{"uri":"fail://"}}'),
      JSONRPC_INTERNAL_ERROR, 'unreadable');
    CheckEqual(server.ExecuteRequest('{"jsonrpc":"2.0",' +
      '"method":"resources/read","params":{"uri":"fail://"}}'), '');
  finally
    server.Free;
  end;
end;

procedure TTestMcpCore.NotificationsNoResponse;
var
  server: TMcpServer;
  response: RawUtf8;
begin
  server := TMcpServer.Create('TestServer', '1.0');
  try
    server.Start;
    response := server.ExecuteRequest('{"jsonrpc":"2.0","method":"ping","params":{}}');
    Check(TrimU(response) = '');
  finally
    server.Free;
  end;
end;

procedure TTestMcpCore.RequestIds;
var
  server: TMcpServer;

  function Ping(const aId: RawUtf8): RawUtf8;
  begin
    result := server.ExecuteRequest('{"jsonrpc":"2.0","id":' + aId +
      ',"method":"ping"}');
  end;

begin
  server := TMcpServer.Create('TestServer', '1.0');
  try
    server.Start;
    CheckEqual(Ping('""'), '{"jsonrpc":"2.0","id":"","result":{}}');
    CheckEqual(Ping('0'), '{"jsonrpc":"2.0","id":0,"result":{}}');
    CheckEqual(Ping('"a"'), '{"jsonrpc":"2.0","id":"a","result":{}}');
    CheckEqual(Ping('-9007199254740993'),
      '{"jsonrpc":"2.0","id":-9007199254740993,"result":{}}');
    CheckErrorResponse(Ping('null'), JSONRPC_INVALID_REQUEST, '');
    CheckErrorResponse(Ping('true'), JSONRPC_INVALID_REQUEST, '');
    CheckErrorResponse(Ping('1.5'), JSONRPC_INVALID_REQUEST, '');
    CheckErrorResponse(Ping('{}'), JSONRPC_INVALID_REQUEST, '');
    CheckErrorResponse(Ping('[1]'), JSONRPC_INVALID_REQUEST, '');
  finally
    server.Free;
  end;
end;

procedure TTestMcpCore.TrailingContent;
const
  PING = '{"jsonrpc":"2.0","id":1,"method":"ping"}';
  PONG = '{"jsonrpc":"2.0","id":1,"result":{}}';
var
  server: TMcpServer;
begin
  server := TMcpServer.Create('TestServer', '1.0');
  try
    server.Start;
    CheckEqual(server.ExecuteRequest(PING), PONG);
    CheckEqual(server.ExecuteRequest(' '#13#10 + PING + #13#10#9' '), PONG);
    CheckErrorResponse(server.ExecuteRequest(PING + 'x'), JSONRPC_PARSE_ERROR, '');
    CheckErrorResponse(server.ExecuteRequest(PING + PING), JSONRPC_PARSE_ERROR, '');
    CheckErrorResponse(server.ExecuteRequest(PING + '}'), JSONRPC_PARSE_ERROR, '');
    CheckErrorResponse(server.ExecuteRequest(PING + #0'x'), JSONRPC_PARSE_ERROR, '');
    CheckErrorResponse(server.ExecuteRequest(''), JSONRPC_PARSE_ERROR, '');
    CheckErrorResponse(server.ExecuteRequest('42'), JSONRPC_INVALID_REQUEST, '');
    CheckErrorResponse(server.ExecuteRequest('[' + PING + ']'),
      JSONRPC_INVALID_REQUEST, '');
  finally
    server.Free;
  end;
end;

procedure TTestMcpCore.SessionIsNotAuthentication;
var
  server: TMcpServer;
begin
  EnsureCalcParamsRtti;
  server := TMcpServer.Create('TestServer', '1.0');
  try
    server.RegisterTool(TAuthTool.Create('auth', 'Return the context'));
    server.Start;
    Check(PosEx('auth=false user=[] session=[abc]', server.ExecuteRequest(
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"auth",' +
      '"arguments":{"a":1,"b":2,"enabled":true,"name":"x"}}}', 'abc')) > 0);
  finally
    server.Free;
  end;
end;

end.
