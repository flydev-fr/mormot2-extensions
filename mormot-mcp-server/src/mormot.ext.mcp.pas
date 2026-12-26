/// Model Context Protocol (MCP) Server Implementation for mORMot v2
// - this unit is part of the mormot-mcp-server project
// - licensed under MPL/GPL/LGPL three license
unit mormot.ext.mcp;

{
  *****************************************************************************

    - Core Types and Authentication Context
    - IInvokable Interfaces for Tools and Resources
    - RTTI-based Schema Generation
    - JSON-RPC 2.0 Protocol Processor
    - Generic Tool and Resource Base Classes
    - Main MCP Server with Tool/Resource Registry

  *****************************************************************************
}

interface

{$I mormot.defines.inc}

uses
  mormot.core.base,
  mormot.core.os,
  mormot.core.unicode,
  mormot.core.text,
  mormot.core.rtti,
  mormot.core.buffers,
  mormot.core.data,
  mormot.core.variants,
  mormot.core.json,
  mormot.core.collections,
  mormot.core.threads,
  mormot.core.interfaces;


{ ************ Core Types and Authentication Context }

const
  /// MCP Protocol Version
  MCP_PROTOCOL_VERSION = '2024-11-05';

  /// MCP Protocol Version (2025-03-26 - Streamable HTTP)
  MCP_PROTOCOL_VERSION_20250326 = '2025-03-26';

  /// JSON-RPC 2.0 Error Codes
  JSONRPC_PARSE_ERROR = -32700;
  JSONRPC_INVALID_REQUEST = -32600;
  JSONRPC_METHOD_NOT_FOUND = -32601;
  JSONRPC_INVALID_PARAMS = -32602;
  JSONRPC_INTERNAL_ERROR = -32603;
  /// MCP error code of resources/read for an unknown URI
  MCP_RESOURCE_NOT_FOUND = -32002;

type
  /// Authentication context passed to tool/resource execution
  // - provides user identity and authorization information
  TMcpAuthContext = packed record
    /// whether the request has been authenticated
    // - always false by now, since no transport checks any credentials: having
    //   a session does not prove who the client is
    IsAuthenticated: boolean;
    /// the session of the client, as assigned by the transport
    // - do not use it as an authorization
    SessionID: RawUtf8;
    /// unique user identifier - only set if IsAuthenticated is true
    UserID: RawUtf8;
    /// user display name
    UserName: RawUtf8;
    /// assigned roles for authorization
    Roles: TRawUtf8DynArray;
  end;

  /// MCP-specific error information
  TMcpError = packed record
    /// JSON-RPC error code
    Code: integer;
    /// human-readable error message
    Message: RawUtf8;
    /// optional additional error data
    Data: variant;
  end;

  /// MCP-specific exception class
  EMcpException = class(ESynException)
  protected
    fErrorCode: integer;
  public
    /// raise a protocol error with its own JSON-RPC error code
    constructor CreateCode(aErrorCode: integer; const aFormat: RawUtf8;
      const aArgs: array of const);
    /// the JSON-RPC error code to return, or 0 for JSONRPC_INTERNAL_ERROR
    property ErrorCode: integer read fErrorCode;
  end;


{ ************ IInvokable Interfaces for Tools and Resources }

type
  /// MCP Tool interface - represents an executable operation
  IMcpTool = interface(IInvokable)
    ['{8F3C5A1D-9E2B-4F7C-A6D8-3B9E4C5F6A7D}']
    /// return the unique tool name
    function GetName: RawUtf8;
    /// return the human-readable description
    function GetDescription: RawUtf8;
    /// return the JSON schema for input parameters as TDocVariant
    function GetInputSchema: variant;
    /// execute the tool with given arguments and auth context
    // - Args is a TDocVariantData containing the input parameters
    // - returns a TDocVariantData with 'content' array field
    function Execute(const Args: variant; const AuthCtx: TMcpAuthContext): variant;
  end;

  /// MCP Resource interface - represents readable data
  IMcpResource = interface(IInvokable)
    ['{7E4D3B2C-8A1F-4E9D-B5C6-2A8E3D4F5B6C}']
    /// return the unique resource URI
    function GetUri: RawUtf8;
    /// return the human-readable name
    function GetName: RawUtf8;
    /// return the resource description
    function GetDescription: RawUtf8;
    /// return the MIME type of the resource content
    function GetMimeType: RawUtf8;
    /// read and return the resource content
    function Read: RawUtf8;
  end;


{ ************ RTTI-based Schema Generation }

type
  /// Generate JSON schema from Object RTTI
  // - generates basic schema with type, properties, and required fields
  TMcpSchemaGenerator = class
  public
    /// Returns a TDocVariantData with schema structure
    // - all fields are required, unless their name is listed in aOptional
    class function GenerateSchema(aTypeInfo: PRttiInfo;
      const aOptional: TRawUtf8DynArray = nil): variant;
    /// check some tool arguments against the schema of a record
    // - returns '' if they are valid, or a text naming the wrong fields
    // - needed because RecordLoadJson() would silently load {"a":"x"} as a=0
    // - integers, numbers, booleans and dates are checked, also when supplied
    //   as text ("5" is accepted): RecordLoadJson() decides about other types
    class function ArgumentsError(aTypeInfo: PRttiInfo; const aArgs: variant;
      const aOptional: TRawUtf8DynArray = nil): RawUtf8;
  end;


{ ************ JSON-RPC 2.0 Protocol Processor }

type
  /// Stateless JSON-RPC 2.0 request/response processor for MCP
  // - handles all MCP protocol methods
  TMcpJsonRpcProcessor = class
  private
    fServerName: RawUtf8;
    fServerVersion: RawUtf8;
    fProtocolVersion: RawUtf8;
    function CreateResponse(const aRequestId: variant): variant;
    function CreateErrorResponse(const aRequestId: variant; 
      aErrorCode: integer; const aErrorMsg: RawUtf8): variant;
  public
    /// initialize with server information
    constructor Create(const aServerName, aServerVersion: RawUtf8);
    /// parse JSON-RPC request and return method name and params
    // - raises exception on parse error
    function ParseRequest(const aJson: RawUtf8; 
      out aMethod: RawUtf8; out aParams: variant; out aRequestId: variant): boolean;
    /// create a successful JSON-RPC response
    function CreateSuccessResponse(const aRequestId, aResult: variant): RawUtf8;
    /// create an error JSON-RPC response
    function CreateError(const aRequestId: variant; aErrorCode: integer; 
      const aErrorMsg: RawUtf8): RawUtf8;
    /// handle 'initialize' method
    function HandleInitialize(const aParams: variant): variant;
    /// handle 'ping' method
    function HandlePing: variant;
    /// the server name exposed in initialize response
    property ServerName: RawUtf8 read fServerName write fServerName;
    /// the server version exposed in initialize response
    property ServerVersion: RawUtf8 read fServerVersion write fServerVersion;
  end;


{ ************ Generic Tool Base Class }

type
  /// Generic base class for strongly-typed MCP tools
  // - T is the input parameters record type
  // - automatically generates JSON schema from T's RTTI
  // - arguments which do not match this schema are refused: ExecuteTyped() is
  //   not called, and the client receives a result with isError: true
  TMcpToolBase<T: record> = class(TInterfacedObject, IMcpTool)
  protected
    fName: RawUtf8;
    fDescription: RawUtf8;
    fOptional: TRawUtf8DynArray;
    /// override this to implement tool logic
    // - any exception is returned to the client as a result with isError: true
    function ExecuteTyped(const aParams: T; const aAuthCtx: TMcpAuthContext): variant; virtual; abstract;
  public
    /// initialize with tool name and description
    constructor Create(const aName, aDescription: RawUtf8); virtual;
    /// declare some fields of T which the client may omit
    // - all fields are required by default; an omitted one is 0, false or ''
    procedure MarkOptional(const aNames: array of RawUtf8);
    /// IMcpTool implementation
    function GetName: RawUtf8;
    function GetDescription: RawUtf8;
    function GetInputSchema: variant;
    function Execute(const aArgs: variant; const aAuthCtx: TMcpAuthContext): variant;
  end;


{ ************ Resource Base Class }

type
  /// Abstract base class for MCP resources
  TMcpResourceBase = class(TInterfacedObject, IMcpResource)
  protected
    fUri: RawUtf8;
    fName: RawUtf8;
    fDescription: RawUtf8;
    fMimeType: RawUtf8;
    /// override this to provide resource content
    function GetContent: RawUtf8; virtual; abstract;
  public
    /// initialize with resource metadata
    constructor Create(const aUri, aName, aDescription, aMimeType: RawUtf8); virtual;
    /// IMcpResource implementation
    function GetUri: RawUtf8;
    function GetName: RawUtf8;
    function GetDescription: RawUtf8;
    function GetMimeType: RawUtf8;
    function Read: RawUtf8;
  end;


{ ************ Main MCP Server with Registry }

type
  /// Main MCP server with tool/resource registry
  // - thread-safe registration and execution
  // - processes JSON-RPC requests
  TMcpServer = class(TSynPersistent)
  private
    fTools: IKeyValue<RawUtf8, IMcpTool>; // name -> IMcpTool
    fResources: IKeyValue<RawUtf8, IMcpResource>; // uri -> IMcpResource
    fProcessor: TMcpJsonRpcProcessor;
    fActive: boolean;
    fSafe: TLightLock;
    function ExecuteToolCall(const aParams: variant; const aAuthCtx: TMcpAuthContext): variant;
    function ExecuteResourceRead(const aParams: variant): variant;
    function ListTools: variant;
    function ListResources: variant;
  public
    /// initialize the MCP server
    constructor Create(const aServerName: RawUtf8 = 'M-MCP-Server';
      const aServerVersion: RawUtf8 = '1.0.0'); reintroduce;
    /// finalize and release resources
    destructor Destroy; override;
    /// register a tool implementation
    // - thread-safe, can be called before or after Start
    procedure RegisterTool(const aTool: IMcpTool);
    /// register a resource implementation
    // - thread-safe
    procedure RegisterResource(const aResource: IMcpResource);
    /// unregister a tool by name
    function UnregisterTool(const aName: RawUtf8): boolean;
    /// unregister a resource by URI
    function UnregisterResource(const aUri: RawUtf8): boolean;
    /// start the server (activates tool/resource access)
    procedure Start;
    /// stop the server
    procedure Stop;
    /// process a JSON-RPC request and return JSON response
    // - aSessionId can be used for session-specific operations
    function ExecuteRequest(const aRequestJson: RawUtf8; 
      const aSessionId: RawUtf8 = ''): RawUtf8;
    /// check if server is active
    function IsActive: boolean;
  end;


{ ************ Response Builder Helper }

type
  /// Helper to build MCP tool responses with content array
  TMcpResponseBuilder = class
  private
    fContent: TDocVariantData;
  public
    /// initialize builder
    constructor Create;
    /// add text content block
    function AddText(const aText: RawUtf8): TMcpResponseBuilder;
    /// add base64-encoded file content
    function AddFile(const aFilePath: RawUtf8; const aFileName: RawUtf8 = ''): TMcpResponseBuilder;
    /// build final response as variant
    function Build: variant;
  end;


/// compute a tools/call result reporting a failure to the model
function McpToolError(const aText: RawUtf8): variant;

/// parse some JSON object or array received from a client
// - returns false if there is anything else after the JSON value
function McpInitJson(var aDoc: TDocVariantData; const aJson: RawUtf8): boolean;

/// the JSON-RPC error code of some content which is not a request
// - JSONRPC_PARSE_ERROR for invalid JSON, or JSONRPC_INVALID_REQUEST
function McpJsonErrorCode(const aJson: RawUtf8): integer;


implementation

uses
  sysutils,
  variants,
  mormot.core.datetime;


{ ************ Core Types and Authentication Context }

constructor EMcpException.CreateCode(aErrorCode: integer;
  const aFormat: RawUtf8; const aArgs: array of const);
begin
  CreateUtf8(aFormat, aArgs);
  fErrorCode := aErrorCode;
end;

function McpInitJson(var aDoc: TDocVariantData; const aJson: RawUtf8): boolean;
var
  tmp: TSynTempBuffer;
  next: AnsiChar;
begin
  aDoc.Init(JSON_FAST);
  result := false;
  if PosExChar(#0, aJson) <> 0 then
    exit; // the parser would stop there
  tmp.Init(aJson); // private copy, since InitJsonInPlace() modifies its input
  try
    next := #0;
    result := (aDoc.InitJsonInPlace(tmp.buf, JSON_FAST, @next) <> nil) and
              (next = #0);
  finally
    tmp.Done;
  end;
  if not result then
    aDoc.Clear;
end;

function McpJsonErrorCode(const aJson: RawUtf8): integer;
begin
  if IsValidJson(TrimU(aJson), {strict=}true) then
    result := JSONRPC_INVALID_REQUEST
  else
    result := JSONRPC_PARSE_ERROR;
end;

function McpToolError(const aText: RawUtf8): variant;
begin
  VarClear(result{%H-});
  result := _ObjFast([
    'content', _ArrFast([_ObjFast(['type', 'text', 'text', aText])]),
    'isError', true]);
end;


{ ************ TMcpSchemaGenerator Implementation }

// returns '' if aValue can be loaded as aRtti, or the expected type
function ArgumentExpected(aRtti: TRttiCustom; const aValue: variant): RawUtf8;
var
  text: RawUtf8;
  wasString: boolean;
  i64: Int64;
  dbl: double;
begin
  result := '';
  if aRtti = nil then
    exit;
  case aRtti.Parser of
    ptBoolean:
      result := 'boolean';
    ptByte, ptCardinal, ptInt64, ptInteger, ptQWord, ptWord, ptOrm,
    ptUnixTime, ptUnixMSTime:
      result := 'integer';
    ptCurrency, ptDouble, ptExtended, ptSingle:
      result := 'number';
    ptDateTime, ptDateTimeMS:
      result := 'ISO 8601 date';
  else
    exit; // RecordLoadJson() will decide
  end;
  if VarIsEmptyOrNull(aValue) or
     (VarIsType(aValue, varBoolean) and
      (aRtti.Parser <> ptBoolean)) then
    exit;
  VariantToUtf8(aValue, text, wasString);
  case aRtti.Parser of
    ptBoolean:
      if VarIsType(aValue, varBoolean) or
         (text = 'true') or
         (text = 'false') then
        result := '';
    ptCurrency, ptDouble, ptExtended, ptSingle:
      if ToDouble(text, dbl) then
        result := '';
    ptDateTime, ptDateTimeMS:
      if (text = '') or // how mORMot writes a 0 date
         ToDouble(text, dbl) or
         (Iso8601ToDateTime(text) <> 0) then
        result := '';
    ptUnixTime, ptUnixMSTime:
      if ToInt64(text, i64) or
         (Iso8601ToDateTime(text) <> 0) then
        result := '';
    ptQWord:
      if VarIsType(aValue, varWord64) or
         (ToInt64(text, i64) and
          (i64 >= 0)) then
        result := '';
  else
    if ToInt64(text, i64) then
    begin
      result := '';
      if aRtti.Kind = rkInteger then // do not truncate the value
        case aRtti.Cache.RttiOrd of
          roSByte: // mORMot reads those as unsigned: -1 would become 0
            if (i64 < 0) or
               (i64 > high(ShortInt)) then
              result := 'integer in 0..127';
          roSWord:
            if (i64 < 0) or
               (i64 > high(SmallInt)) then
              result := 'integer in 0..32767';
          roUByte:
            if (i64 < 0) or
               (i64 > 255) then
              result := 'integer in 0..255';
          roUWord:
            if (i64 < 0) or
               (i64 > 65535) then
              result := 'integer in 0..65535';
          roSLong:
            if (i64 < low(integer)) or
               (i64 > high(integer)) then
              result := '32-bit integer';
          roULong:
            if (i64 < 0) or
               (i64 > high(cardinal)) then
              result := 'unsigned 32-bit integer';
        end;
    end;
  end;
end;

class function TMcpSchemaGenerator.ArgumentsError(aTypeInfo: PRttiInfo;
  const aArgs: variant; const aOptional: TRawUtf8DynArray): RawUtf8;
var
  rc: TRttiCustom;
  doc: PDocVariantData;
  prop: PRttiCustomProp;
  name, expected, missing: RawUtf8;
  i, j: PtrInt;
begin
  result := '';
  doc := nil;
  if not VarIsEmptyOrNull(aArgs) then
    if not _Safe(aArgs, doc) or
       doc^.IsArray then
    begin
      result := 'arguments should be a JSON object';
      exit;
    end;
  rc := Rtti.RegisterType(aTypeInfo);
  if rc = nil then
    exit;
  missing := '';
  for i := 0 to rc.Props.Count - 1 do
  begin
    prop := @rc.Props.List[i];
    if prop^.Name = '' then
      continue;
    name := LowerCaseU(prop^.Name);
    expected := '?';
    if doc <> nil then
      // check all matches, as RecordLoadJson() is case-insensitive
      for j := 0 to doc^.Count - 1 do
        if IdemPropNameU(doc^.Names[j], prop^.Name) then
        begin
          expected := ArgumentExpected(prop^.Value, doc^.Values[j]);
          if expected <> '' then
          begin
            Append(result, [', ', name, ' (expected ', expected, ')']);
            break;
          end;
        end;
    if (expected = '?') and
       (FindPropName(aOptional, name) < 0) then
      Append(missing, [', ', name]);
  end;
  if result <> '' then
    result := 'invalid arguments: ' + copy(result, 3, maxInt);
  if missing <> '' then
  begin
    if result <> '' then
      Append(result, '; ');
    Append(result, ['missing arguments: ', copy(missing, 3, maxInt)]);
  end;
end;

class function TMcpSchemaGenerator.GenerateSchema(aTypeInfo: PRttiInfo;
  const aOptional: TRawUtf8DynArray): variant;
var
  rc: TRttiCustom;
  prop: PRttiCustomProp;
  props, schema: TDocVariantData;
  required: TDocVariantData;
  i: PtrInt;
  propSchema: TDocVariantData;
  jsonType: RawUtf8;

  function JsonTypeFromRtti(const aRtti: TRttiCustom): RawUtf8;
  begin
    if aRtti = nil then
    begin
      result := 'string';
      exit;
    end;
    case aRtti.Parser of
      ptBoolean:
        result := 'boolean';
      ptByte, ptCardinal, ptInt64, ptInteger, ptQWord, ptWord, ptOrm,
      ptUnixTime, ptUnixMSTime:
        result := 'integer';
      ptCurrency, ptDouble, ptExtended, ptSingle:
        result := 'number';
      ptDateTime, ptDateTimeMS, // as ISO 8601 text
      ptRawByteString, ptRawJson, ptRawUtf8, ptString, ptSynUnicode,
      ptUnicodeString, ptWideString, ptWinAnsi, ptGuid, ptHash128, ptHash256,
      ptHash512, ptTimeLog, ptPUtf8Char, ptEnumeration:
        result := 'string';
      ptSet, ptArray, ptDynArray:
        result := 'array';
      ptRecord, ptClass, ptInterface:
        result := 'object';
      ptVariant, ptCustom:
        result := 'object';
    else
      result := 'string';
    end;
  end;
begin
  // Initialize schema structure
  schema.InitObject(['type', 'object'], JSON_FAST);
  props.InitObject([], JSON_FAST);
  required.InitArray([], JSON_FAST);

  // Get RTTI context for the supplied type
  if aTypeInfo = nil then
  begin
    result := variant(schema);
    exit;
  end;
  rc := Rtti.RegisterType(aTypeInfo);
  if rc = nil then
  begin
    result := variant(schema);
    exit;
  end;

  // Iterate through properties
  for i := 0 to rc.Props.Count - 1 do
  begin
    prop := @rc.Props.List[i];
    if prop.Name = '' then
      continue;

    // Initialize property schema
    propSchema.InitObject([], JSON_FAST);

    // Determine JSON type from RTTI
    jsonType := JsonTypeFromRtti(prop.Value);

    propSchema.AddValue('type', jsonType);
    if (prop.Value <> nil) and
       (prop.Value.Parser in [ptDateTime, ptDateTimeMS]) then
      if prop.Value.Info = TypeInfo(TDate) then
        propSchema.AddValue('format', 'date')
      else
        // no 'date-time' format: it requires a time zone, which TDateTime
        // does not store
        propSchema.AddValue('description',
          'ISO 8601 date and time, without time zone, e.g. 2026-01-31T14:30:00');

    // Add to properties
    props.AddValue(LowerCaseU(prop.Name), variant(propSchema));
    propSchema.Clear; // InitObject() does not release the previous values

    // All properties are required, unless specified otherwise
    if FindPropName(aOptional, prop.Name) < 0 then
      required.AddItem(LowerCaseU(prop.Name));
  end;

  schema.AddValue('properties', variant(props));
  if required.Count > 0 then
    schema.AddValue('required', variant(required));

  result := variant(schema);
end;


{ ************ TMcpJsonRpcProcessor Implementation }

constructor TMcpJsonRpcProcessor.Create(const aServerName, aServerVersion: RawUtf8);
begin
  inherited Create;
  fServerName := aServerName;
  fServerVersion := aServerVersion;
  fProtocolVersion := MCP_PROTOCOL_VERSION;
end;

function TMcpJsonRpcProcessor.CreateResponse(const aRequestId: variant): variant;
var
  doc: TDocVariantData;
begin
  doc.InitObject(['jsonrpc', '2.0'], JSON_FAST);
  doc.AddValue('id', aRequestId);
  result := variant(doc);
end;

function TMcpJsonRpcProcessor.CreateErrorResponse(const aRequestId: variant;
  aErrorCode: integer; const aErrorMsg: RawUtf8): variant;
var
  doc, errorObj: TDocVariantData;
begin
  doc.InitObject(['jsonrpc', '2.0'], JSON_FAST);
  doc.AddValue('id', aRequestId);
  
  errorObj.InitObject(['code', aErrorCode, 'message', aErrorMsg], JSON_FAST);
  doc.AddValue('error', variant(errorObj));
  
  result := variant(doc);
end;

function TMcpJsonRpcProcessor.ParseRequest(const aJson: RawUtf8;
  out aMethod: RawUtf8; out aParams: variant; out aRequestId: variant): boolean;
var
  doc: PDocVariantData;
  request: variant;
  i: PtrInt;
begin
  result := false;
  aMethod := '';
  aParams := Null;
  aRequestId := Null;

  // Parse JSON
  if not McpInitJson(TDocVariantData(request), aJson) then
    exit;
  doc := _Safe(request);
  if not doc.IsObject then
    exit;

  // Extract method
  if not doc.GetAsRawUtf8('method', aMethod) then
    exit;

  // Extract params (optional)
  aParams := doc.GetValueOrNull('params');

  // Extract id: only notifications have none, and '' is a valid id
  i := doc.GetValueIndex('id');
  if i >= 0 then
  begin
    if not (VarIsOrdinal(doc.Values[i]) or
            VarIsStr(doc.Values[i])) or
       VarIsType(doc.Values[i], varBoolean) then
      exit; // the specification requires a string or an integer
    aRequestId := doc.Values[i];
  end;

  result := true;
end;

function TMcpJsonRpcProcessor.CreateSuccessResponse(const aRequestId, aResult: variant): RawUtf8;
var
  response: variant;
  doc: PDocVariantData;
begin
  response := CreateResponse(aRequestId);
  _ObjAddProp('result', aResult, response);
  result := ToUtf8(response);
end;

function TMcpJsonRpcProcessor.CreateError(const aRequestId: variant;
  aErrorCode: integer; const aErrorMsg: RawUtf8): RawUtf8;
var
  response: variant;
begin
  response := CreateErrorResponse(aRequestId, aErrorCode, aErrorMsg);
  result := ToUtf8(response);
end;

function TMcpJsonRpcProcessor.HandleInitialize(const aParams: variant): variant;
var
  result_doc, capabilities, serverInfo: TDocVariantData;
begin
  result_doc.InitObject(['protocolVersion', fProtocolVersion], JSON_FAST);
  
  // Add capabilities
  capabilities.InitObject([], JSON_FAST);
  capabilities.AddValue('tools', _ObjFast([]));
  capabilities.AddValue('resources', _ObjFast([]));
  result_doc.AddValue('capabilities', variant(capabilities));
  
  // Add server info
  serverInfo.InitObject(['name', fServerName, 'version', fServerVersion], JSON_FAST);
  result_doc.AddValue('serverInfo', variant(serverInfo));
  
  result := variant(result_doc);
end;

function TMcpJsonRpcProcessor.HandlePing: variant;
begin
  result := _Obj([]);
end;


{ ************ TMcpToolBase<T> Implementation }

constructor TMcpToolBase<T>.Create(const aName, aDescription: RawUtf8);
begin
  inherited Create;
  fName := aName;
  fDescription := aDescription;
end;

function TMcpToolBase<T>.GetName: RawUtf8;
begin
  result := fName;
end;

function TMcpToolBase<T>.GetDescription: RawUtf8;
begin
  result := fDescription;
end;

function TMcpToolBase<T>.GetInputSchema: variant;
var
  typeInfo: PRttiInfo;
begin
  typeInfo := System.TypeInfo(T);
  result := TMcpSchemaGenerator.GenerateSchema(typeInfo, fOptional);
end;

procedure TMcpToolBase<T>.MarkOptional(const aNames: array of RawUtf8);
var
  i: PtrInt;
begin
  for i := 0 to high(aNames) do
    AddRawUtf8(fOptional, aNames[i]);
end;

function TMcpToolBase<T>.Execute(const aArgs: variant; 
  const aAuthCtx: TMcpAuthContext): variant;
var
  params: T;
  doc: PDocVariantData;
  json, err: RawUtf8;
  typeInfo: PRttiInfo;
begin
  // Never run the tool with values which the client did not send
  typeInfo := System.TypeInfo(T);
  err := TMcpSchemaGenerator.ArgumentsError(typeInfo, aArgs, fOptional);
  if err <> '' then
  begin
    result := McpToolError(err);
    exit;
  end;

  // Deserialize arguments into typed record
  FillCharFast(params, SizeOf(params), 0); // only managed fields are initialized
  if _Safe(aArgs, doc) then
    json := doc^.ToJson
  else
    json := '{}';
  if not RecordLoadJson(params, json, typeInfo) then
  begin
    result := McpToolError('invalid arguments: they do not match the input schema');
    exit;
  end;

  // Execute typed implementation
  result := ExecuteTyped(params, aAuthCtx);
end;


{ ************ TMcpResourceBase Implementation }

constructor TMcpResourceBase.Create(const aUri, aName, aDescription, aMimeType: RawUtf8);
begin
  inherited Create;
  fUri := aUri;
  fName := aName;
  fDescription := aDescription;
  fMimeType := aMimeType;
end;

function TMcpResourceBase.GetUri: RawUtf8;
begin
  result := fUri;
end;

function TMcpResourceBase.GetName: RawUtf8;
begin
  result := fName;
end;

function TMcpResourceBase.GetDescription: RawUtf8;
begin
  result := fDescription;
end;

function TMcpResourceBase.GetMimeType: RawUtf8;
begin
  result := fMimeType;
end;

function TMcpResourceBase.Read: RawUtf8;
begin
  result := GetContent;
end;


{ ************ TMcpServer Implementation }

constructor TMcpServer.Create(const aServerName, aServerVersion: RawUtf8);
begin
  inherited Create;
  fSafe.Init;
  fProcessor := TMcpJsonRpcProcessor.Create(aServerName, aServerVersion);
  fTools := Collections.NewPlainKeyValue<RawUtf8, IMcpTool>;
  fResources := Collections.NewPlainKeyValue<RawUtf8, IMcpResource>;
  fActive := false;
end;

destructor TMcpServer.Destroy;
begin
  Stop;
  fTools := nil;
  fResources := nil;
  fProcessor.Free;
  fSafe.Done;
  inherited;
end;

procedure TMcpServer.RegisterTool(const aTool: IMcpTool);
var
  name: RawUtf8;
begin
  if aTool = nil then
    exit;
  name := aTool.GetName;
  fSafe.Lock;
  try
    fTools.Add(name, aTool);
  finally
    fSafe.UnLock;
  end;
end;

procedure TMcpServer.RegisterResource(const aResource: IMcpResource);
var
  uri: RawUtf8;
begin
  if aResource = nil then
    exit;
  uri := aResource.GetUri;
  fSafe.Lock;
  try
    fResources.Add(uri, aResource);
  finally
    fSafe.UnLock;
  end;
end;

function TMcpServer.UnregisterTool(const aName: RawUtf8): boolean;
begin
  fSafe.Lock;
  try
    result := fTools.Remove(aName);
  finally
    fSafe.UnLock;
  end;
end;

function TMcpServer.UnregisterResource(const aUri: RawUtf8): boolean;
begin
  fSafe.Lock;
  try
    result := fResources.Remove(aUri);
  finally
    fSafe.UnLock;
  end;
end;

procedure TMcpServer.Start;
begin
  fSafe.Lock;
  try
    fActive := true;
  finally
    fSafe.UnLock;
  end;
end;

procedure TMcpServer.Stop;
begin
  fSafe.Lock;
  try
    fActive := false;
  finally
    fSafe.UnLock;
  end;
end;

function TMcpServer.IsActive: boolean;
begin
  result := fActive;
end;

function TMcpServer.ListTools: variant;
var
  doc, toolsList: TDocVariantData;
  toolObj: TDocVariantData;
  pair: TPair<RawUtf8, IMcpTool>;
begin
  doc.InitObject([], JSON_FAST);
  toolsList.InitArray([], JSON_FAST);

  fSafe.Lock;
  try
    for pair in fTools do
    begin
      toolObj.InitObject([
        'name', pair.Key,
        'description', pair.Value.GetDescription,
        'inputSchema', pair.Value.GetInputSchema
      ], JSON_FAST);
      toolsList.AddItem(variant(toolObj));
      toolObj.Clear; // InitObject() does not release the previous values
    end;
  finally
    fSafe.UnLock;
  end;

  doc.AddValue('tools', variant(toolsList));
  result := variant(doc);
end;

function TMcpServer.ListResources: variant;
var
  doc, resourcesList: TDocVariantData;
  resourceObj: TDocVariantData;
  pair: TPair<RawUtf8, IMcpResource>;
begin
  doc.InitObject([], JSON_FAST);
  resourcesList.InitArray([], JSON_FAST);

  fSafe.Lock;
  try
    for pair in fResources do
    begin
      resourceObj.InitObject([
        'uri', pair.Value.GetUri,
        'name', pair.Value.GetName,
        'description', pair.Value.GetDescription,
        'mimeType', pair.Value.GetMimeType
      ], JSON_FAST);
      resourcesList.AddItem(variant(resourceObj));
      resourceObj.Clear;
    end;
  finally
    fSafe.UnLock;
  end;

  doc.AddValue('resources', variant(resourcesList));
  result := variant(doc);
end;

function TMcpServer.ExecuteToolCall(const aParams: variant;
  const aAuthCtx: TMcpAuthContext): variant;
var
  doc: PDocVariantData;
  toolName: RawUtf8;
  args: variant;
  tool: IMcpTool;
begin
  if not _Safe(aParams, doc) or
     not doc.GetAsRawUtf8('name', toolName) then
    raise EMcpException.CreateCode(JSONRPC_INVALID_PARAMS,
      'Missing tool name in tools/call', []);

  args := doc.GetValueOrDefault('arguments',  Null);

  fSafe.Lock;
  try
    if not fTools.TryGetValue(toolName, tool) then
      raise EMcpException.CreateCode(JSONRPC_INVALID_PARAMS,
        'Tool not found: %', [toolName]);
  finally
    fSafe.UnLock;
  end;

  try
    result := tool.Execute(args, aAuthCtx);
  except
    on E: Exception do
      // the call itself was correct: let the model know what happened
      result := McpToolError(StringToUtf8(E.Message));
  end;
end;

function TMcpServer.ExecuteResourceRead(const aParams: variant): variant;
var
  doc: PDocVariantData;
  uri, content: RawUtf8;
  resource: IMcpResource;
  result_doc, contentsList, contentItem: TDocVariantData;
begin
  if not _Safe(aParams, doc) or
     not doc.GetAsRawUtf8('uri', uri) then
    raise EMcpException.CreateCode(JSONRPC_INVALID_PARAMS,
      'Missing uri in resources/read', []);

  fSafe.Lock;
  try
    if not fResources.TryGetValue(uri, resource) then
      raise EMcpException.CreateCode(MCP_RESOURCE_NOT_FOUND,
        'Resource not found: %', [uri]);
  finally
    fSafe.UnLock;
  end;

  content := resource.Read;

  // Build response
  result_doc.InitObject([], JSON_FAST);
  contentsList.InitArray([], JSON_FAST);
  
  contentItem.InitObject([
    'uri', uri,
    'mimeType', resource.GetMimeType,
    'text', content
  ], JSON_FAST);
  
  contentsList.AddItem(variant(contentItem));
  result_doc.AddValue('contents', variant(contentsList));
  
  result := variant(result_doc);
end;

function TMcpServer.ExecuteRequest(const aRequestJson, aSessionId: RawUtf8): RawUtf8;
var
  method: RawUtf8;
  params, requestId, resultData: variant;
  authCtx: TMcpAuthContext;
  isNotification: boolean;
  code: integer;
begin
  requestId := Null;
  isNotification := false;
  if not fActive then
  begin
    result := fProcessor.CreateError(Null, JSONRPC_INTERNAL_ERROR, 'Server not active');
    exit;
  end;

  try
    // Parse request
    if not fProcessor.ParseRequest(aRequestJson, method, params, requestId) then
      if McpJsonErrorCode(aRequestJson) = JSONRPC_INVALID_REQUEST then
        raise EMcpException.CreateCode(JSONRPC_INVALID_REQUEST,
          'Invalid JSON-RPC request', [])
      else
        raise EMcpException.CreateCode(JSONRPC_PARSE_ERROR,
          'Invalid JSON', []);

    isNotification := VarIsEmptyOrNull(requestId);

    // Setup auth context: nothing is authenticated yet
    FillCharFast(authCtx, SizeOf(authCtx), 0);
    authCtx.SessionID := aSessionId;

    // Dispatch to handler
    if method = 'initialize' then
      resultData := fProcessor.HandleInitialize(params)
    else if method = 'ping' then
      resultData := fProcessor.HandlePing
    else if method = 'tools/list' then
      resultData := ListTools
    else if method = 'tools/call' then
      resultData := ExecuteToolCall(params, authCtx)
    else if method = 'resources/list' then
      resultData := ListResources
    else if method = 'resources/read' then
      resultData := ExecuteResourceRead(params)
    else if method = 'notifications/initialized' then
      resultData := Null
    else if isNotification then
      resultData := Null
    else
      raise EMcpException.CreateCode(JSONRPC_METHOD_NOT_FOUND,
        'Method not found: %', [method]);

    // Create success response (unless notification)
    if isNotification then
      result := ''
    else
      result := fProcessor.CreateSuccessResponse(requestId, resultData);

  except
    on E: Exception do // not only ESynException: the client needs an answer
      if isNotification then
        result := ''
      else
      begin
        code := 0;
        if E.InheritsFrom(EMcpException) then
          code := EMcpException(E).ErrorCode;
        if code = 0 then
          code := JSONRPC_INTERNAL_ERROR;
        result := fProcessor.CreateError(requestId, code,
          StringToUtf8(E.Message));
      end;
  end;
end;


{ ************ TMcpResponseBuilder Implementation }

constructor TMcpResponseBuilder.Create;
begin
  inherited Create;
  fContent.InitArray([], JSON_FAST);
end;

function TMcpResponseBuilder.AddText(const aText: RawUtf8): TMcpResponseBuilder;
var
  textItem: TDocVariantData;
begin
  textItem.InitObject(['type', 'text', 'text', aText], JSON_FAST);
  fContent.AddItem(variant(textItem));
  result := self;
end;

function TMcpResponseBuilder.AddFile(const aFilePath, aFileName: RawUtf8): TMcpResponseBuilder;
var
  fileItem: variant;
  content: RawByteString;
  base64: RawUtf8;
  mimeType, fileName: RawUtf8;
begin
  if not FileExists(Utf8ToString(aFilePath)) then
    raise EMcpException.CreateUtf8('File not found: %', [aFilePath]);

  content := StringFromFile(Utf8ToString(aFilePath));
  base64 := BinToBase64(content);
  
  if aFileName = '' then
    fileName := ExtractNameU(aFilePath)
  else
    fileName := aFileName;
    
  mimeType := GetMimeContentType(content, Utf8ToString(aFilePath));

  // EmbeddedResource with a BlobResourceContents, as in the MCP schema - the
  // uri has only the file name, to not disclose the folders of the server
  fileItem := _ObjFast([
    'type', 'resource',
    'resource', _ObjFast([
      'uri', 'file:///' + UrlEncodeName(fileName),
      'mimeType', mimeType,
      'blob', base64])
  ]);
  
  fContent.AddItem(fileItem);
  result := self;
end;

function TMcpResponseBuilder.Build: variant;
var
  contentCopy: TDocVariantData;
  i: integer;
begin
  SetVariantNull(result);

  contentCopy.InitArray([], JSON_FAST);
  for i := 0 to fContent.Count - 1 do
    contentCopy.AddItem(fContent.Values[i]);

  _ObjAddProp('content', contentCopy, result);
end;


end.
