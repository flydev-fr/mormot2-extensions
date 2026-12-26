/// MCP Stdio Transport - Standard Input/Output for CLI Integration
// - this unit is part of the mormot-mcp-server project
// - licensed under MPL/GPL/LGPL three license
unit mormot.ext.mcp.stdio;

{
  *****************************************************************************

   MCP Stdio Transport Implementation
    - Line-based JSON-RPC over stdin/stdout
    - Worker thread for non-blocking input
    - Suitable for CLI tool integration

  *****************************************************************************
}

interface

{$I mormot.defines.inc}

uses
  mormot.core.base,
  mormot.core.os,
  mormot.core.unicode,
  mormot.core.text,
  mormot.core.json,
  mormot.core.threads,
  mormot.ext.mcp;


{ ************ Stdio Transport }

{$I-} // avoid io check in writeln()

type
  /// Worker thread for reading from stdin
  // - runs in background to avoid blocking main thread
  TMcpStdioWorker = class(TSynThread)
  private
    fTransport: TObject;  // TMcpStdioTransport
    fInputClosed: boolean;
    procedure ProcessLine(const aLine: RawUtf8);
  protected
    procedure Execute; override;
  public
    constructor Create(aTransport: TObject);
  end;

  /// Stdio transport for MCP over standard input/output
  // - reads JSON-RPC requests line-by-line from stdin
  // - writes JSON-RPC responses to stdout
  // - suitable for CLI tools and process-based integrations
  TMcpStdioTransport = class(TObject)
  private
    fServer: TMcpServer;
    fWorker: TMcpStdioWorker;
    fActive: boolean;
    fOutputLock: TLightLock;
    procedure WriteOutput(const aLine: RawUtf8);
  public
    /// initialize with MCP server instance
    constructor Create(aServer: TMcpServer);
    /// finalize and cleanup
    destructor Destroy; override;
    /// start stdio communication
    procedure Start;
    /// stop stdio communication
    procedure Stop;
    /// check if transport is active
    // - returns false once the client did close stdin, i.e. the process should
    //   then exit
    function IsActive: boolean;
    /// process a single request (called by worker thread)
    procedure ProcessRequest(const aRequest: RawUtf8);
  end;


implementation

uses
   classes, sysutils, strutils;

{ ************ TMcpStdioWorker }

constructor TMcpStdioWorker.Create(aTransport: TObject);
begin
  fTransport := aTransport; // before the thread starts
  inherited Create(false);  // Start immediately
  FreeOnTerminate := false;
end;

procedure TMcpStdioWorker.ProcessLine(const aLine: RawUtf8);
begin
  if (fTransport <> nil) and (aLine <> '') then
    TMcpStdioTransport(fTransport).ProcessRequest(aLine);
end;

procedure TMcpStdioWorker.Execute;
var
  line: string;
begin
  try
    SetTextCodePage(Input, CP_UTF8); // MCP messages are UTF-8 on all systems
    while not Terminated and
          not Eof(Input) do // Eof() waits for some input, or the end of stdin
    begin
      ReadLn(line);
      if IOResult <> 0 then
        break;
      ProcessLine(StringToUtf8(line));
    end;
  finally
    fInputClosed := true;
  end;
end;


{ ************ TMcpStdioTransport }

constructor TMcpStdioTransport.Create(aServer: TMcpServer);
begin
  inherited Create;
  fServer := aServer;
  fActive := false;
  fOutputLock.Init;
end;

destructor TMcpStdioTransport.Destroy;
begin
  Stop;
  fOutputLock.Done;
  inherited;
end;

procedure TMcpStdioTransport.WriteOutput(const aLine: RawUtf8);
begin
  fOutputLock.Lock;
  try
    SetTextCodePage(Output, CP_UTF8); // write aLine with no conversion
    WriteLn(aLine);
    Flush(Output);  // Ensure immediate delivery
  finally
    fOutputLock.UnLock;
  end;
end;

procedure TMcpStdioTransport.ProcessRequest(const aRequest: RawUtf8);
var
  response: RawUtf8;
begin
  if not fActive then
    exit;
    
  try
    // Execute MCP request
    response := fServer.ExecuteRequest(aRequest, 'stdio');
    
    // Send response if not a notification
    if response <> '' then
      WriteOutput(response);
      
  except
    on E: Exception do
    begin
      // Log error but don't crash
      response := '{"jsonrpc":"2.0","error":{"code":-32603,"message":' +
        QuotedStrJson(StringToUtf8(E.Message)) + '},"id":null}';
      WriteOutput(response);
    end;
  end;
end;

procedure TMcpStdioTransport.Start;
begin
  if fActive then
    exit;
    
  fActive := true;
  if RunFromSynTests then
    exit;

  // Start worker thread
  fWorker := TMcpStdioWorker.Create(self);
end;

procedure TMcpStdioTransport.Stop;
begin
  if not fActive then
    exit;
    
  fActive := false;
  
  // Stop worker thread
  if fWorker <> nil then
  begin
    fWorker.Terminate;
    fWorker.WaitFor;
    FreeAndNilSafe(fWorker);
  end;
end;

function TMcpStdioTransport.IsActive: boolean;
begin
  result := fActive and
            ((fWorker = nil) or
             not fWorker.fInputClosed);
end;


end.
