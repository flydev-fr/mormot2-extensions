# mormot.ext.mcp
Pure mORMot v2 implementation of the Model Context Protocol (MCP) with JSON‑RPC 2.0, HTTP, HTTP/SSE, Streamable HTTP and stdio transports.

## Quick start
- Build the demos and tests with Delphi or FPC.
- Run the tests: `mcp.tests`

### Next step
- Integrate the MCP server into your favorite tool - see [preview](#preview)

## Protocol versions
- 2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05. The server uses the version asked by the client, or proposes 2025-11-25.
- A HTTP request with another version in its `MCP-Protocol-Version` header gets a 400.
- Clients which try 2026-07-28 first, as Claude Code does, fall back to one of those.

## Demos (each is a separate program)
- `demo.mcp.jsonrpc`  
  In‑process JSON‑RPC demo (no network).
- `demo.mcp.http [port]`  
  HTTP MCP server.
- `demo.mcp.sse [port]`  
  HTTP/SSE MCP server.
- `demo.mcp.streamable`  
  Streamable HTTP MCP server.
- `demo.mcp.stdio`  
  Line‑delimited JSON‑RPC over stdin/stdout (for CLI/agent/RPC integration).

## MCP Inspector
You can explore your MCP server using the official MCP Inspector. Just run `pnpx @modelcontextprotocol/inspector` (`NodeJS` is required)

It calls the server from its own proxy, which sends no `Origin`. A web page which calls the server directly has to be listed in `CorsOrigins`.

## Security
- The HTTP transports only listen on `127.0.0.1`. Set `Host := '0.0.0.0'` to accept other computers.
- No web page can call the server by default: a request with an `Origin` header gets a 403, as MCP asks for against DNS rebinding. Allow your own pages with `CorsOrigins := 'https://app.example.com,http://localhost:6274'`, or all of them with `'*'`.
- Clients which are not a browser send no `Origin`, and are accepted.
- There is no authentication yet: put a reverse proxy in front of a server which is not local. `TMcpAuthContext.IsAuthenticated` is always false, and `SessionID` proves nothing about the client.
- Request bodies are limited to 16 MB: see `MaximumAllowedContentLength`.

## Tools
- All fields of the parameters record are required. Call `MarkOptional(['limit'])` on the tool for the others, or `MarkOptional(['lines.comment'])` for a field of a nested record or array of records.
- The schema describes nested records, arrays, enumerations and sets. A wrong value is named with its path, e.g. `lines[1].qty`. Give a name to your static array and subrange set types: an anonymous `array[0..1] of integer` field has no usable RTTI.
- Missing or wrong arguments, and exceptions raised by a tool, are returned as a result with `isError: true`, so that the model can correct its call. The tool is not executed with arguments it could not read.
- `TDateTime` and `TDate` are ISO 8601 text.
- Negative `ShortInt` and `SmallInt` values are refused, because mORMot reads them as 0: use `integer`.

## Notes
- `public_ip` uses `https://api.ipify.org?format=json`.
- The stdio transport reads and writes UTF‑8, one message per line. Nothing else should be written to stdout: use `ErrOutput` for your own messages.

## Tested compilers (2026-12-26)
- Delphi 13 (Win32/Win64)
- Free Pascal 3.2.3 (Win64) and 3.2.4 (Linux x64)

## TODO:
[ ] Add `TRestServerMCP`  
- **Authentication**  
  [ ] mORMot Native Auth  
  [ ] JWT  
  [ ] OAUTH2  
[ ] Protocol version 2026-07-28  

## Preview
<video src="https://github.com/user-attachments/assets/0c9fae49-b9c4-441e-a4ab-76e61e045404" controls muted></video>
### MCP Inspector
![MCP Inspector tools](https://github.com/user-attachments/assets/27734e42-16d0-433d-a70a-759da1dbdd6c)
