unit mormot.ext.oauth2.server.orm;

// -----------------------------------------------------------------------------
// persistent IOAuth2Store of the OAuth 2.1 authorization server - pure mORMot 2
// - TOrm classes of clients, pending authorizations, codes, grants, refresh
// tokens and single-use claims, to be part of any TOrmModel
// - TOAuth2OrmStore implements IOAuth2Store over any IRestOrm, i.e. any
// mORMot ORM backend: SQLite3, external SQL databases or MongoDB
// - TOAuth2OrmStore.CreateSqlite3 runs its own TRestServerDB on a SQLite3 file
// -----------------------------------------------------------------------------

{$I mormot.defines.inc}

interface

uses
  sysutils,
  mormot.core.base,
  mormot.core.os,
  mormot.core.unicode,
  mormot.core.text,
  mormot.core.json,
  mormot.orm.base,
  mormot.orm.core,
  mormot.db.raw.sqlite3,
  mormot.rest.sqlite3,
  mormot.ext.oauth2,
  mormot.ext.oauth2.server;


{ ************ TOrm classes of the OAuth 2.1 authorization server }

type
  /// abstract parent of the TOrm classes of TOAuth2OrmStore
  // - texts use the case-sensitive BINARY collation: codes and refresh tokens
  // are found by their base64url hash, so 'a' and 'A' shall never match
  // - the "index 255" of the lookup keys sets their VARCHAR() size on
  // external SQL databases, so that they can be indexed; ClientId is 512 wide,
  // the longest client_id accepted by TOAuth2Server
  TOrmOAuth2 = class(TOrmCaseSensitive)
  protected
    // create the non-unique index of each FieldNames[], as InitializeTable()
    class procedure CreateIndexes(const Server: IRestOrmServer;
      const FieldName: RawUtf8; const FieldNames: array of RawUtf8);
  end;

  /// a client of TOAuth2OrmStore - see TOAuth2ClientInfo
  TOrmOAuth2Client = class(TOrmOAuth2)
  protected
    fClientId: RawUtf8;
    fSecretHash: RawUtf8;
    fAuthMethod: TOAuth2AuthMethod;
    fGrantTypes: TOAuth2GrantTypes;
    fRedirectUris: RawUtf8;
    fScopes: RawUtf8;
    fName: RawUtf8;
    fIsDynamic: boolean;
    fCreatedAt: TUnixTime;
    fUsedAt: TUnixTime;
    fDocumentFetchedAt: TUnixTime;
    fDocumentExpiresAt: TUnixTime;
  public
    /// create the IsDynamic index, for Purge()
    class procedure InitializeTable(const Server: IRestOrmServer;
      const FieldName: RawUtf8; Options: TOrmInitializeTableOptions); override;
    /// set all fields from the record
    procedure FromRecord(const Value: TOAuth2ClientInfo);
    /// fill the record from all fields
    procedure ToRecord(out Value: TOAuth2ClientInfo);
  published
    /// the public "client_id"
    property ClientId: RawUtf8 index 512
      read fClientId write fClientId stored AS_UNIQUE;
    /// OAuth2TokenHash() of the client secret, '' for a public client
    property SecretHash: RawUtf8 index 255
      read fSecretHash write fSecretHash;
    /// how the client authenticates
    property AuthMethod: TOAuth2AuthMethod
      read fAuthMethod write fAuthMethod;
    /// the grant types the client may use
    property GrantTypes: TOAuth2GrantTypes
      read fGrantTypes write fGrantTypes;
    /// the registered redirect URIs, as a JSON array
    property RedirectUris: RawUtf8
      read fRedirectUris write fRedirectUris;
    /// the scopes the client may obtain, as a JSON array - [] for any
    property Scopes: RawUtf8
      read fScopes write fScopes;
    /// a human readable name
    property Name: RawUtf8
      read fName write fName;
    /// true if the client was registered by RFC 7591 (anonymous) requests
    property IsDynamic: boolean
      read fIsDynamic write fIsDynamic;
    /// when the client was registered
    property CreatedAt: TUnixTime
      read fCreatedAt write fCreatedAt;
    /// when the client last obtained a code or a token, 0 if never
    property UsedAt: TUnixTime
      read fUsedAt write fUsedAt;
    /// when its Client ID Metadata Document was last fetched, 0 if none
    property DocumentFetchedAt: TUnixTime
      read fDocumentFetchedAt write fDocumentFetchedAt;
    /// until when its Client ID Metadata Document needs no new fetch
    property DocumentExpiresAt: TUnixTime
      read fDocumentExpiresAt write fDocumentExpiresAt;
  end;

  /// abstract parent of the TOrm classes which expire
  TOrmOAuth2Expiring = class(TOrmOAuth2)
  protected
    fExpiresAt: TUnixTime;
  public
    /// create the ExpiresAt index, for Purge()
    class procedure InitializeTable(const Server: IRestOrmServer;
      const FieldName: RawUtf8; Options: TOrmInitializeTableOptions); override;
  published
    /// Purge() deletes the record after this time
    property ExpiresAt: TUnixTime
      read fExpiresAt write fExpiresAt;
  end;

  /// a pending authorization of TOAuth2OrmStore - see
  // TOAuth2PendingAuthorization
  TOrmOAuth2Pending = class(TOrmOAuth2Expiring)
  protected
    fIdent: RawUtf8;
    fIssuer: RawUtf8;
    fClientId: RawUtf8;
    fClientIsDocument: boolean;
    fClientName: RawUtf8;
    fRedirectUri: RawUtf8;
    fState: RawUtf8;
    fCodeChallenge: RawUtf8;
    fResource: RawUtf8;
    fScopes: RawUtf8;
  public
    /// set all fields from the record
    procedure FromRecord(const Value: TOAuth2PendingAuthorization);
    /// fill the record from all fields
    procedure ToRecord(out Value: TOAuth2PendingAuthorization);
  published
    /// the opaque random handle of this request, i.e. its Id
    property Ident: RawUtf8 index 255
      read fIdent write fIdent stored AS_UNIQUE;
    /// the issuer of the server which received the request
    property Issuer: RawUtf8
      read fIssuer write fIssuer;
    /// the client which asked
    property ClientId: RawUtf8 index 512
      read fClientId write fClientId;
    /// true if ClientId is the URL of a Client ID Metadata Document
    property ClientIsDocument: boolean
      read fClientIsDocument write fClientIsDocument;
    /// the client name, for the consent page
    property ClientName: RawUtf8
      read fClientName write fClientName;
    /// the validated redirect URI
    property RedirectUri: RawUtf8
      read fRedirectUri write fRedirectUri;
    /// the "state" of the client
    property State: RawUtf8
      read fState write fState;
    /// the PKCE S256 code_challenge
    property CodeChallenge: RawUtf8
      read fCodeChallenge write fCodeChallenge;
    /// the RFC 8707 resource
    property Resource: RawUtf8
      read fResource write fResource;
    /// the requested scopes, as a JSON array
    property Scopes: RawUtf8
      read fScopes write fScopes;
  end;

  /// an authorization code of TOAuth2OrmStore - see TOAuth2Code
  TOrmOAuth2Code = class(TOrmOAuth2Expiring)
  protected
    fHash: RawUtf8;
    fIssuer: RawUtf8;
    fClientId: RawUtf8;
    fRedirectUri: RawUtf8;
    fCodeChallenge: RawUtf8;
    fResource: RawUtf8;
    fSubject: RawUtf8;
    fScopes: RawUtf8;
    fGrantId: RawUtf8;
  public
    /// create the GrantId index
    class procedure InitializeTable(const Server: IRestOrmServer;
      const FieldName: RawUtf8; Options: TOrmInitializeTableOptions); override;
    /// set all fields from the record
    procedure FromRecord(const Value: TOAuth2Code);
    /// fill the record from all fields
    procedure ToRecord(out Value: TOAuth2Code);
  published
    /// OAuth2TokenHash() of the code
    property Hash: RawUtf8 index 255
      read fHash write fHash stored AS_UNIQUE;
    /// the issuer of the server which issued the code
    property Issuer: RawUtf8
      read fIssuer write fIssuer;
    /// the client the code was issued to
    property ClientId: RawUtf8 index 512
      read fClientId write fClientId;
    /// the redirect URI of the authorization request
    property RedirectUri: RawUtf8
      read fRedirectUri write fRedirectUri;
    /// the PKCE S256 code_challenge
    property CodeChallenge: RawUtf8
      read fCodeChallenge write fCodeChallenge;
    /// the RFC 8707 resource
    property Resource: RawUtf8
      read fResource write fResource;
    /// the authenticated user
    property Subject: RawUtf8
      read fSubject write fSubject;
    /// the granted scopes, as a JSON array
    property Scopes: RawUtf8
      read fScopes write fScopes;
    /// the grant created by the exchange of this code, '' if unused
    property GrantId: RawUtf8 index 255
      read fGrantId write fGrantId;
  end;

  /// a grant of TOAuth2OrmStore - see TOAuth2Grant
  TOrmOAuth2Grant = class(TOrmOAuth2Expiring)
  protected
    fIdent: RawUtf8;
    fIssuer: RawUtf8;
    fClientId: RawUtf8;
    fSubject: RawUtf8;
    fResource: RawUtf8;
    fScopes: RawUtf8;
    fCreatedAt: TUnixTime;
    fRevoked: boolean;
  public
    /// create the ClientId index, for Purge() and ClientGrants(), and the
    // Subject index, for SubjectGrants()
    class procedure InitializeTable(const Server: IRestOrmServer;
      const FieldName: RawUtf8; Options: TOrmInitializeTableOptions); override;
    /// set all fields from the record
    procedure FromRecord(const Value: TOAuth2Grant);
    /// fill the record from all fields
    procedure ToRecord(out Value: TOAuth2Grant);
  published
    /// the opaque random identifier of the grant, i.e. its Id
    property Ident: RawUtf8 index 255
      read fIdent write fIdent stored AS_UNIQUE;
    /// the issuer of the server which created the grant
    property Issuer: RawUtf8
      read fIssuer write fIssuer;
    /// the client which obtained the grant
    property ClientId: RawUtf8 index 512
      read fClientId write fClientId;
    /// the user, or the client_id for client_credentials
    property Subject: RawUtf8 index 512
      read fSubject write fSubject;
    /// the audience of the access tokens
    property Resource: RawUtf8
      read fResource write fResource;
    /// the granted scopes, as a JSON array
    property Scopes: RawUtf8
      read fScopes write fScopes;
    /// when the grant was created
    property CreatedAt: TUnixTime
      read fCreatedAt write fCreatedAt;
    /// true once revoked
    property Revoked: boolean
      read fRevoked write fRevoked;
  end;

  /// a refresh token of TOAuth2OrmStore - see TOAuth2RefreshToken
  TOrmOAuth2RefreshToken = class(TOrmOAuth2Expiring)
  protected
    fHash: RawUtf8;
    fGrantId: RawUtf8;
    fGeneration: integer;
    fUsedAt: TUnixTime;
  public
    /// create the (GrantId, Generation) index, for LatestGeneration()
    class procedure InitializeTable(const Server: IRestOrmServer;
      const FieldName: RawUtf8; Options: TOrmInitializeTableOptions); override;
    /// set all fields from the record
    procedure FromRecord(const Value: TOAuth2RefreshToken);
    /// fill the record from all fields
    procedure ToRecord(out Value: TOAuth2RefreshToken);
  published
    /// OAuth2TokenHash() of the token
    property Hash: RawUtf8 index 255
      read fHash write fHash stored AS_UNIQUE;
    /// the grant of the token
    property GrantId: RawUtf8 index 255
      read fGrantId write fGrantId;
    /// 1 for the first token of the grant, then incremented at each rotation
    property Generation: integer
      read fGeneration write fGeneration;
    /// when the token was rotated, 0 if still unused
    property UsedAt: TUnixTime
      read fUsedAt write fUsedAt;
  end;

  /// the single-use claim of a code, a pending authorization, a refresh token
  // or a revocation by TOAuth2OrmStore
  // - the unique index of Target admits exactly one claim per target, even
  // between several processes sharing the database: the INSERT of the claim
  // decides which of several concurrent ConsumeCode(), TakePending(),
  // RotateRefreshToken() or RevokeGrant() calls wins
  TOrmOAuth2Claim = class(TOrmOAuth2Expiring)
  protected
    fTarget: RawUtf8;
    fOwner: RawUtf8;
  published
    /// what is claimed, e.g. 'code:' + the code hash
    property Target: RawUtf8 index 255
      read fTarget write fTarget stored AS_UNIQUE;
    /// a value unique to the claiming call, so that it only removes its own
    // claim when it fails - the GrantId of ConsumeCode(), so that the calls
    // which lose the code know its grant
    property Owner: RawUtf8 index 255
      read fOwner write fOwner;
  end;

/// the TOrm classes of TOAuth2OrmStore, to be added to a TOrmModel
// - e.g. TOrmModel.Create(OAuth2OrmClasses) or, with your own classes,
// ! model := TOrmModel.Create([TOrmCustomer]);
// ! for c in OAuth2OrmClasses do
// !   model.AddTable(c);
function OAuth2OrmClasses: TOrmClassDynArray;


{ ************ TOAuth2OrmStore: IOAuth2Store over any IRestOrm }

type
  /// a persistent IOAuth2Store over any IRestOrm
  // - the IRestOrm model shall contain OAuth2OrmClasses, and its tables shall
  // exist, e.g. after IRestOrmServer.CreateMissingTables
  // - only hashes of codes, refresh tokens and client secrets are stored, as
  // given by TOAuth2Server: never a raw token or secret
  // - single use: ConsumeCode(), TakePending(), RotateRefreshToken() and
  // RevokeGrant() insert a TOrmOAuth2Claim row, whose unique index admits
  // exactly one winner - a single INSERT that every backend (SQLite3, external
  // SQL, MongoDB, in-memory) runs atomically, also when several processes or
  // servers share the database; the losers get false and change nothing
  // - all-or-nothing: ConsumeCode(), TakePending() and RotateRefreshToken()
  // write their claim and their changes in one IRestOrm transaction (a true
  // database transaction with TRestServerDB), or write nothing if it can't
  // start within TransactionWaitMS; on failure, or on exception, it is rolled
  // back; if the claim of the call is still there afterwards, the backend has
  // no true transaction (e.g. the in-memory ORM, MongoDB): the call then
  // restores what it changed - the pending row, the code, the UsedAt of the
  // token, its successor - and removes its claim last, so that no other call
  // acts on the target meanwhile; a crash before that leaves the target
  // claimed: the code or refresh token is then refused, never accepted twice
  // - RotateRefreshToken() stores the successor before it marks the token used,
  // so that no reader, in any process, sees a used token without its successor
  // - RevokeGrant() sets Revoked before its claim, so that a revocation is
  // never lost; the call which inserts the claim returns true, i.e. notifies
  // TOAuth2Server.OnGrantRevoked: if the claim fails (a database error), the
  // call returns false with the grant revoked, and a retry claims it and
  // returns true - a notification is never lost, nor sent twice
  // - one instance serializes its writes, and its reads wait for them, so that
  // its readers never see a write in progress, even on the shared connection
  // of a TRestServerDB; the conditions are checked before the claim, so that
  // in-process races don't rely on a refused INSERT (logged by the ORM)
  // - several processes on one SQLite3 file: open it with LockingMode lmNormal,
  // a BusyTimeout and UseCache=false (SELECT results cached by TSqlDataBase
  // would miss the writes of the other processes), as CreateSqlite3 does;
  // other processes only see committed transactions
  // - ExtendGrant() is a conditional UPDATE (ExpiresAt < new) on an ORM with
  // a SQL engine, e.g. TRestServerDB: an expiry is never shortened, even by
  // several processes; without SQL (e.g. the in-memory ORM, local to its
  // process), it is a read then a write under the lock of the instance
  // - a TRestServerDB transaction is shared by all the threads of the server:
  // use one store per IRestOrm, on a TRestServerDB dedicated to the store as
  // CreateSqlite3 does, or at least without concurrent transactions
  // - lookup keys are compared exactly once read, whatever the collation of an
  // external database; but a case-insensitive unique index would refuse two
  // keys differing only by case
  TOAuth2OrmStore = class(TInterfacedObject, IOAuth2Store)
  protected
    fOrm: IRestOrm;
    fServer: TRestServerDB;
    fSafe: TOSRWLightLock;
    fTransactionWaitMS: integer;
    function RetrieveBy(Value: TOrm; const Field, Key: RawUtf8): boolean;
    function IDBy(Table: TOrmClass; const Field, Key: RawUtf8): TID;
    function AddUnique(Value: TOrm; const Field, Key: RawUtf8): boolean;
    function Claim(const Target, Owner: RawUtf8;
      ExpiresAt: TUnixTime): boolean; virtual;
    procedure Unclaim(const Target, Owner: RawUtf8);
    // true if the claim of this call is still there, e.g. not rolled back
    function StillClaimed(const Target, Owner: RawUtf8): boolean;
    procedure PurgeClaims(Now: TUnixTime);
    /// start the transaction of a claim, waiting up to TransactionWaitMS
    function TransactionBegin: boolean;
    /// commit the transaction if Success, roll it back otherwise
    // - returns true if committed
    function TransactionEnd(Success: boolean): boolean; virtual;
    procedure DeleteOfClient(Table: TOrmClass; const ClientId, Where: RawUtf8;
      const Params: array of const);
    procedure PurgeCodes(Now: TUnixTime);
    procedure PurgeClients(Now, IdleClientsBefore: TUnixTime);
  public
    /// initialize the store over an existing IRestOrm
    // - raise EOAuth2Server if aOrm.Model lacks one of OAuth2OrmClasses
    // - the tables are expected to exist, with their unique indexes, e.g.
    // after IRestOrmServer.CreateMissingTables
    // - aOrm shall stay alive as long as this store
    constructor Create(const aOrm: IRestOrm); reintroduce; virtual;
    /// initialize the store on its own TRestServerDB over a SQLite3 file
    // - aFileName = ':memory:' (SQLITE_MEMORY_DATABASE_NAME) for a database
    // lost at shutdown, e.g. for tests
    // - the database may be shared by several processes: it is opened in
    // lmNormal locking mode, without the SELECT cache, and waits up to
    // aBusyTimeoutMS for the locks of the other processes
    // - the application shall link a SQLite3 engine, e.g. the
    // mormot.db.raw.sqlite3.static unit
    constructor CreateSqlite3(
      const aFileName: TFileName = SQLITE_MEMORY_DATABASE_NAME;
      aBusyTimeoutMS: integer = 5000);
    /// finalize the store, and its TRestServerDB if created by CreateSqlite3
    destructor Destroy; override;
    /// IOAuth2Store methods
    function AddClient(const Client: TOAuth2ClientInfo): boolean;
    /// add or replace the client of a metadata document, as
    // IOAuth2Store.SaveDocument
    // - of several processes adding the same new document, one wins and the
    // others keep its row, i.e. the content of the same URL
    function SaveDocument(const Client: TOAuth2ClientInfo): boolean;
    function GetClient(const ClientId: RawUtf8;
      out Client: TOAuth2ClientInfo): boolean;
    function DeleteClient(const ClientId: RawUtf8): boolean;
    function ClientGrants(const ClientId: RawUtf8): TRawUtf8DynArray;
    function SubjectGrants(const Subject: RawUtf8): TOAuth2GrantDynArray;
    procedure TouchClient(const ClientId: RawUtf8; Now: TUnixTime);
    function AddPending(const Pending: TOAuth2PendingAuthorization): boolean;
    function GetPending(const Id: RawUtf8;
      out Pending: TOAuth2PendingAuthorization): boolean;
    function TakePending(const Id: RawUtf8;
      out Pending: TOAuth2PendingAuthorization): boolean;
    function AddCode(const Code: TOAuth2Code): boolean;
    function GetCode(const Hash: RawUtf8; out Code: TOAuth2Code): boolean;
    /// mark a code as used, as IOAuth2Store.ConsumeCode
    // - the claim of the code is owned by GrantId: a call which loses the race
    // in another process, before the winner wrote the code, reads it there
    function ConsumeCode(const Hash, GrantId: RawUtf8; KeepUntil: TUnixTime;
      out UsedBy: RawUtf8): boolean;
    function AddGrant(const Grant: TOAuth2Grant): boolean;
    function GetGrant(const Id: RawUtf8; out Grant: TOAuth2Grant): boolean;
    function ExtendGrant(const Id: RawUtf8; ExpiresAt: TUnixTime): boolean;
    function RevokeGrant(const Id: RawUtf8): boolean;
    function AddRefreshToken(const Token: TOAuth2RefreshToken): boolean;
    function GetRefreshToken(const Hash: RawUtf8;
      out Token: TOAuth2RefreshToken): boolean;
    function RotateRefreshToken(const Hash: RawUtf8; Now: TUnixTime;
      const Successor: TOAuth2RefreshToken): boolean;
    function LatestGeneration(const GrantId: RawUtf8): integer;
    /// delete what expired, as IOAuth2Store.Purge
    // - a used code kept beyond its ExpiresAt because its grant lives gets the
    // ExpiresAt of its grant, so that it is not checked again until then
    procedure Purge(Now, IdleClientsBefore: TUnixTime);
    /// the IRestOrm of the store
    property Orm: IRestOrm
      read fOrm;
    /// how long a claim waits for another transaction on the IRestOrm, e.g.
    // one of the application, before it fails - 2000 ms by default
    property TransactionWaitMS: integer
      read fTransactionWaitMS write fTransactionWaitMS;
    /// the TRestServerDB created by CreateSqlite3, nil otherwise
    property Server: TRestServerDB
      read fServer;
  end;


implementation


{ ************ TOrm classes of the OAuth 2.1 authorization server }

function OAuth2OrmClasses: TOrmClassDynArray;
begin
  SetLength(result, 6);
  result[0] := TOrmOAuth2Client;
  result[1] := TOrmOAuth2Pending;
  result[2] := TOrmOAuth2Code;
  result[3] := TOrmOAuth2Grant;
  result[4] := TOrmOAuth2RefreshToken;
  result[5] := TOrmOAuth2Claim;
end;

// arrays are stored as JSON: exact round trip, readable in the database
function ArrayToJson(const Values: TRawUtf8DynArray): RawUtf8;
begin
  result := DynArraySaveJson(Values, TypeInfo(TRawUtf8DynArray));
end;

function JsonToArray(const Json: RawUtf8): TRawUtf8DynArray;
begin
  result := nil;
  if Json <> '' then
    DynArrayLoadJson(result, Json, TypeInfo(TRawUtf8DynArray));
end;


{ TOrmOAuth2 }

class procedure TOrmOAuth2.CreateIndexes(const Server: IRestOrmServer;
  const FieldName: RawUtf8; const FieldNames: array of RawUtf8);
var
  i: PtrInt;
begin
  for i := 0 to high(FieldNames) do
    if (FieldName = '') or
       (FieldName = FieldNames[i]) then
      Server.CreateSqlIndex(self, FieldNames[i], {unique=}false);
end;


{ TOrmOAuth2Client }

class procedure TOrmOAuth2Client.InitializeTable(const Server: IRestOrmServer;
  const FieldName: RawUtf8; Options: TOrmInitializeTableOptions);
begin
  inherited InitializeTable(Server, FieldName, Options);
  CreateIndexes(Server, FieldName, ['IsDynamic']);
end;

procedure TOrmOAuth2Client.FromRecord(const Value: TOAuth2ClientInfo);
begin
  fClientId := Value.ClientId;
  fSecretHash := Value.SecretHash;
  fAuthMethod := Value.AuthMethod;
  fGrantTypes := Value.GrantTypes;
  fRedirectUris := ArrayToJson(Value.RedirectUris);
  fScopes := ArrayToJson(Value.Scopes);
  fName := Value.Name;
  fIsDynamic := Value.IsDynamic;
  fCreatedAt := Value.CreatedAt;
  fUsedAt := Value.UsedAt;
  fDocumentFetchedAt := Value.DocumentFetchedAt;
  fDocumentExpiresAt := Value.DocumentExpiresAt;
end;

procedure TOrmOAuth2Client.ToRecord(out Value: TOAuth2ClientInfo);
begin
  Value.ClientId := fClientId;
  Value.SecretHash := fSecretHash;
  Value.AuthMethod := fAuthMethod;
  Value.GrantTypes := fGrantTypes;
  Value.RedirectUris := JsonToArray(fRedirectUris);
  Value.Scopes := JsonToArray(fScopes);
  Value.Name := fName;
  Value.IsDynamic := fIsDynamic;
  Value.CreatedAt := fCreatedAt;
  Value.UsedAt := fUsedAt;
  Value.DocumentFetchedAt := fDocumentFetchedAt;
  Value.DocumentExpiresAt := fDocumentExpiresAt;
end;


{ TOrmOAuth2Expiring }

class procedure TOrmOAuth2Expiring.InitializeTable(
  const Server: IRestOrmServer; const FieldName: RawUtf8;
  Options: TOrmInitializeTableOptions);
begin
  inherited InitializeTable(Server, FieldName, Options);
  CreateIndexes(Server, FieldName, ['ExpiresAt']);
end;


{ TOrmOAuth2Pending }

procedure TOrmOAuth2Pending.FromRecord(
  const Value: TOAuth2PendingAuthorization);
begin
  fIdent := Value.Id;
  fIssuer := Value.Issuer;
  fClientId := Value.ClientId;
  fClientIsDocument := Value.ClientIsDocument;
  fClientName := Value.ClientName;
  fRedirectUri := Value.RedirectUri;
  fState := Value.State;
  fCodeChallenge := Value.CodeChallenge;
  fResource := Value.Resource;
  fScopes := ArrayToJson(Value.Scopes);
  fExpiresAt := Value.ExpiresAt;
end;

procedure TOrmOAuth2Pending.ToRecord(out Value: TOAuth2PendingAuthorization);
begin
  Value.Id := fIdent;
  Value.Issuer := fIssuer;
  Value.ClientId := fClientId;
  Value.ClientIsDocument := fClientIsDocument;
  Value.ClientName := fClientName;
  Value.RedirectUri := fRedirectUri;
  Value.State := fState;
  Value.CodeChallenge := fCodeChallenge;
  Value.Resource := fResource;
  Value.Scopes := JsonToArray(fScopes);
  Value.ExpiresAt := fExpiresAt;
end;


{ TOrmOAuth2Code }

class procedure TOrmOAuth2Code.InitializeTable(const Server: IRestOrmServer;
  const FieldName: RawUtf8; Options: TOrmInitializeTableOptions);
begin
  inherited InitializeTable(Server, FieldName, Options);
  CreateIndexes(Server, FieldName, ['GrantId']);
end;

procedure TOrmOAuth2Code.FromRecord(const Value: TOAuth2Code);
begin
  fHash := Value.Hash;
  fIssuer := Value.Issuer;
  fClientId := Value.ClientId;
  fRedirectUri := Value.RedirectUri;
  fCodeChallenge := Value.CodeChallenge;
  fResource := Value.Resource;
  fSubject := Value.Subject;
  fScopes := ArrayToJson(Value.Scopes);
  fExpiresAt := Value.ExpiresAt;
  fGrantId := Value.GrantId;
end;

procedure TOrmOAuth2Code.ToRecord(out Value: TOAuth2Code);
begin
  Value.Hash := fHash;
  Value.Issuer := fIssuer;
  Value.ClientId := fClientId;
  Value.RedirectUri := fRedirectUri;
  Value.CodeChallenge := fCodeChallenge;
  Value.Resource := fResource;
  Value.Subject := fSubject;
  Value.Scopes := JsonToArray(fScopes);
  Value.ExpiresAt := fExpiresAt;
  Value.GrantId := fGrantId;
end;


{ TOrmOAuth2Grant }

class procedure TOrmOAuth2Grant.InitializeTable(const Server: IRestOrmServer;
  const FieldName: RawUtf8; Options: TOrmInitializeTableOptions);
begin
  inherited InitializeTable(Server, FieldName, Options);
  CreateIndexes(Server, FieldName, ['ClientId', 'Subject']);
  if FieldName = 'Issuer' then
    // a table of the first version: its Subject field had no index
    CreateIndexes(Server, 'Subject', ['Subject']);
end;

procedure TOrmOAuth2Grant.FromRecord(const Value: TOAuth2Grant);
begin
  fIdent := Value.Id;
  fIssuer := Value.Issuer;
  fClientId := Value.ClientId;
  fSubject := Value.Subject;
  fResource := Value.Resource;
  fScopes := ArrayToJson(Value.Scopes);
  fCreatedAt := Value.CreatedAt;
  fExpiresAt := Value.ExpiresAt;
  fRevoked := Value.Revoked;
end;

procedure TOrmOAuth2Grant.ToRecord(out Value: TOAuth2Grant);
begin
  Value.Id := fIdent;
  Value.Issuer := fIssuer;
  Value.ClientId := fClientId;
  Value.Subject := fSubject;
  Value.Resource := fResource;
  Value.Scopes := JsonToArray(fScopes);
  Value.CreatedAt := fCreatedAt;
  Value.ExpiresAt := fExpiresAt;
  Value.Revoked := fRevoked;
end;


{ TOrmOAuth2RefreshToken }

class procedure TOrmOAuth2RefreshToken.InitializeTable(
  const Server: IRestOrmServer; const FieldName: RawUtf8;
  Options: TOrmInitializeTableOptions);
begin
  inherited InitializeTable(Server, FieldName, Options);
  if (FieldName = '') or
     (FieldName = 'GrantId') or
     (FieldName = 'Generation') then
    Server.CreateSqlMultiIndex(self, ['GrantId', 'Generation'], false);
end;

procedure TOrmOAuth2RefreshToken.FromRecord(const Value: TOAuth2RefreshToken);
begin
  fHash := Value.Hash;
  fGrantId := Value.GrantId;
  fGeneration := Value.Generation;
  fExpiresAt := Value.ExpiresAt;
  fUsedAt := Value.UsedAt;
end;

procedure TOrmOAuth2RefreshToken.ToRecord(out Value: TOAuth2RefreshToken);
begin
  Value.Hash := fHash;
  Value.GrantId := fGrantId;
  Value.Generation := fGeneration;
  Value.ExpiresAt := fExpiresAt;
  Value.UsedAt := fUsedAt;
end;


{ ************ TOAuth2OrmStore: IOAuth2Store over any IRestOrm }

const
  // TOrmOAuth2Claim.Target prefixes
  CLAIM_PENDING = 'pending:';
  CLAIM_CODE = 'code:';
  CLAIM_REFRESH = 'refresh:';
  CLAIM_REVOKE = 'revoke:';

constructor TOAuth2OrmStore.Create(const aOrm: IRestOrm);
var
  c: TOrmClassDynArray;
  i: PtrInt;
begin
  inherited Create;
  if aOrm = nil then
    raise EOAuth2Server.CreateUtf8('%.Create: no IRestOrm', [self]);
  c := OAuth2OrmClasses;
  for i := 0 to high(c) do
    if aOrm.Model.GetTableIndex(c[i]) < 0 then
      raise EOAuth2Server.CreateUtf8('%.Create: % is not in the model',
        [self, c[i]]);
  fOrm := aOrm;
  fSafe.Init;
  fTransactionWaitMS := 2000;
end;

constructor TOAuth2OrmStore.CreateSqlite3(const aFileName: TFileName;
  aBusyTimeoutMS: integer);
begin
  fServer := TRestServerDB.CreateWithOwnModel(OAuth2OrmClasses, aFileName,
    {userauth=}false, 'oauth2');
  // other processes may share the file: no SELECT cache, wait for their locks
  fServer.DB.LockingMode := lmNormal;
  fServer.DB.UseCache := false;
  fServer.DB.BusyTimeout := aBusyTimeoutMS;
  fServer.Server.CreateMissingTables;
  Create(fServer.Orm);
end;

destructor TOAuth2OrmStore.Destroy;
begin
  fOrm := nil; // release the interface before its TRestServerDB
  FreeAndNil(fServer);
  inherited Destroy;
  fSafe.Done;
end;

function TOAuth2OrmStore.RetrieveBy(Value: TOrm;
  const Field, Key: RawUtf8): boolean;
begin
  // the exact comparison protects from a case-insensitive database collation
  result := (Key <> '') and
            fOrm.Retrieve('%=?', [Field], [Key], Value) and
            (Value.GetFieldValue(Field) = Key);
end;

function TOAuth2OrmStore.IDBy(Table: TOrmClass;
  const Field, Key: RawUtf8): TID;
begin
  result := fOrm.OneFieldValueInt64(Table, 'ID',
    FormatUtf8('%=?', [Field], [Key]));
end;

function TOAuth2OrmStore.AddUnique(Value: TOrm;
  const Field, Key: RawUtf8): boolean;
begin
  result := false;
  if Key = '' then
    exit;
  fSafe.WriteLock;
  try
    // checked first: the unique index refuses a duplicate, as a logged error
    result := (IDBy(Value.RecordClass, Field, Key) = 0) and
              (fOrm.Add(Value, {senddata=}true) > 0);
  finally
    fSafe.WriteUnLock;
  end;
end;

function TOAuth2OrmStore.Claim(const Target, Owner: RawUtf8;
  ExpiresAt: TUnixTime): boolean;
var
  c: TOrmOAuth2Claim;
begin
  c := TOrmOAuth2Claim.Create;
  try
    c.Target := Target;
    c.Owner := Owner;
    c.ExpiresAt := ExpiresAt;
    // the unique index of Target refuses any second claim, in any process
    result := fOrm.Add(c, true) > 0;
  finally
    c.Free;
  end;
end;

procedure TOAuth2OrmStore.Unclaim(const Target, Owner: RawUtf8);
begin
  // only the claim of this call: a rolled back claim may be another's now
  fOrm.Delete(TOrmOAuth2Claim, 'Target=? and Owner=?', [Target, Owner]);
end;

function TOAuth2OrmStore.StillClaimed(const Target, Owner: RawUtf8): boolean;
begin
  result := fOrm.OneFieldValueInt64(TOrmOAuth2Claim, 'ID', FormatUtf8(
    'Target=? and Owner=?', [], [Target, Owner])) <> 0;
end;

function TOAuth2OrmStore.TransactionBegin: boolean;
var
  timeout: Int64;
begin
  // the application may run its own transaction on this IRestOrm
  timeout := GetTickCount64 + fTransactionWaitMS;
  repeat
    result := fOrm.TransactionBegin(TOrmOAuth2Claim);
    if result or
       (GetTickCount64 >= timeout) then
      exit;
    SleepHiRes(10);
  until false;
end;

function TOAuth2OrmStore.TransactionEnd(Success: boolean): boolean;
begin
  result := Success;
  if Success then
    try
      fOrm.Commit(CONST_AUTHENTICATION_NOT_USED, {raiseexception=}true);
      exit;
    except
      on Exception do
        // e.g. SQLITE_BUSY: the database rolls back, and so does the caller
        result := false;
    end;
  fOrm.RollBack;
end;

function TOAuth2OrmStore.AddClient(const Client: TOAuth2ClientInfo): boolean;
var
  c: TOrmOAuth2Client;
begin
  c := TOrmOAuth2Client.Create;
  try
    c.FromRecord(Client);
    result := AddUnique(c, 'ClientId', Client.ClientId);
  finally
    c.Free;
  end;
end;

function TOAuth2OrmStore.SaveDocument(
  const Client: TOAuth2ClientInfo): boolean;
var
  c: TOrmOAuth2Client;
  created, used: TUnixTime;
begin
  result := false;
  if (Client.ClientId = '') or
     (Client.DocumentFetchedAt = 0) then
    exit;
  c := TOrmOAuth2Client.Create;
  fSafe.WriteLock;
  try
    if RetrieveBy(c, 'ClientId', Client.ClientId) then
    begin
      if c.DocumentFetchedAt = 0 then
        exit; // never overwrite a registered client
      created := c.CreatedAt;
      used := c.UsedAt;
      c.FromRecord(Client);
      c.CreatedAt := created;
      c.UsedAt := used;
      // CreatedAt and UsedAt are not written: another process may touch it
      result := fOrm.Update(c, 'SecretHash,AuthMethod,GrantTypes,' +
        'RedirectUris,Scopes,Name,IsDynamic,DocumentFetchedAt,' +
        'DocumentExpiresAt');
    end
    else
    begin
      c.ClearProperties;
      c.FromRecord(Client);
      result := fOrm.Add(c, {senddata=}true) > 0;
      if not result then
        // the unique index refused it: added meanwhile by another process
        result := RetrieveBy(c, 'ClientId', Client.ClientId) and
                  (c.DocumentFetchedAt <> 0);
    end;
  finally
    fSafe.WriteUnLock;
    c.Free;
  end;
end;

function TOAuth2OrmStore.GetClient(const ClientId: RawUtf8;
  out Client: TOAuth2ClientInfo): boolean;
var
  c: TOrmOAuth2Client;
begin
  c := TOrmOAuth2Client.Create;
  fSafe.ReadLock;
  try
    result := RetrieveBy(c, 'ClientId', ClientId);
    if result then
      c.ToRecord(Client);
  finally
    fSafe.ReadUnLock;
    c.Free;
  end;
end;

procedure TOAuth2OrmStore.DeleteOfClient(Table: TOrmClass;
  const ClientId, Where: RawUtf8; const Params: array of const);
var
  t: TOrmTable;
  row: PtrInt;
begin
  // the exact comparison protects from a case-insensitive collation
  t := fOrm.MultiFieldValues(Table, 'ID,ClientId', Where, Params);
  if t <> nil then
    try
      for row := 1 to t.RowCount do
        if t.GetU(row, 1) = ClientId then
          fOrm.Delete(Table, t.GetAsInt64(row, 0));
    finally
      t.Free;
    end;
end;

function TOAuth2OrmStore.DeleteClient(const ClientId: RawUtf8): boolean;
var
  c: TOrmOAuth2Client;
begin
  c := TOrmOAuth2Client.Create;
  fSafe.WriteLock;
  try
    result := RetrieveBy(c, 'ClientId', ClientId) and
              fOrm.Delete(TOrmOAuth2Client, c.IDValue);
    // its pending authorizations and unused codes: never for a client
    // registered again with the same identifier
    if ClientId <> '' then
    begin
      DeleteOfClient(TOrmOAuth2Pending, ClientId, 'ClientId=?', [ClientId]);
      DeleteOfClient(TOrmOAuth2Code, ClientId, 'ClientId=? and GrantId=?',
        [ClientId, '']);
    end;
  finally
    fSafe.WriteUnLock;
    c.Free;
  end;
end;

function TOAuth2OrmStore.ClientGrants(
  const ClientId: RawUtf8): TRawUtf8DynArray;
var
  g: TOrmOAuth2Grant;
begin
  result := nil;
  if ClientId = '' then
    exit;
  fSafe.ReadLock;
  try
    // the ClientId index of TOrmOAuth2Grant serves this query
    g := TOrmOAuth2Grant.CreateAndFillPrepare(fOrm, 'ClientId=?', [ClientId],
      'Ident,ClientId,Revoked');
    try
      while g.FillOne do
        // the exact comparison protects from a case-insensitive collation
        if (g.ClientId = ClientId) and
           not g.Revoked then
          AddRawUtf8(result, g.Ident);
    finally
      g.Free;
    end;
  finally
    fSafe.ReadUnLock;
  end;
end;

function TOAuth2OrmStore.SubjectGrants(
  const Subject: RawUtf8): TOAuth2GrantDynArray;
var
  g: TOrmOAuth2Grant;
  n: PtrInt;
begin
  result := nil;
  if Subject = '' then
    exit;
  n := 0;
  fSafe.ReadLock;
  try
    // the Subject index of TOrmOAuth2Grant serves this query
    g := TOrmOAuth2Grant.CreateAndFillPrepare(fOrm, 'Subject=?', [Subject]);
    try
      while g.FillOne do
        // the exact comparison protects from a case-insensitive collation
        if (g.Subject = Subject) and
           not g.Revoked then
        begin
          if n = length(result) then
            SetLength(result, NextGrow(n));
          g.ToRecord(result[n]);
          inc(n);
        end;
    finally
      g.Free;
    end;
  finally
    fSafe.ReadUnLock;
  end;
  SetLength(result, n);
end;

procedure TOAuth2OrmStore.TouchClient(const ClientId: RawUtf8; Now: TUnixTime);
var
  c: TOrmOAuth2Client;
begin
  c := TOrmOAuth2Client.Create;
  fSafe.WriteLock;
  try
    if RetrieveBy(c, 'ClientId', ClientId) then
      fOrm.UpdateField(TOrmOAuth2Client, c.IDValue, 'UsedAt', [Now]);
  finally
    fSafe.WriteUnLock;
    c.Free;
  end;
end;

function TOAuth2OrmStore.AddPending(
  const Pending: TOAuth2PendingAuthorization): boolean;
var
  p: TOrmOAuth2Pending;
begin
  p := TOrmOAuth2Pending.Create;
  try
    p.FromRecord(Pending);
    result := AddUnique(p, 'Ident', Pending.Id);
  finally
    p.Free;
  end;
end;

function TOAuth2OrmStore.GetPending(const Id: RawUtf8;
  out Pending: TOAuth2PendingAuthorization): boolean;
var
  p: TOrmOAuth2Pending;
begin
  p := TOrmOAuth2Pending.Create;
  fSafe.ReadLock;
  try
    result := RetrieveBy(p, 'Ident', Id);
    if result then
      p.ToRecord(Pending);
  finally
    fSafe.ReadUnLock;
    p.Free;
  end;
end;

function TOAuth2OrmStore.TakePending(const Id: RawUtf8;
  out Pending: TOAuth2PendingAuthorization): boolean;
var
  p: TOrmOAuth2Pending;
  owner: RawUtf8;
  claimed: boolean;
begin
  result := false;
  p := TOrmOAuth2Pending.Create;
  fSafe.WriteLock;
  try
    if not RetrieveBy(p, 'Ident', Id) or
       not TransactionBegin then
      exit;
    owner := OAuth2RandomToken(16);
    claimed := false;
    try
      claimed := Claim(CLAIM_PENDING + Id, owner, p.ExpiresAt);
      result := claimed and
                fOrm.Delete(TOrmOAuth2Pending, p.IDValue);
    finally
      // also on exception: roll back - if the claim is still there, the ORM
      // has no true transaction: restore the pending row, then unclaim
      result := TransactionEnd(result);
      if claimed and
         not result and
         StillClaimed(CLAIM_PENDING + Id, owner) then
      begin
        if IDBy(TOrmOAuth2Pending, 'Ident', Id) = 0 then
          fOrm.Add(p, true);
        Unclaim(CLAIM_PENDING + Id, owner);
      end;
    end;
    if result then
      p.ToRecord(Pending);
  finally
    fSafe.WriteUnLock;
    p.Free;
  end;
end;

function TOAuth2OrmStore.AddCode(const Code: TOAuth2Code): boolean;
var
  c: TOrmOAuth2Code;
begin
  c := TOrmOAuth2Code.Create;
  try
    c.FromRecord(Code);
    result := AddUnique(c, 'Hash', Code.Hash);
  finally
    c.Free;
  end;
end;

function TOAuth2OrmStore.GetCode(const Hash: RawUtf8;
  out Code: TOAuth2Code): boolean;
var
  c: TOrmOAuth2Code;
begin
  c := TOrmOAuth2Code.Create;
  fSafe.ReadLock;
  try
    result := RetrieveBy(c, 'Hash', Hash);
    if result then
      c.ToRecord(Code);
  finally
    fSafe.ReadUnLock;
    c.Free;
  end;
end;

function TOAuth2OrmStore.ConsumeCode(const Hash, GrantId: RawUtf8;
  KeepUntil: TUnixTime; out UsedBy: RawUtf8): boolean;
var
  c: TOrmOAuth2Code;
  k: TOrmOAuth2Claim;
  expires, previous: TUnixTime;
  claimed: boolean;
begin
  result := false;
  if GrantId = '' then
    exit;
  c := TOrmOAuth2Code.Create;
  fSafe.WriteLock;
  try
    if not RetrieveBy(c, 'Hash', Hash) then
      exit;
    UsedBy := c.GrantId;
    if (UsedBy <> '') or
       not TransactionBegin then
      exit;
    // the claim outlives the code: an unused but claimed code (after a crash
    // without transaction) is expired when its claim is purged
    previous := c.ExpiresAt;
    expires := previous;
    if expires < KeepUntil then
      expires := KeepUntil;
    c.GrantId := GrantId;
    c.ExpiresAt := KeepUntil;
    claimed := false;
    try
      // owned by GrantId - unique to this call - which the losers read below
      claimed := Claim(CLAIM_CODE + Hash, GrantId, expires);
      result := claimed and
                fOrm.Update(c, 'GrantId,ExpiresAt');
    finally
      result := TransactionEnd(result);
      if claimed and
         not result and
         StillClaimed(CLAIM_CODE + Hash, GrantId) then
      begin
        // no true transaction: restore the code as unused, then unclaim
        c.GrantId := '';
        c.ExpiresAt := previous;
        fOrm.Update(c, 'GrantId,ExpiresAt');
        Unclaim(CLAIM_CODE + Hash, GrantId);
      end;
    end;
    if claimed then
      exit;
    // lost to another call, maybe of another process: its grant is in the
    // code once written, and in its claim from the start
    if RetrieveBy(c, 'Hash', Hash) and
       (c.GrantId <> '') then
      UsedBy := c.GrantId
    else
    begin
      k := TOrmOAuth2Claim.Create;
      try
        if RetrieveBy(k, 'Target', CLAIM_CODE + Hash) then
          UsedBy := k.Owner;
      finally
        k.Free;
      end;
    end;
  finally
    fSafe.WriteUnLock;
    c.Free;
  end;
end;

function TOAuth2OrmStore.AddGrant(const Grant: TOAuth2Grant): boolean;
var
  g: TOrmOAuth2Grant;
begin
  g := TOrmOAuth2Grant.Create;
  try
    g.FromRecord(Grant);
    result := AddUnique(g, 'Ident', Grant.Id);
  finally
    g.Free;
  end;
end;

function TOAuth2OrmStore.GetGrant(const Id: RawUtf8;
  out Grant: TOAuth2Grant): boolean;
var
  g: TOrmOAuth2Grant;
begin
  g := TOrmOAuth2Grant.Create;
  fSafe.ReadLock;
  try
    result := RetrieveBy(g, 'Ident', Id);
    if result then
      g.ToRecord(Grant);
  finally
    fSafe.ReadUnLock;
    g.Free;
  end;
end;

function TOAuth2OrmStore.ExtendGrant(const Id: RawUtf8;
  ExpiresAt: TUnixTime): boolean;
var
  g: TOrmOAuth2Grant;
begin
  g := TOrmOAuth2Grant.Create;
  fSafe.WriteLock;
  try
    result := RetrieveBy(g, 'Ident', Id);
    if result and
       (g.ExpiresAt < ExpiresAt) then
      // conditional in the database: never shortened, whoever writes first
      if not fOrm.ExecuteFmt('UPDATE % SET ExpiresAt=? WHERE Ident=? AND ' +
           'ExpiresAt<?', [TOrmOAuth2Grant.SqlTableName],
           [ExpiresAt, Id, ExpiresAt]) then
        // no SQL engine, e.g. the in-memory ORM: guarded by our lock only
        result := fOrm.UpdateField(TOrmOAuth2Grant, g.IDValue,
          'ExpiresAt', [ExpiresAt]);
  finally
    fSafe.WriteUnLock;
    g.Free;
  end;
end;

function TOAuth2OrmStore.RevokeGrant(const Id: RawUtf8): boolean;
var
  g: TOrmOAuth2Grant;
begin
  result := false;
  g := TOrmOAuth2Grant.Create;
  fSafe.WriteLock;
  try
    // the claim is the notification: once there, the revocation was notified
    if not RetrieveBy(g, 'Ident', Id) or
       (IDBy(TOrmOAuth2Claim, 'Target', CLAIM_REVOKE + Id) <> 0) then
      exit;
    // revoked first, out of any transaction: a revocation is never lost -
    // then exactly one of several concurrent calls claims it and returns true;
    // if the claim fails, the grant is revoked, and a retry claims it
    if g.Revoked or
       fOrm.UpdateField(TOrmOAuth2Grant, g.IDValue, 'Revoked', [1]) then
      result := Claim(CLAIM_REVOKE + Id, OAuth2RandomToken(16), g.ExpiresAt);
  finally
    fSafe.WriteUnLock;
    g.Free;
  end;
end;

function TOAuth2OrmStore.AddRefreshToken(
  const Token: TOAuth2RefreshToken): boolean;
var
  t: TOrmOAuth2RefreshToken;
begin
  t := TOrmOAuth2RefreshToken.Create;
  try
    t.FromRecord(Token);
    result := AddUnique(t, 'Hash', Token.Hash);
  finally
    t.Free;
  end;
end;

function TOAuth2OrmStore.GetRefreshToken(const Hash: RawUtf8;
  out Token: TOAuth2RefreshToken): boolean;
var
  t: TOrmOAuth2RefreshToken;
begin
  t := TOrmOAuth2RefreshToken.Create;
  fSafe.ReadLock;
  try
    result := RetrieveBy(t, 'Hash', Hash);
    if result then
      t.ToRecord(Token);
  finally
    fSafe.ReadUnLock;
    t.Free;
  end;
end;

function TOAuth2OrmStore.RotateRefreshToken(const Hash: RawUtf8;
  Now: TUnixTime; const Successor: TOAuth2RefreshToken): boolean;
var
  t, next: TOrmOAuth2RefreshToken;
  owner: RawUtf8;
  claimed, added: boolean;
begin
  result := false;
  if Successor.Hash = '' then
    exit;
  t := TOrmOAuth2RefreshToken.Create;
  next := TOrmOAuth2RefreshToken.Create;
  fSafe.WriteLock;
  try
    // nothing is changed if the successor can't be added
    if not RetrieveBy(t, 'Hash', Hash) or
       (t.UsedAt <> 0) or
       (IDBy(TOrmOAuth2RefreshToken, 'Hash', Successor.Hash) <> 0) or
       not TransactionBegin then
      exit;
    next.FromRecord(Successor);
    owner := OAuth2RandomToken(16);
    claimed := false;
    added := false;
    try
      // the claim decides between concurrent rotations, even across processes
      claimed := Claim(CLAIM_REFRESH + Hash, owner, t.ExpiresAt);
      // the successor is stored before the token is marked as used: no reader
      // ever sees a used token without its successor
      added := claimed and
               (fOrm.Add(next, true) > 0);
      result := added and
                fOrm.UpdateField(TOrmOAuth2RefreshToken, t.IDValue,
                  'UsedAt', [Now]);
    finally
      result := TransactionEnd(result);
      if claimed and
         not result and
         StillClaimed(CLAIM_REFRESH + Hash, owner) then
      begin
        // no true transaction: restore the token as unused, remove the
        // successor (its hash, checked as new, is unique to this call), then
        // unclaim - nobody else could rotate the token while it is claimed
        fOrm.UpdateField(TOrmOAuth2RefreshToken, 'Hash', [Hash],
          'UsedAt', [0]);
        if added then
          fOrm.Delete(TOrmOAuth2RefreshToken, 'Hash=?', [Successor.Hash]);
        Unclaim(CLAIM_REFRESH + Hash, owner);
      end;
    end;
  finally
    fSafe.WriteUnLock;
    next.Free;
    t.Free;
  end;
end;

function TOAuth2OrmStore.LatestGeneration(const GrantId: RawUtf8): integer;
var
  gen: TInt64DynArray;
  i: PtrInt;
begin
  result := 0;
  if GrantId = '' then
    exit;
  // no max(): not supported with a WHERE by every backend (e.g. in-memory) -
  // the (GrantId, Generation) index covers this query, called only to check
  // the grace delay of a reused refresh token
  fSafe.ReadLock;
  try
    fOrm.OneFieldValues(TOrmOAuth2RefreshToken, 'Generation',
      FormatUtf8('GrantId=?', [], [GrantId]), gen);
  finally
    fSafe.ReadUnLock;
  end;
  for i := 0 to high(gen) do
    if gen[i] > result then
      result := gen[i];
end;

procedure TOAuth2OrmStore.PurgeCodes(Now: TUnixTime);
var
  t: TOrmTable;
  row: PtrInt;
  grant: TUnixTime;
begin
  // unused expired codes
  fOrm.Delete(TOrmOAuth2Code, 'ExpiresAt<=? and GrantId=?', [Now, '']);
  // a used code is kept as long as its grant, even extended by refreshes, to
  // detect its replay - then it waits for the current expiry of its grant
  // - an expired grant is never extended: only a live refresh token does it
  t := fOrm.MultiFieldValues(TOrmOAuth2Code, 'ID,GrantId', 'ExpiresAt<=?',
    [Now]);
  if t <> nil then
    try
      for row := 1 to t.RowCount do
      begin
        grant := fOrm.OneFieldValueInt64(TOrmOAuth2Grant, 'ExpiresAt',
          FormatUtf8('Ident=?', [], [t.GetU(row, 1)]));
        if grant > Now then
          fOrm.UpdateField(TOrmOAuth2Code, t.GetAsInt64(row, 0),
            'ExpiresAt', [grant])
        else
          fOrm.Delete(TOrmOAuth2Code, t.GetAsInt64(row, 0));
      end;
    finally
      t.Free;
    end;
end;

procedure TOAuth2OrmStore.PurgeClaims(Now: TUnixTime);
var
  t: TOrmTable;
  row: PtrInt;
  target: RawUtf8;
  grant: TUnixTime;
begin
  // the claim of a revocation lives as long as its grant, even extended: a
  // revocation is notified once
  t := fOrm.MultiFieldValues(TOrmOAuth2Claim, 'ID,Target', 'ExpiresAt<=?',
    [Now]);
  if t <> nil then
    try
      for row := 1 to t.RowCount do
      begin
        target := t.GetU(row, 1);
        if copy(target, 1, length(CLAIM_REVOKE)) <> CLAIM_REVOKE then
          continue;
        grant := fOrm.OneFieldValueInt64(TOrmOAuth2Grant, 'ExpiresAt',
          FormatUtf8('Ident=?', [], [copy(target, length(CLAIM_REVOKE) + 1,
            maxInt)]));
        if grant > Now then
          fOrm.UpdateField(TOrmOAuth2Claim, t.GetAsInt64(row, 0),
            'ExpiresAt', [grant]);
      end;
    finally
      t.Free;
    end;
  fOrm.Delete(TOrmOAuth2Claim, 'ExpiresAt<=?', [Now]);
end;

procedure TOAuth2OrmStore.PurgeClients(Now, IdleClientsBefore: TUnixTime);
var
  t: TOrmTable;
  row: PtrInt;
begin
  // dynamic clients unused since IdleClientsBefore, without a live grant
  t := fOrm.MultiFieldValues(TOrmOAuth2Client, 'ID,ClientId',
    'IsDynamic=? and UsedAt<? and CreatedAt<?',
    [1, IdleClientsBefore, IdleClientsBefore]);
  if t <> nil then
    try
      for row := 1 to t.RowCount do
        if fOrm.OneFieldValueInt64(TOrmOAuth2Grant, 'ID', FormatUtf8(
             'ClientId=? and Revoked=? and ExpiresAt>?', [],
             [t.GetU(row, 1), 0, Now])) = 0 then
          // UsedAt checked again by the DELETE itself: a client touched by
          // another process meanwhile (as before any new grant) is kept
          fOrm.Delete(TOrmOAuth2Client, 'ID=? and UsedAt<?',
            [t.GetAsInt64(row, 0), IdleClientsBefore]);
    finally
      t.Free;
    end;
end;

procedure TOAuth2OrmStore.Purge(Now, IdleClientsBefore: TUnixTime);
begin
  fSafe.WriteLock;
  try
    // same order as TOAuth2MemoryStore: the codes need the grants
    fOrm.Delete(TOrmOAuth2Pending, 'ExpiresAt<=?', [Now]);
    PurgeCodes(Now);
    fOrm.Delete(TOrmOAuth2RefreshToken, 'ExpiresAt<=?', [Now]);
    fOrm.Delete(TOrmOAuth2Grant, 'ExpiresAt<=?', [Now]);
    PurgeClaims(Now);
    if IdleClientsBefore > 0 then
      PurgeClients(Now, IdleClientsBefore);
  finally
    fSafe.WriteUnLock;
  end;
end;


end.
