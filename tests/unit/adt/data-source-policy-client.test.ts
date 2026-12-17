import { readFileSync } from 'node:fs';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AdtApiError } from '../../../src/adt/errors.js';
import { unrestrictedSafetyConfig } from '../../../src/adt/safety.js';
import { logger } from '../../../src/server/logger.js';
import {
  type AcmNode,
  type AcmTables,
  acmPreviewXml,
  acmQuery,
  acmTables,
  addPfcgMapping,
  dd08b,
} from '../../helpers/acm-runtime.js';
import { mockResponse } from '../../helpers/mock-fetch.js';

const mockFetch = vi.fn();
vi.mock('undici', async (importOriginal) => ({
  ...(await importOriginal<typeof import('undici')>()),
  fetch: mockFetch,
}));
const { AdtClient } = await import('../../../src/adt/client.js');
const fixture = (name: string) => readFileSync(new URL(`../../fixtures/xml/${name}.xml`, import.meta.url), 'utf8');
const data = fixture('table-contents');
const catalog = fixture('replacement-catalog-scarr');
const replacement = fixture('replacement-catalog-demo_sumdist');
const graph = fixture('cds-dependency-graph-750');
const viewSources: Record<string, string> = {
  DEMO_CDS_SUMDIST:
    'define view DEMO_CDS_SUMDIST as select from SCARR inner join SPFLI on SCARR.carrid = SPFLI.carrid { key SCARR.carrid }',
  DEMO_CDS_SPFLI_ENTITY: 'define view entity DEMO_CDS_SPFLI_ENTITY as select from SPFLI { key carrid }',
  DEMO_MANAGED_ROOT_PROJ:
    'define root view entity DEMO_MANAGED_ROOT_PROJ as projection on DEMO_MANAGED_ROOT_WAS { key id }',
  DEMO_MANAGED_ROOT_WAS: 'define root view entity DEMO_MANAGED_ROOT_WAS as select from DEMO_TAB_ROOT_3 { key id }',
  ZARC1_SET_LEGACY_DEMO:
    'define view ZARC1_SET_LEGACY_DEMO as select from SCARR { carrid } union select from SPFLI { carrid } union select from SFLIGHT { carrid }',
};
const calls = [
  ['SAPQuery', (c: InstanceType<typeof AdtClient>) => c.runQuery('SELECT * FROM SCARR')],
  ['TABLE_QUERY', (c: InstanceType<typeof AdtClient>) => c.runTableQuery('SCARR')],
  ['TABLE_CONTENTS', (c: InstanceType<typeof AdtClient>) => c.getTableContents('SCARR')],
] as const;
const posts = () => mockFetch.mock.calls.filter(([, opts]) => opts.method === 'POST');
const appPosts = () =>
  posts().filter(
    ([, opts]) => !/FROM (DD02L AS d|ACM|DD08B|DDLDEPENDENCY|DDDDLSRC|DD26S|DD27S)/.test(String(opts.body)),
  );
const acmPosts = () => posts().filter(([, opts]) => /^SELECT .* FROM (ACM|DD08B)/s.test(String(opts.body)));
function client(blockedDataSources = ['USR02'], maxDataPreviewResponseBytes = 2 * 1024 * 1024) {
  const c = new AdtClient({
    baseUrl: 'http://sap:8000',
    safety: { ...unrestrictedSafetyConfig(), blockedDataSources },
    maxDataPreviewResponseBytes,
  });
  // 750 discovery has structures but lacks the canonical table source collection.
  c.http.setDiscoveryMap(new Map([['/sap/bc/adt/ddic/structures', ['text/plain']]]));
  return c;
}

let catalogBody: string;
let catalogStatus: number;
let graphBody: string;
let activeDdlBody: string | undefined;
let activeDdlStatus: number;
let activeDdlMetadataLink: string;
beforeEach(() => {
  catalogBody = catalog;
  catalogStatus = 200;
  graphBody = graph;
  activeDdlBody = undefined;
  activeDdlStatus = 200;
  activeDdlMetadataLink = '';
  mockFetch.mockReset();
  mockFetch.mockImplementation(async (url: string, opts: RequestInit) => {
    const path = String(url);
    if (path.includes('/repository/informationsystem/search')) {
      const name = new URL(path).searchParams.get('query') ?? 'SCARR';
      return mockResponse(
        200,
        `<adtcore:objectReferences xmlns:adtcore="http://www.sap.com/adt/core"><adtcore:objectReference adtcore:uri="/sap/bc/adt/ddic/tables/${name}" adtcore:type="TABL/DT" adtcore:name="${name} (Database Table)"/></adtcore:objectReferences>`,
      );
    }
    if (path.includes('/graphdata')) return mockResponse(200, graphBody);
    if (path.includes('/ddic/ddl/sources/') && path.includes('?version=active') && !path.includes('/source/main')) {
      const name = decodeURIComponent(new URL(path).pathname.split('/').at(-1)!).toUpperCase();
      return mockResponse(
        200,
        `<ddl:ddlSource xmlns:ddl="http://www.sap.com/adt/ddic/ddlsources" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:name="${name}" adtcore:type="DDLS/DF" adtcore:version="active">${activeDdlMetadataLink}</ddl:ddlSource>`,
      );
    }
    if (path.includes('/ddic/ddl/sources/') && path.includes('/source/main')) {
      const name = decodeURIComponent(new URL(path).pathname.split('/').at(-3)!);
      const body = activeDdlBody ?? viewSources[name.toUpperCase()];
      return mockResponse(body === undefined ? 404 : activeDdlStatus, body ?? '');
    }
    if (opts.method === 'POST') {
      const isCatalog = String(opts.body).includes('FROM DD02L AS d');
      const requestedTable = String(opts.body).match(/d~TABNAME = '([^']+)'/)?.[1];
      const body =
        isCatalog && catalogBody === replacement && requestedTable !== 'DEMO_SUMDIST'
          ? catalog.replaceAll('SCARR', requestedTable ?? '')
          : catalogBody;
      return mockResponse(isCatalog ? catalogStatus : 200, isCatalog ? body : data);
    }
    return mockResponse(200, '', { 'x-csrf-token': 'TOKEN' });
  });
});

describe('catalog replacement policy through the real client', () => {
  it.each(calls)('authorizes %s without the 752 table-source resource', async (_, call) => {
    const audit = vi.spyOn(logger, 'emitAudit');
    await expect(call(client())).resolves.toMatchObject({ columns: ['MANDT', 'MTEXT', 'LOGSYS'] });
    expect(posts()).toHaveLength(2);
    expect(String(posts()[0]?.[0])).toContain('rowNumber=2');
    expect(posts()[0]?.[1].body).toContain("d~TABNAME = 'SCARR' AND d~AS4LOCAL = 'A'");
    expect(mockFetch.mock.calls.some(([url]) => String(url).includes('/source/main'))).toBe(false);
    const decisions = audit.mock.calls.filter(([event]) => event.event === 'data_source_policy_decision');
    expect(decisions).toHaveLength(1);
    expect(decisions[0]?.[0]).toMatchObject({ decision: 'allow' });
    expect(decisions[0]?.[0]).not.toHaveProperty('executed');
    audit.mockRestore();
  });

  it('permits fixed catalog metadata under Query without granting FreeSQL', async () => {
    const c = new AdtClient({
      baseUrl: 'http://sap:8000',
      safety: { ...unrestrictedSafetyConfig(), allowFreeSQL: false, blockedDataSources: ['USR02'] },
    });
    await expect(c.runTableQuery('SCARR')).resolves.toBeDefined();
    await expect(c.runQuery('SELECT * FROM SCARR')).rejects.toThrow();
    expect(posts()).toHaveLength(2);
  });

  it('caps TABLE_QUERY rows locally when SAP includes a lookahead row', async () => {
    const result = await client().runTableQuery('SCARR', { maxRows: 1 });
    expect(result.rows).toEqual([{ MANDT: '001', MTEXT: 'Production', LOGSYS: 'PRODCLNT001' }]);
    expect(posts()).toHaveLength(2);
    expect(String(appPosts()[0]?.[0])).toContain('rowNumber=1');
  });

  it.each([['SCARR'], ['DD02L'], ['DDLDEPENDENCY']])('does not read blocked catalog or root %s', async (blocked) => {
    const audit = vi.spyOn(logger, 'emitAudit');
    try {
      await expect(client([blocked]).runTableQuery('SCARR')).rejects.toMatchObject({
        code: 'DATA_SOURCE_BLOCKED',
        matchedSource: blocked,
      });
      expect(posts()).toHaveLength(0);
      if (blocked === 'SCARR') expect(mockFetch).not.toHaveBeenCalled();
      const decisions = audit.mock.calls.filter(([event]) => event.event === 'data_source_policy_decision');
      expect(decisions).toHaveLength(1);
      expect(decisions[0]?.[0]).toMatchObject({ decision: 'deny', executed: false });
    } finally {
      audit.mockRestore();
    }
  });

  it('does not claim data submission when the application POST fails after an allow decision', async () => {
    const audit = vi.spyOn(logger, 'emitAudit');
    const originalFetch = mockFetch.getMockImplementation()!;
    mockFetch.mockImplementation(async (url: string, opts: RequestInit) => {
      if (opts.method === 'POST' && !String(opts.body).includes('FROM DD02L AS d')) {
        return mockResponse(400, 'SAP rejected the application query');
      }
      return originalFetch(url, opts);
    });
    try {
      await expect(client().runTableQuery('SCARR')).rejects.toBeInstanceOf(AdtApiError);
      expect(appPosts()).toHaveLength(1);
      const decisions = audit.mock.calls.filter(([event]) => event.event === 'data_source_policy_decision');
      expect(decisions).toHaveLength(1);
      expect(decisions[0]?.[0]).toMatchObject({ decision: 'allow' });
      expect(decisions[0]?.[0]).not.toHaveProperty('executed');
    } finally {
      audit.mockRestore();
    }
  });

  it('audits every parsed batch root when a later root is blocked', async () => {
    const audit = vi.spyOn(logger, 'emitAudit');
    try {
      await expect(
        client(['USR02']).runQueryBatch(['SELECT * FROM SCARR', 'SELECT * FROM USR02']),
      ).rejects.toMatchObject({ code: 'DATA_SOURCE_BLOCKED' });
      expect(posts()).toHaveLength(0);
      const decision = audit.mock.calls.find(([event]) => event.event === 'data_source_policy_decision')?.[0];
      expect(decision).toMatchObject({ decision: 'deny', directRoots: ['SCARR', 'USR02'], executed: false });
    } finally {
      audit.mockRestore();
    }
  });

  it.each([
    [403, 'DATA_LINEAGE_UNRESOLVED'],
    [404, 'DATA_POLICY_UNAVAILABLE'],
  ])('refuses catalog HTTP %s before the requested query', async (status, code) => {
    catalogStatus = Number(status);
    catalogBody = 'SECRET SAP diagnostic';
    const result = client().runTableQuery('SCARR');
    await expect(result).rejects.toMatchObject({ code });
    await expect(result).rejects.not.toThrow(/SECRET/);
    expect(appPosts()).toHaveLength(0);
  });

  it('follows the SQL-view -> DDLS mapping into the 750 dependency graph', async () => {
    catalogBody = replacement;
    await expect(client(['SPFLI']).runTableQuery('DEMO_SUMDIST')).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      matchedSource: 'SPFLI',
    });
    expect(mockFetch.mock.calls.find(([url]) => String(url).includes('/graphdata'))?.[0]).toContain(
      'ddlsourceName=DEMO_CDS_SUMDIST',
    );
    expect(appPosts()).toHaveLength(0);
  });

  it('refuses a conversion function found in the active CDS source', async () => {
    catalogBody = replacement;
    activeDdlBody = 'define view DEMO_CDS_SUMDIST as select from SCARR { currency_conversion( amount => 1 ) }';
    await expect(client(['TCURR']).runTableQuery('DEMO_SUMDIST')).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining('implicit data dependencies'),
    });
    expect(appPosts()).toHaveLength(0);
  });

  it('refuses an unreviewed CDS scalar function before application data is read', async () => {
    catalogBody = replacement;
    activeDdlBody = 'define view DEMO_CDS_SUMDIST as select from SCARR { z_read_hidden_table( CARRID ) }';
    await expect(client(['USR02']).runTableQuery('DEMO_SUMDIST')).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining('unverified function Z_READ_HIDDEN_TABLE'),
    });
    expect(appPosts()).toHaveLength(0);
  });

  it('accepts a legacy CDS field-list declaration on 750', async () => {
    catalogBody = replacement;
    activeDdlBody =
      'define view DEMO_CDS_SUMDIST (client, carrname, distid, sum_distance) as select from SCARR { key CARRID }';
    await expect(client(['USR02']).runTableQuery('DEMO_SUMDIST')).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
  });

  it('accepts an enumeration annotation value written as a literal', async () => {
    catalogBody = replacement;
    activeDdlBody = [
      "@AccessControl.personalData.blocking: #('TRANSACTIONAL_DATA')",
      '@Metadata.allowExtensions: true',
      'define view DEMO_CDS_SUMDIST as select from SCARR { key CARRID }',
    ].join('\n');
    await expect(client(['USR02']).runTableQuery('DEMO_SUMDIST')).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
  });

  it.each([
    ['whitespace', ' \r\n '],
    ['comment', '// define view DEMO_CDS_SUMDIST as select from SCARR { key CARRID }'],
    ['annotation literal', "@EndUserText.label: 'define view DEMO_CDS_SUMDIST as select from SCARR'"],
    ['metadata XML', '<ddlSource name="DEMO_CDS_SUMDIST"/>'],
    ['another view', 'define view ZOTHER as select from SCARR { key CARRID }'],
    ['generated SQL name', 'define view DEMO_CDS_SUDI as select from SCARR { key CARRID }'],
    ['extension', 'extend view DEMO_CDS_SUMDIST with ZEXTRA { CARRID }'],
    ['incomplete identifier', 'define view DEMO_CDS_SUMDISTAS'],
    [
      'unbalanced annotation',
      '@ObjectModel.usageType: [{] define view DEMO_CDS_SUMDIST as select from SCARR { key CARRID }',
    ],
    [
      'unterminated literal enumeration',
      "@AccessControl.personalData.blocking: #('A' define view DEMO_CDS_SUMDIST as select from SCARR { key CARRID }",
    ],
  ])('refuses a source response containing %s before the application query', async (_, source) => {
    catalogBody = replacement;
    activeDdlBody = source;
    await expect(client().runTableQuery('DEMO_SUMDIST')).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      executed: false,
    });
    expect(appPosts()).toHaveLength(0);
  });

  it('refuses a partial HTTP source response even when it contains the expected declaration', async () => {
    catalogBody = replacement;
    activeDdlStatus = 206;
    await expect(client().runTableQuery('DEMO_SUMDIST')).rejects.toMatchObject({ code: 'DATA_LINEAGE_UNRESOLVED' });
    expect(appPosts()).toHaveLength(0);
  });

  it('matches a namespaced classic entity independently of its DDLS and SQL view names', async () => {
    catalogBody = replacement;
    graphBody = graph.replace('key="ENTITY_NAME">demo_cds_sumdist', 'key="ENTITY_NAME">/ARC/Flights');
    activeDdlBody = [
      "@EndUserText.label: 'Flights (demo)'",
      '@UI.presentationVariant: [{',
      "  sortOrder: [{ by: 'Carrier', direction: #ASC }]",
      '}]',
      'view /arc/Flights (carrier) as select from SCARR { key CARRID }',
    ].join('\n');
    await expect(client().runTableQuery('DEMO_SUMDIST')).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
    activeDdlBody = 'define view DEMO_CDS_SUMDIST as select from SCARR { key CARRID }';
    await expect(client().runTableQuery('DEMO_SUMDIST')).rejects.toMatchObject({ code: 'DATA_LINEAGE_UNRESOLVED' });
    expect(appPosts()).toHaveLength(1);
  });

  it('requires the graph to identify its CDS entity separately from the DDLS name', async () => {
    catalogBody = replacement;
    graphBody = graph.replace('key="ENTITY_NAME">demo_cds_sumdist', 'key="ENTITY_NAME">');
    await expect(client().runTableQuery('DEMO_SUMDIST')).rejects.toMatchObject({ code: 'DATA_LINEAGE_UNRESOLVED' });
    expect(appPosts()).toHaveLength(0);
  });

  it('accepts grouped CDS conditions as syntax rather than callable functions', async () => {
    catalogBody = replacement;
    activeDdlBody =
      "define view DEMO_CDS_SUMDIST as select from SCARR { key CARRID } where ( CARRID = 'LH' and ( MANDT = '001' or MANDT = '002' ) )";
    await expect(client(['USR02']).runTableQuery('DEMO_SUMDIST')).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
  });

  it('accepts parenthesized CASE branches as syntax', async () => {
    catalogBody = replacement;
    activeDdlBody =
      "define view DEMO_CDS_SUMDIST as select from SCARR { key CARRID, case when ( CARRID = 'LH' ) then ( 'X' ) else ( 'Y' ) end as flag }";
    await expect(client(['USR02']).runTableQuery('DEMO_SUMDIST')).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
  });

  it('accepts a grouped UNION ALL branch as syntax', async () => {
    catalogBody = replacement;
    activeDdlBody =
      'define view DEMO_CDS_SUMDIST as select from SCARR { key CARRID } union all ( select from SPFLI { key CARRID } )';
    await expect(client(['USR02']).runTableQuery('DEMO_SUMDIST')).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
  });

  it('ignores inactive CDS comments and literals but sees a call split by a comment', async () => {
    catalogBody = replacement;
    activeDdlBody =
      "// currency_conversion(\ndefine view DEMO_CDS_SUMDIST as select from SCARR { 'z_read_hidden_table(' as note, lower( CARRID ) as id }";
    await expect(client(['USR02']).runTableQuery('DEMO_SUMDIST')).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
    activeDdlBody =
      'define view DEMO_CDS_SUMDIST as select from SCARR { z_read_hidden_table /*hidden*/ ( CARRID ) as id }';
    await expect(client(['USR02']).runTableQuery('DEMO_SUMDIST')).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining('Z_READ_HIDDEN_TABLE'),
    });
    expect(appPosts()).toHaveLength(1);
  });

  it('rejects a namespaced scalar call even when its suffix is a safe built-in name', async () => {
    catalogBody = replacement;
    activeDdlBody = 'define view DEMO_CDS_SUMDIST as select from SCARR { /123/LOWER( CARRID ) as id }';
    await expect(client(['USR02']).runTableQuery('DEMO_SUMDIST')).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining('/123/LOWER'),
    });
    expect(appPosts()).toHaveLength(0);
  });

  it('refuses CDS extensions advertised by active DDLS metadata', async () => {
    catalogBody = replacement;
    activeDdlMetadataLink =
      '<atom:link rel="http://www.sap.com/adt/relations/ddic/ddl/extendedView" href="source/main#name=DEMO_CDS_SUMDIST"/>';
    await expect(client(['USR02']).runTableQuery('DEMO_SUMDIST')).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining('extension outside the SQL graph'),
    });
    expect(appPosts()).toHaveLength(0);
  });

  it('refuses a CDS graph whose DDLS URI does not identify its node', async () => {
    catalogBody = replacement;
    graphBody = graph.replace('/sources/demo_cds_sumdist/', '/sources/other_ddls/');
    await expect(client(['USR02']).runTableQuery('DEMO_SUMDIST')).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining('no verified DDLS source identity'),
    });
    expect(appPosts()).toHaveLength(0);
  });

  it('refuses unavailable active CDS source content', async () => {
    catalogBody = replacement;
    activeDdlStatus = 403;
    await expect(client(['USR02']).runTableQuery('DEMO_SUMDIST')).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
    });
    expect(appPosts()).toHaveLength(0);
  });

  it('selects the physical container in the one catalog query', async () => {
    await client().runTableQuery('SCARR');
    expect(posts()[0]?.[1].body).toContain('d~SQLTAB');
  });

  it('authorizes a cluster table through its unblocked container', async () => {
    catalogBody = fixture('replacement-catalog-bseg-cluster');
    await expect(client(['BSEC']).runTableQuery('BSEG')).resolves.toBeDefined();
    expect(posts()).toHaveLength(2);
    expect(mockFetch.mock.calls.some(([url]) => String(url).includes('/graphdata'))).toBe(false);
  });

  it('denies a cluster table whose container is blocked before the application query', async () => {
    catalogBody = fixture('replacement-catalog-bseg-cluster');
    await expect(client(['RFBLG']).runTableQuery('BSEG')).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      matchedSource: 'RFBLG',
      sourcePath: ['BSEG', 'RFBLG'],
    });
    expect(appPosts()).toHaveLength(0);
  });

  it('keeps active DDLS reads out of the caller result budget', async () => {
    catalogBody = replacement;
    activeDdlBody = `define view DEMO_CDS_SUMDIST as select from SCARR { key CARRID } // ${'x'.repeat(50_000)}`;
    await expect(client(['USR02'], 51_000).runTableQuery('DEMO_SUMDIST')).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
  });

  it('counts catalog and application bytes in one cumulative budget', async () => {
    const limit = Math.max(Buffer.byteLength(catalog), Buffer.byteLength(data)) + 1;
    await expect(client(['USR02'], limit).runTableQuery('SCARR')).rejects.toThrow(/limit|budget|large/i);
    expect(posts()).toHaveLength(2);
  });

  it('fails closed on malformed catalog XML without running the application query', async () => {
    catalogBody = '<broken/>';
    await expect(client().runTableQuery('SCARR')).rejects.toMatchObject({ code: 'DATA_LINEAGE_UNRESOLVED' });
    expect(appPosts()).toHaveLength(0);
  });

  it.each([
    ['SAPQuery', (c: InstanceType<typeof AdtClient>) => c.runQuery('SELECT * FROM DEMO_ANALYTICAL_QUERY', 1)],
    ['TABLE_QUERY', (c: InstanceType<typeof AdtClient>) => c.runTableQuery('DEMO_ANALYTICAL_QUERY', { maxRows: 1 })],
    ['TABLE_CONTENTS', (c: InstanceType<typeof AdtClient>) => c.getTableContents('DEMO_ANALYTICAL_QUERY', 1)],
  ] as const)('denies a live empty DB_EXISTS before any %s data POST', async (_, call) => {
    const c = client();
    vi.spyOn(c, 'searchObject').mockResolvedValue([
      {
        objectName: 'DEMO_ANALYTICAL_QUERY',
        objectType: 'STOB/DO',
        uri: '/sap/bc/adt/ddic/ddl/sources/demo_analytical_query/source/main#name=DEMO_ANALYTICAL_QUERY',
        packageName: 'SABAP_DEMOS_SALES',
        description: '',
      },
    ]);
    const fallback = mockFetch.getMockImplementation()!;
    mockFetch.mockImplementation(async (url: string, opts: RequestInit) =>
      String(url).includes('/graphdata')
        ? mockResponse(200, fixture('cds-dependency-graph-758-analytical-query'))
        : fallback(url, opts),
    );
    await expect(call(c)).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: 'dependency DEMO_ANALYTICAL_QUERY is not active in the database',
    });
    expect(posts()).toHaveLength(0);
  });
});

describe.each([
  ['DEMO_CDS_SPFLI_ENTITY', 'SPFLI', 'cds-dependency-graph-758-view-entity', ['DEMO_CDS_SPFLI_ENTITY', 'SPFLI']],
  [
    'DEMO_MANAGED_ROOT_PROJ',
    'DEMO_TAB_ROOT_3',
    'cds-dependency-graph-758-projection',
    ['DEMO_MANAGED_ROOT_PROJ', 'DEMO_MANAGED_ROOT_WAS', 'DEMO_TAB_ROOT_3'],
  ],
] as const)('view-entity lineage through the real client: %s', (name, table, graphFixture, sourcePath) => {
  beforeEach(() => {
    const fallback = mockFetch.getMockImplementation()!;
    catalogBody = catalog.replaceAll('SCARR', table);
    mockFetch.mockImplementation(async (url: string, opts: RequestInit) => {
      if (String(url).includes('/repository/informationsystem/search')) {
        const uri = `/sap/bc/adt/ddic/ddl/sources/${name.toLowerCase()}`;
        return mockResponse(
          200,
          `<adtcore:objectReferences xmlns:adtcore="http://www.sap.com/adt/core">` +
            `<adtcore:objectReference adtcore:uri="${uri}/source/main#name=${name.toLowerCase()}" adtcore:type="STOB/DO" adtcore:name="${name}"/>` +
            `<adtcore:objectReference adtcore:uri="${uri}" adtcore:type="DDLS/DF" adtcore:name="${name}"/>` +
            `<adtcore:objectReference adtcore:uri="/sap/bc/adt/acm/dcl/sources/${name.toLowerCase()}" adtcore:type="DCLS/DL" adtcore:name="${name}"/>` +
            `</adtcore:objectReferences>`,
        );
      }
      if (String(url).includes('/graphdata')) return mockResponse(200, fixture(graphFixture));
      return fallback(url, opts);
    });
  });

  it('authorizes one query after traversing the graph and checking its terminal table', async () => {
    const audit = vi.spyOn(logger, 'emitAudit');
    try {
      await expect(client().runQuery(`SELECT * FROM ${name}`, 1)).resolves.toBeDefined();
      expect(posts()).toHaveLength(2);
      expect(appPosts()).toHaveLength(1);
      expect(appPosts()[0]?.[1].body).toBe(`SELECT * FROM ${name}`);
      expect(audit).toHaveBeenCalledWith(
        expect.objectContaining({
          event: 'data_source_policy_decision',
          decision: 'allow',
          metadataRequests: sourcePath.length * 2 + 1,
          graphNodes: sourcePath.length,
        }),
      );
      // No advertised graph MIME: the existing v3 probe still works unchanged.
      expect(mockFetch.mock.calls.find(([url]) => String(url).includes('/graphdata'))?.[0]).toContain(
        'addMetrics=false',
      );
    } finally {
      audit.mockRestore();
    }
  });

  if (name === 'DEMO_MANAGED_ROOT_PROJ') {
    it('refuses conflicting entity identities for an already inspected DDLS in the same graph', async () => {
      const conflicting = fixture(graphFixture)
        .replace('/sources/demo_managed_root_was"', '/sources/demo_managed_root_proj"')
        .replace('adtcore:name="DEMO_MANAGED_ROOT_WAS"', 'adtcore:name="DEMO_MANAGED_ROOT_PROJ"');
      const fallback = mockFetch.getMockImplementation()!;
      mockFetch.mockImplementation(async (url: string, opts: RequestInit) =>
        String(url).includes('/graphdata') ? mockResponse(200, conflicting) : fallback(url, opts),
      );
      await expect(client().runQuery(`SELECT * FROM ${name}`, 1)).rejects.toMatchObject({
        code: 'DATA_LINEAGE_UNRESOLVED',
        reason: expect.stringContaining('consistent entity'),
      });
      expect(mockFetch.mock.calls.filter(([url]) => String(url).includes('/source/main?version=active'))).toHaveLength(
        1,
      );
      expect(appPosts()).toHaveLength(0);
    });

    it('does not misclassify a graph-proven parameterized FROM operand as a scalar function', async () => {
      const fallback = mockFetch.getMockImplementation()!;
      mockFetch.mockImplementation(async (url: string, opts: RequestInit) =>
        String(url).includes('/sources/DEMO_MANAGED_ROOT_PROJ/source/main')
          ? mockResponse(
              200,
              'define view entity DEMO_MANAGED_ROOT_PROJ as select from DEMO_MANAGED_ROOT_WAS ( p_distance_l: 12 ) { key ID }',
            )
          : fallback(url, opts),
      );
      await expect(client().runQuery('SELECT * FROM DEMO_MANAGED_ROOT_PROJ', 1)).resolves.toBeDefined();
      expect(appPosts()).toHaveLength(1);
    });
  }

  it('denies a blocked descendant before any catalog or application POST', async () => {
    const audit = vi.spyOn(logger, 'emitAudit');
    try {
      await expect(client([table]).runQuery(`SELECT * FROM ${name}`, 1)).rejects.toMatchObject({
        code: 'DATA_SOURCE_BLOCKED',
        matchedSource: table,
        sourcePath,
      });
      expect(posts()).toHaveLength(0);
      expect(audit).toHaveBeenCalledWith(
        expect.objectContaining({
          event: 'data_source_policy_decision',
          decision: 'deny',
          graphNodes: sourcePath.length,
        }),
      );
    } finally {
      audit.mockRestore();
    }
  });

  if (name === 'DEMO_MANAGED_ROOT_PROJ') {
    it('inspects a nested CDS source and refuses its implicit dependency', async () => {
      const fallback = mockFetch.getMockImplementation()!;
      mockFetch.mockImplementation(async (url: string, opts: RequestInit) =>
        String(url).includes('/sources/DEMO_MANAGED_ROOT_WAS/source/main')
          ? mockResponse(
              200,
              'define view entity DEMO_MANAGED_ROOT_WAS as select from DEMO_TAB_ROOT_3 { unit_conversion( quantity => 1 ) }',
            )
          : fallback(url, opts),
      );
      await expect(client(['T006']).runQuery(`SELECT * FROM ${name}`, 1)).rejects.toMatchObject({
        code: 'DATA_LINEAGE_UNRESOLVED',
        reason: expect.stringContaining('implicit data dependencies'),
      });
      expect(
        mockFetch.mock.calls.some(([url]) => String(url).includes('/sources/DEMO_MANAGED_ROOT_WAS/source/main')),
      ).toBe(true);
      expect(appPosts()).toHaveLength(0);
    });
  }
});

describe('entry-level CDS access control through the real client', () => {
  // Live 816 lists every access-controlled DDLS of the graph in one tree under the root. SAP applies
  // only the entry entity's access control (ABENCDS_ACCESS_CONTROL), so only that entry refuses.
  const live = fixture('cds-dependency-graph-816-view-entity');
  const treeStart = live.indexOf('<abapsource:elementInfo adtcore:name="RELATED_OBJECTS_TREE">');
  const entryStart = live.indexOf(
    '<abapsource:elementInfo adtcore:uri="/sap/bc/adt/ddic/ddl/sources/z_ve_interface"',
    treeStart,
  );
  const entry = live.slice(
    entryStart,
    live.indexOf('<abapsource:elementInfo', live.indexOf('/acm/dcl/sources/z_ve_interface')),
  );
  const withDcl = (xml: string, ddls: string[]) => {
    const tree = `${live.slice(treeStart, entryStart)}${ddls.map((name) => entry.replace(/z_ve_interface/gi, name)).join('')}</abapsource:elementInfo>`;
    const end = xml.lastIndexOf('</abapsource:elementInfo>');
    return `${xml.slice(0, end)}${tree}${xml.slice(end)}`;
  };
  const namespaced = fixture('cds-dependency-graph-758-projection')
    .replace(/(?<!sources\/)demo_managed_root_(proj|was)/gi, (name) => `/ARC/${name.toUpperCase()}`)
    .replace(/sources\/demo_managed_root_(proj|was)/g, 'sources/%2farc%2fdemo_managed_root_$1');
  const shapes = [
    [
      'DEMO_MANAGED_ROOT_PROJ',
      fixture('cds-dependency-graph-758-projection'),
      ['demo_managed_root_was'],
      'DEMO_TAB_ROOT_3',
    ],
    [
      'ZARC1_SET_DEMO',
      fixture('cds-dependency-graph-758-union-nested-view'),
      ['demo_cds_intersect', 'demo_cds_spfli_entity'],
      'SFLIGHT',
    ],
    ['/ARC/DEMO_MANAGED_ROOT_PROJ', namespaced, ['%2farc%2fdemo_managed_root_was'], 'DEMO_TAB_ROOT_3'],
  ] as const;

  /** `targets` maps further CDS entities, such as access-control path targets, to their graphs. */
  function dclClient(
    root: string,
    graphXml: string,
    blocked: string[],
    acm: AcmTables = {},
    acmStatus = 200,
    targets: Record<string, string> = {},
  ) {
    const c = client(blocked);
    vi.spyOn(c, 'searchObject').mockImplementation(async (name: string) =>
      name === root || targets[name]
        ? [
            {
              objectName: name,
              objectType: 'STOB/DO',
              uri: `/sap/bc/adt/ddic/ddl/sources/${encodeURIComponent(name.toLowerCase())}/source/main#name=${name}`,
              packageName: '$TMP',
              description: '',
            },
          ]
        : [],
    );
    catalogBody = replacement;
    const fallback = mockFetch.getMockImplementation()!;
    mockFetch.mockImplementation(async (url: string, opts: RequestInit) => {
      const path = String(url);
      if (path.includes('/graphdata')) {
        const ddls = new URL(path).searchParams.get('ddlsourceName') ?? '';
        return mockResponse(200, targets[ddls] ?? graphXml);
      }
      if (/^SELECT .* FROM (ACM|DD08B)/s.test(String(opts.body))) {
        return mockResponse(acmStatus, acmPreviewXml(acmQuery(acm, String(opts.body))));
      }
      if (!path.includes('/source/main')) return fallback(url, opts);
      const name = decodeURIComponent(new URL(path).pathname.split('/').at(-3)!).toUpperCase();
      return mockResponse(200, `define view entity ${name} as select from SPFLI { key carrid }`);
    });
    return c;
  }

  it.each(shapes)('allows %s when only nested views carry an access control', async (root, xml, nested) => {
    await expect(
      dclClient(root, withDcl(xml, [...nested]), ['USR02']).runQuery(`SELECT * FROM ${root}`, 1),
    ).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
    expect(appPosts()[0]?.[1].body).toBe(`SELECT * FROM ${root}`);
  });

  it.each(shapes)('refuses %s when the entry entity carries an access control', async (root, xml, nested) => {
    const own = encodeURIComponent(root.toLowerCase());
    const c = dclClient(root, withDcl(xml, [...nested, own]), ['USR02']);
    await expect(c.runQuery(`SELECT * FROM ${root}`, 1)).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining('access-control predicate lineage of the entry entity'),
    });
    await expect(c.getTableContents(root, 1)).rejects.toMatchObject({ code: 'DATA_LINEAGE_UNRESOLVED' });
    expect(appPosts()).toHaveLength(0);
  });

  // The root's merged ACM runtime condition decides; the tree helper mirrors the live 816 table shapes.
  const own = (root: string, xml: string, nested: readonly string[]) =>
    withDcl(xml, [...nested, encodeURIComponent(root.toLowerCase())]);

  it.each(shapes)('allows %s when its entry access control reads only own elements', async (root, xml, nested) => {
    const c = dclClient(root, own(root, xml, nested), ['USR02'], acmTables(root));
    await expect(c.runQuery(`SELECT * FROM ${root}`, 1)).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
    expect(acmPosts()).toHaveLength(9);
    for (const [, opts] of acmPosts()) expect(String(opts.body)).not.toMatch(/JOIN|~/);
    expect(acmPosts()[0]?.[1].body).toBe(
      `SELECT ID, ACM_OPERATION, MASKING_ELEMENT, FUNCTIONAL_GRANT, ERRONEOUS_DCL_EXISTS, CHANGED_AT FROM ACMRTHEADER WHERE ACM_RESOURCE = '${root}'`,
    );
  });

  it.each(shapes)(
    'still denies a blocked table under a whitelisted entry condition in %s',
    async (root, xml, nested, table) => {
      const c = dclClient(root, own(root, xml, nested), [table], acmTables(root));
      await expect(c.runQuery(`SELECT * FROM ${root}`, 1)).rejects.toMatchObject({ code: 'DATA_SOURCE_BLOCKED' });
      expect(posts()).toHaveLength(0);
    },
  );

  // Recorded 816 shapes: the `_Supplier` leaf of I_JournalEntryItem (own role) and of
  // I_OperationalAcctgDocItem (inherited from I_GLAccountLineItem), and the DD08B rows of each entity.
  const entityGraph = (entity: string, table: string) =>
    fixture('cds-dependency-graph-758-view-entity')
      .replace(/demo_cds_spfli_entity/g, entity.toLowerCase())
      .replace(/DEMO_CDS_SPFLI_ENTITY/g, entity)
      .replace(/spfli/g, table.toLowerCase())
      .replace(/SPFLI/g, table)
      .replace('AC_STATE">NONE<', 'AC_STATE">DEFINED<');
  const supplierLeaf: AcmNode = {
    path: 'PATHVIEW',
    aspect: 'PFCG_AUTH',
    op: '?=',
    cond: "( _SUPPLIER.AUTHORIZATIONGROUP ) ?= ASPECT PFCG_AUTH( F_BKPF_BEK, BRGRU, ACTVT = '03' )",
  };
  const companyLeaf: AcmNode = {
    path: 'FIELDVIEW',
    aspect: 'PFCG_AUTH',
    op: '=',
    cond: "( COMPANYCODE ) = ASPECT PFCG_AUTH( F_BKPF_BUK, BUKRS, ACTVT = '03' )",
  };
  const lineItem = (entity: string, sourceTarget?: string) => {
    const tables = acmTables(entity, [{ logic: 'AND', arity: 2 }, companyLeaf, supplierLeaf]);
    tables.DD08B = [dd08b(entity, '_CUSTOMER', 'I_CUSTOMER'), dd08b(entity, '_SUPPLIER', 'I_SUPPLIER')];
    // The inheritance source may name another target; only the entry entity's association counts.
    if (sourceTarget) tables.DD08B.push(dd08b('I_GLACCOUNTLINEITEM', '_SUPPLIER', sourceTarget));
    return tables;
  };
  const pathClient = (
    entity: string,
    blocked: string[],
    tables: AcmTables,
    supplier = entityGraph('I_SUPPLIER', 'LFA1'),
  ) =>
    dclClient(entity, entityGraph(entity, 'ACDOCA'), blocked, tables, 200, {
      I_SUPPLIER: supplier,
      I_CLEAN: entityGraph('I_CLEAN', 'T001'),
    });

  it.each([
    ['I_JOURNALENTRYITEM', undefined],
    ['I_OPERATIONALACCTGDOCITEM', 'I_CLEAN'],
  ] as const)('refuses %s when its _Supplier path reads a blocked table', async (entity, sourceTarget) => {
    const c = pathClient(entity, ['LFA1'], lineItem(entity, sourceTarget));
    await expect(c.runQuery(`SELECT * FROM ${entity}`, 1)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      matchedSource: 'LFA1',
      sourcePath: [entity, '_SUPPLIER', 'I_SUPPLIER', 'LFA1'],
    });
    expect(appPosts()).toHaveLength(0);
    const dd08bReads = acmPosts().filter(([, opts]) => String(opts.body).includes('FROM DD08B'));
    expect(dd08bReads.map(([, opts]) => opts.body)).toEqual([
      `SELECT STRUCOBJN, ASSOCIATIONNAME, STRUCOBJN_T, TYPEKIND_T FROM DD08B WHERE STRUCOBJN = '${entity}' AND ASSOCIATIONNAME IN ('_SUPPLIER') AND AS4LOCAL = 'A'`,
    ]);
  });

  it.each(['I_JOURNALENTRYITEM', 'I_OPERATIONALACCTGDOCITEM'])(
    'allows %s when no source behind its paths is blocked, ignoring the target access control',
    async (entity) => {
      const c = pathClient(entity, ['USR02'], lineItem(entity, 'I_CLEAN'));
      await expect(c.runQuery(`SELECT * FROM ${entity}`, 1)).resolves.toBeDefined();
      expect(appPosts()).toHaveLength(1);
      // I_SUPPLIER carries its own access control; as a path target only its SQL lineage is read.
      expect(acmPosts().filter(([, opts]) => String(opts.body).includes("'I_SUPPLIER'"))).toHaveLength(0);
    },
  );

  it('refuses the entry when a path target has no provable lineage', async () => {
    const tables = lineItem('I_JOURNALENTRYITEM');
    tables.DD08B![1] = dd08b('I_JOURNALENTRYITEM', '_SUPPLIER', 'I_UNKNOWN');
    const c = pathClient('I_JOURNALENTRYITEM', ['USR02'], tables);
    await expect(c.runQuery('SELECT * FROM I_JOURNALENTRYITEM', 1)).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining('association path _SUPPLIER reads I_UNKNOWN, whose lineage is unresolved'),
    });
    expect(appPosts()).toHaveLength(0);
  });

  // Recorded 816 shape: the company-code hierarchy mapping of I_JournalEntryItem, whose policy reads
  // the hierarchy subtree view.
  const hierarchyLeaf: AcmNode = {
    path: 'FIELDVIEW',
    aspect: 'PFCG_AUTH',
    op: '=',
    cond: "( { COMPANYCODE } ) = ASPECT PFCG_AUTH( F_CC_HIER, PFCG_MAPPING = I_COMPANYCODEHIERAUTH, ACTVT = '03' )",
  };
  const mappedClient = (blocked: string[], source = 'I_COMPANYCODEHIERSUBTREE') => {
    const tables = acmTables('I_JOURNALENTRYITEM', [{ logic: 'AND', arity: 2 }, companyLeaf, hierarchyLeaf]);
    addPfcgMapping(tables, 'I_COMPANYCODEHIERAUTH', 'F_CC_HIER', source);
    return dclClient('I_JOURNALENTRYITEM', entityGraph('I_JOURNALENTRYITEM', 'ACDOCA'), blocked, tables, 200, {
      I_COMPANYCODEHIERSUBTREE: entityGraph('I_COMPANYCODEHIERSUBTREE', 'HRRP_NODE_N'),
    });
  };

  it('refuses the entry when the data source of a PFCG mapping reads a blocked table', async () => {
    const c = mappedClient(['HRRP_NODE_N']);
    await expect(c.runQuery('SELECT * FROM I_JOURNALENTRYITEM', 1)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      matchedSource: 'HRRP_NODE_N',
      sourcePath: ['I_JOURNALENTRYITEM', 'I_COMPANYCODEHIERAUTH', 'I_COMPANYCODEHIERSUBTREE', 'HRRP_NODE_N'],
    });
    expect(appPosts()).toHaveLength(0);
  });

  it('allows the entry when no source behind its PFCG mapping is blocked', async () => {
    const c = mappedClient(['USR02']);
    await expect(c.runQuery('SELECT * FROM I_JOURNALENTRYITEM', 1)).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
    const reads = acmPosts().map(([, opts]) => String(opts.body).match(/FROM (\S+)/)?.[1]);
    expect(reads.slice(-2)).toEqual(['ACMPFCGMAPPING', 'ACMAGGREGATE']);
  });

  it('refuses the entry when the data source of a PFCG mapping has no provable lineage', async () => {
    const c = mappedClient(['USR02'], 'I_UNKNOWN');
    await expect(c.runQuery('SELECT * FROM I_JOURNALENTRYITEM', 1)).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining(
        'PFCG mapping I_COMPANYCODEHIERAUTH reads I_UNKNOWN, whose lineage is unresolved',
      ),
    });
    expect(appPosts()).toHaveLength(0);
  });

  it.each(['ACMPFCGMAPPING', 'ACMAGGREGATE'])(
    'refuses a PFCG mapping without reads when %s is blocked',
    async (table) => {
      const c = mappedClient([table]);
      await expect(c.runQuery('SELECT * FROM I_JOURNALENTRYITEM', 1)).rejects.toMatchObject({
        code: 'DATA_LINEAGE_UNRESOLVED',
        reason: expect.stringContaining('a table the access-control proof reads is on the blocklist'),
      });
      expect(acmPosts()).toHaveLength(0);
    },
  );

  // Recorded 816 shape: the data-controller block of I_BusinessPartner names a customizing view.
  const configurationLeaf = (entity: string): AcmNode => ({
    path: 'FIELDVIEW',
    op: '=',
    cond: `CUSTOM_CONFIGURATION_VALUES( ENTITY => ${entity}, FIELD => CONFIG_VALUE, QUANTIFIER => EXISTS ) = 'X'`,
  });
  const BP = 'I_BUSINESSPARTNER';
  const CONFIG = 'I_BPDATACONTROLLERCONFIG';
  /** `configTree`: the access control of the configuration entity itself; SAP's own has none. */
  const configuredClient = (blocked: string[], entity = CONFIG, configTree?: AcmNode[]) => {
    const tables = acmTables(BP, [{ logic: 'OR', arity: 2 }, companyLeaf, configurationLeaf(entity)]);
    if (configTree) {
      for (const [table, rows] of Object.entries(acmTables(CONFIG, configTree, 1)))
        (tables[table] ??= []).push(...rows);
    }
    const graph = entityGraph(CONFIG, 'BUT_DC_CONFIG');
    return dclClient(BP, entityGraph(BP, 'BUT000'), blocked, tables, 200, {
      [CONFIG]: configTree ? graph : graph.replace('AC_STATE">DEFINED<', 'AC_STATE">NONE<'),
    });
  };
  const queryBp = (c: ReturnType<typeof client>) => c.runQuery(`SELECT * FROM ${BP}`, 1);

  it('allows the entry when no source behind its configuration entity is blocked', async () => {
    await expect(queryBp(configuredClient(['USR02']))).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
    expect(acmPosts()).toHaveLength(9);
  });

  it('refuses the entry when its configuration entity reads a blocked table', async () => {
    await expect(queryBp(configuredClient(['BUT_DC_CONFIG']))).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      matchedSource: 'BUT_DC_CONFIG',
      sourcePath: [BP, 'CUSTOM_CONFIGURATION_VALUES', CONFIG, 'BUT_DC_CONFIG'],
    });
    expect(appPosts()).toHaveLength(0);
  });

  it('refuses the entry when its configuration entity has no provable lineage', async () => {
    await expect(queryBp(configuredClient(['USR02'], 'I_UNKNOWN'))).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining(
        'DCL function CUSTOM_CONFIGURATION_VALUES reads I_UNKNOWN, whose lineage is unresolved',
      ),
    });
    expect(appPosts()).toHaveLength(0);
  });

  it('proves the access control of a configuration entity like that of an entry', async () => {
    await expect(queryBp(configuredClient(['USR02'], CONFIG, [companyLeaf]))).resolves.toBeDefined();
    const aspect: AcmNode = { path: 'FIELDVIEW', aspect: 'GENERIC', op: '=', cond: '( USERID ) = ASPECT SOME_ASPECT' };
    await expect(queryBp(configuredClient(['USR02'], CONFIG, [aspect]))).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining('uses a user-defined aspect'),
    });
    expect(appPosts()).toHaveLength(1);
  });

  it.each([
    ['itself', CONFIG],
    ['the entry', BP],
  ])('refuses a configuration entity whose access control leads back to %s', async (_, target) => {
    await expect(queryBp(configuredClient(['USR02'], CONFIG, [configurationLeaf(target)]))).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining(`the access-control lineage leads back to ${target}`),
    });
    expect(appPosts()).toHaveLength(0);
  });

  it('refuses an association missing from the catalog of the entry entity', async () => {
    const tables = lineItem('I_OPERATIONALACCTGDOCITEM', 'I_CLEAN');
    tables.DD08B = tables.DD08B!.filter((row) => row.STRUCOBJN !== 'I_OPERATIONALACCTGDOCITEM');
    const c = pathClient('I_OPERATIONALACCTGDOCITEM', ['USR02'], tables);
    await expect(c.runQuery('SELECT * FROM I_OPERATIONALACCTGDOCITEM', 1)).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining('association _SUPPLIER of I_OPERATIONALACCTGDOCITEM is not in the catalog'),
    });
    expect(appPosts()).toHaveLength(0);
  });

  it('proves a path target once per request and again in the next request', async () => {
    const tables = acmTables('I_JOURNALENTRYITEM', [{ logic: 'OR', arity: 2 }, supplierLeaf, { ...supplierLeaf }]);
    tables.DD08B = [dd08b('I_JOURNALENTRYITEM', '_SUPPLIER', 'I_SUPPLIER')];
    const c = pathClient('I_JOURNALENTRYITEM', ['USR02'], tables);
    const supplierGraphs = () =>
      mockFetch.mock.calls.filter(([url]) => String(url).includes('/graphdata?ddlsourceName=I_SUPPLIER'));
    await c.runQuery('SELECT * FROM I_JOURNALENTRYITEM', 1);
    expect(supplierGraphs()).toHaveLength(1);
    await c.runQuery('SELECT * FROM I_JOURNALENTRYITEM', 1);
    expect(supplierGraphs()).toHaveLength(2);
  });

  describe('reads the search and graph of the path targets ahead', () => {
    const ENTRY = 'I_JOURNALENTRYITEM';
    const target = (i: number) => `I_TARGET${i}`;
    const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
    /** An entry whose condition reads `count` path targets, each over a table of its own. */
    function targetsClient(count: number, blocked: string[]) {
      const numbers = Array.from({ length: count }, (_, i) => i);
      const leaf = (i: number): AcmNode => ({
        path: 'PATHVIEW',
        aspect: 'PFCG_AUTH',
        op: '?=',
        cond: `( _T${i}.AUTHORIZATIONGROUP ) ?= ASPECT PFCG_AUTH( F_BKPF_BEK, BRGRU, ACTVT = '03' )`,
      });
      const tables = acmTables(ENTRY, [{ logic: 'AND', arity: count }, ...numbers.map(leaf)]);
      tables.DD08B = numbers.map((i) => dd08b(ENTRY, `_T${i}`, target(i)));
      const graphs = Object.fromEntries(numbers.map((i) => [target(i), entityGraph(target(i), `ZTAB${i}`)]));
      return dclClient(ENTRY, entityGraph(ENTRY, 'ACDOCA'), blocked, tables, 200, graphs);
    }
    /** Delay the searches and graphs of the targets; returns their order of start and the highest overlap. */
    function trace(c: ReturnType<typeof client>, delay: (name: string) => number = () => 1) {
      const seen = { reads: [] as string[], now: 0, peak: 0 };
      const slow = async <T>(kind: string, name: string, read: () => Promise<T>) => {
        if (!name.startsWith('I_TARGET')) return read();
        seen.reads.push(`${kind} ${name}`);
        seen.peak = Math.max(seen.peak, ++seen.now);
        await pause(delay(name));
        seen.now--;
        return read();
      };
      const search = vi.mocked(c.searchObject).getMockImplementation()!;
      vi.mocked(c.searchObject).mockImplementation((name, max) => slow('search', name, () => search(name, max)));
      const fallback = mockFetch.getMockImplementation()!;
      mockFetch.mockImplementation((url: string, opts: RequestInit) => {
        const ddls = String(url).includes('/graphdata') ? new URL(String(url)).searchParams.get('ddlsourceName') : null;
        return slow('graph', ddls ?? '', () => fallback(url, opts));
      });
      return seen;
    }
    const query = (c: ReturnType<typeof client>) => c.runQuery(`SELECT * FROM ${ENTRY}`, 1);

    it('at most five at a time and each one once', async () => {
      const c = targetsClient(7, ['USR02']);
      const seen = trace(c);
      await expect(query(c)).resolves.toBeDefined();
      expect(seen.peak).toBe(5);
      const expected = [0, 1, 2, 3, 4, 5, 6].flatMap((i) => [`search ${target(i)}`, `graph ${target(i)}`]);
      expect([...seen.reads].sort()).toEqual(expected.sort());
    });

    it('and refuses for the first target of the condition, not for the read that ends first', async () => {
      const c = targetsClient(3, ['ZTAB0', 'ZTAB2']);
      trace(c, (name) => (name === target(0) ? 20 : 0));
      await expect(query(c)).rejects.toMatchObject({
        code: 'DATA_SOURCE_BLOCKED',
        matchedSource: 'ZTAB0',
        sourcePath: [ENTRY, '_T0', target(0), 'ZTAB0'],
      });
      expect(appPosts()).toHaveLength(0);
    });

    it('and starts no read after a refusal', async () => {
      const c = targetsClient(12, ['ZTAB0']);
      const seen = trace(c, (name) => (name === target(0) ? 0 : 5));
      await expect(query(c)).rejects.toMatchObject({ matchedSource: 'ZTAB0' });
      const started = seen.reads.length;
      expect(seen.now).toBe(0);
      expect(started).toBeLessThan(24);
      await pause(20);
      expect(seen.reads).toHaveLength(started);
    });

    it('but not those of a target that is blocked itself', async () => {
      const c = targetsClient(3, [target(1)]);
      const seen = trace(c);
      await expect(query(c)).rejects.toMatchObject({
        code: 'DATA_SOURCE_BLOCKED',
        sourcePath: [ENTRY, '_T1', target(1)],
      });
      expect(seen.reads).toContain(`search ${target(0)}`);
      expect(seen.reads.filter((read) => read.endsWith(target(1)))).toEqual([]);
    });
  });

  // pfcg_auth only checks the caller's own authorizations; blocking the user master does not block it.
  it.each(['USR04', 'UST12'])('allows a pfcg_auth entry condition while %s is blocked', async (table) => {
    const [root, xml, nested] = shapes[0];
    const c = dclClient(root, own(root, xml, nested), [table], acmTables(root));
    await expect(c.runQuery(`SELECT * FROM ${root}`, 1)).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
  });

  it('judges a pfcg_auth path leaf only by its path target while an authorization table is blocked', async () => {
    const tables = acmTables('I_JOURNALENTRYITEM', [supplierLeaf]);
    tables.DD08B = [dd08b('I_JOURNALENTRYITEM', '_SUPPLIER', 'I_SUPPLIER')];
    await expect(
      pathClient('I_JOURNALENTRYITEM', ['USR12'], tables).runQuery('SELECT * FROM I_JOURNALENTRYITEM', 1),
    ).resolves.toBeDefined();
    expect(appPosts()).toHaveLength(1);
    await expect(
      pathClient('I_JOURNALENTRYITEM', ['USR12', 'LFA1'], tables).runQuery('SELECT * FROM I_JOURNALENTRYITEM', 1),
    ).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      matchedSource: 'LFA1',
      sourcePath: ['I_JOURNALENTRYITEM', '_SUPPLIER', 'I_SUPPLIER', 'LFA1'],
    });
  });

  it('falls back to the refusal when SAP has no ACM runtime tables', async () => {
    const [root, xml, nested] = shapes[0];
    const c = dclClient(root, own(root, xml, nested), ['USR02'], acmTables(root), 400);
    await expect(c.getTableContents(root, 1)).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining('HTTP 400'),
    });
    expect(acmPosts()).toHaveLength(1);
    expect(appPosts()).toHaveLength(0);
  });

  it.each([
    'ACMRTHEADER',
    'ACMRTCOND',
    'ACMDTCONDITION',
    'ACMACCONDITION',
    'ACMENTITYSTATUS',
    'ACMDCLMETADATAEN',
    'ACMDCLMETADATAIE',
    'ACMDCLMETADATAIN',
    'ACMROLE',
    'DD08B',
  ])('falls back without reading ACM when %s is blocked', async (blocked) => {
    const [root, xml, nested] = shapes[0];
    const c = dclClient(root, own(root, xml, nested), [blocked], acmTables(root));
    await expect(c.runQuery(`SELECT * FROM ${root}`, 1)).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      reason: expect.stringContaining('access-control proof reads is on the blocklist'),
    });
    expect(acmPosts()).toHaveLength(0);
  });

  it('reads ACM only behind the data-preview gate and never caches across requests', async () => {
    const [root, xml, nested] = shapes[0];
    const c = dclClient(root, own(root, xml, nested), ['USR02'], acmTables(root));
    await c.runQuery(`SELECT * FROM ${root}`, 1);
    await c.runQuery(`SELECT * FROM ${root}`, 1);
    expect(acmPosts()).toHaveLength(18);
    mockFetch.mockClear();
    (c as unknown as { safety: { allowDataPreview: boolean } }).safety.allowDataPreview = false;
    await expect(c.runQuery(`SELECT * FROM ${root}`, 1)).rejects.toMatchObject({ code: 'DATA_LINEAGE_UNRESOLVED' });
    expect(acmPosts()).toHaveLength(0);
    expect(appPosts()).toHaveLength(0);
  });

  it.each(shapes)(
    'still denies a blocked table below a nested access control in %s',
    async (root, xml, nested, table) => {
      const c = dclClient(root, withDcl(xml, [...nested]), [table]);
      await expect(c.runQuery(`SELECT * FROM ${root}`, 1)).rejects.toMatchObject({
        code: 'DATA_SOURCE_BLOCKED',
        matchedSource: table,
      });
      expect(posts()).toHaveLength(0);
    },
  );
});

it.each([
  ['SAPQuery', (c: InstanceType<typeof AdtClient>) => c.runQuery('SELECT * FROM ZARC1_SET_DEMO', 1)],
  ['TABLE_QUERY', (c: InstanceType<typeof AdtClient>) => c.runTableQuery('ZARC1_SET_DEMO', { maxRows: 1 })],
  ['TABLE_CONTENTS', (c: InstanceType<typeof AdtClient>) => c.getTableContents('ZARC1_SET_DEMO', 1)],
] as const)('denies a source in the nested right operand before any %s data POST', async (_, call) => {
  const c = client(['SFLIGHT']);
  vi.spyOn(c, 'searchObject').mockResolvedValue([
    {
      objectName: 'ZARC1_SET_DEMO',
      objectType: 'STOB/DO',
      uri: '/sap/bc/adt/ddic/ddl/sources/zarc1_set_demo/source/main#name=ZARC1_SET_DEMO',
      packageName: '$TMP',
      description: '',
    },
  ]);
  const fallback = mockFetch.getMockImplementation()!;
  mockFetch.mockImplementation(async (url: string, opts: RequestInit) =>
    String(url).includes('/graphdata')
      ? mockResponse(200, fixture('cds-dependency-graph-758-union-nested-view'))
      : fallback(url, opts),
  );
  await expect(call(c)).rejects.toMatchObject({
    code: 'DATA_SOURCE_BLOCKED',
    matchedSource: 'SFLIGHT',
    sourcePath: ['ZARC1_SET_DEMO', 'DEMO_CDS_INTERSECT', 'SFLIGHT'],
  });
  expect(posts()).toHaveLength(0);
});

describe('750 classic UNION graph negotiation', () => {
  const name = 'ZARC1_SET_LEGACY_DEMO';
  const graphPath = '/sap/bc/adt/ddic/ddl/dependencies/graphdata';
  const v3 = 'application/vnd.sap.adt.ddl.SQLDependencyModel.v3+xml';
  const legacy = 'application/vnd.sap.adt.elementinfo+xml';
  const legacyGraph = fixture('cds-dependency-graph-750-classic-union');
  const graphRequests = () =>
    mockFetch.mock.calls
      .filter(([url]) => String(url).includes(graphPath))
      .map(([url, opts]) => ({ url: String(url), accept: new Headers(opts.headers).get('accept') }));

  function legacyClient(blocked: string[]) {
    const c = client(blocked);
    vi.spyOn(c, 'searchObject').mockResolvedValue([
      {
        objectName: `${name} (Entity)`,
        objectType: 'STOB/DO',
        uri: '/sap/bc/adt/ddic/ddl/sources/zarc1_set_legacy_demo/source/main#start=3,12',
        packageName: '$TMP',
        description: '',
      },
    ]);
    const fallback = mockFetch.getMockImplementation()!;
    mockFetch.mockImplementation(async (url: string, opts: RequestInit) => {
      if (!String(url).includes(graphPath)) return fallback(url, opts);
      return new Headers(opts.headers).get('accept') === legacy
        ? mockResponse(200, legacyGraph)
        : mockResponse(406, `Supported media type: ${legacy}`);
    });
    return c;
  }

  it.each([
    ['SAPQuery', (c: InstanceType<typeof AdtClient>) => c.runQuery(`SELECT * FROM ${name}`, 1)],
    ['TABLE_QUERY', (c: InstanceType<typeof AdtClient>) => c.runTableQuery(name, { maxRows: 1 })],
    ['TABLE_CONTENTS', (c: InstanceType<typeof AdtClient>) => c.getTableContents(name, 1)],
  ] as const)('denies the last operand in %s after the HTTP retry on the same URL', async (_, call) => {
    await expect(call(legacyClient(['SFLIGHT']))).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      matchedSource: 'SFLIGHT',
      sourcePath: [name, 'SFLIGHT'],
    });
    const requests = graphRequests();
    expect(requests.map(({ accept }) => accept)).toEqual([v3, legacy]);
    expect(requests[0]?.url).toContain('addMetrics=false');
    expect(requests[1]?.url).toBe(requests[0]?.url);
    expect(posts()).toHaveLength(0);
  });

  it('reaches the catalog with an unrelated blocklist after the HTTP retry', async () => {
    catalogStatus = 404;
    await expect(legacyClient(['USR02']).runTableQuery(name, { maxRows: 1 })).rejects.toMatchObject({
      code: 'DATA_POLICY_UNAVAILABLE',
      sourcePath: [name, 'SCARR'],
    });
    // The catalog rows of the three operands are read ahead; the first one in graph order decides.
    expect(posts()).toHaveLength(3);
    expect(posts()[0]?.[1].body).toContain("d~TABNAME = 'SCARR' AND d~AS4LOCAL = 'A'");
    expect(appPosts()).toHaveLength(0);
  });
});
