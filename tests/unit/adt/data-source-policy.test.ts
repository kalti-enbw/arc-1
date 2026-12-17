import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';

import { proveAccessControlRuntime } from '../../../src/adt/access-control-runtime.js';
import {
  DataSourceBlocklistGuard,
  type DataSourcePolicyResolver,
  enforceBlockedDataSources,
  parseCdsDependencyGraph,
  parseTableReplacement,
} from '../../../src/adt/data-source-policy.js';
import { AdtApiError } from '../../../src/adt/errors.js';
import {
  ACM_CHANGED_AT,
  ACM_ROLE_CREATED_AT,
  type AcmNode,
  type AcmTables,
  ALLOWED_TREE,
  acmQuery,
  acmTables,
  addPfcgMapping,
  dd08b,
} from '../../helpers/acm-runtime.js';

const fixturesDir = join(import.meta.dirname, '../../fixtures/xml');
const loadFixture = (name: string) => readFileSync(join(fixturesDir, name), 'utf8');

function resolver(overrides: Partial<DataSourcePolicyResolver> = {}): DataSourcePolicyResolver {
  return {
    resolveDirectSource: vi.fn(async (name: string) => ({ kind: 'table' as const, name })),
    readTableReplacement: vi.fn(async () => undefined),
    readCdsDependencyGraph: vi.fn(async () => parseCdsDependencyGraph(loadFixture('cds-dependency-graph-758.xml'))),
    ...overrides,
  };
}

describe('repository search identity', () => {
  const backend = (objectName: string) => ({
    searchObject: vi.fn(async () => [{ objectName, objectType: 'TABL/DT', uri: '/sap/bc/adt/ddic/tables/scarr' }]),
    readTableReplacement: vi.fn(async () => undefined),
    readAccessControlRows: vi.fn(async () => ({ columns: [], rows: [] })),
    dependencyGraphAccept: () => undefined,
    readDependencyGraph: vi.fn(async () => ''),
    readActiveDdlMetadata: vi.fn(async () => ''),
    readActiveDdlSource: vi.fn(async () => ({
      statusCode: 200,
      source: 'define view SCARR as select from T000 { key MANDT }',
    })),
  });

  it('accepts a real 7.50-style decorated exact table name', async () => {
    const b = backend('SCARR (Database Table)');
    await expect(new DataSourceBlocklistGuard(['USR02'], b).enforceSources(['scarr'])).resolves.toBeUndefined();
    expect(b.readTableReplacement).toHaveBeenCalledWith('SCARR');
  });

  it.each(['ſCARR (Database Table)', '　SCARR (Database Table)'])(
    'refuses a Unicode search name that could fold or trim to SCARR: %s',
    async (objectName) => {
      const b = backend(objectName);
      await expect(new DataSourceBlocklistGuard(['USR02'], b).enforceSources(['SCARR'])).rejects.toMatchObject({
        code: 'DATA_LINEAGE_UNRESOLVED',
      });
      expect(b.readTableReplacement).not.toHaveBeenCalled();
    },
  );
});

describe('parseCdsDependencyGraph', () => {
  it.each(['cds-dependency-graph-750.xml', 'cds-dependency-graph-758.xml'])(
    '%s normalizes live graph aliases',
    (file) => {
      const graph = parseCdsDependencyGraph(loadFixture(file));
      expect(graph.kind).toBe('CDS_VIEW');
      expect(graph.aliases).toEqual(expect.arrayContaining(['DEMO_CDS_SUMDIST', 'DEMO_CDS_SUDI']));
      expect(graph.children.map((node) => node.name)).toEqual(['SCARR', 'SPFLI']);
      expect(graph.children.map((node) => node.relation)).toEqual(['FROM', 'INNER_JOIN']);
    },
  );

  // Live SAP_BASIS 758/816: a released standard view with access control returns SQL nodes PLUS an
  // auxiliary RELATED_OBJECTS_TREE -> RELATED_OBJECTS_ENTRY -> DCLS_OBJECT_LIST -> DCLS/DL branch
  // whose leaf has no properties at all. The prototype treated every elementInfo as a SQL source and
  // therefore refused this ordinary view. The branch carries no application data and must be
  // validated, recorded as audit context, and dropped.
  it('drops the auxiliary access-control branch of a real standard view', () => {
    const graph = parseCdsDependencyGraph(loadFixture('cds-dependency-graph-758-dcl.xml'));
    expect(graph.name).toBe('I_BUSINESSPARTNER');
    expect(graph.kind).toBe('CDS_VIEW');
    // Mixed-case ENTITY_NAME is canonicalized; the DCL object never becomes a data source.
    expect(graph.aliases).toEqual(expect.arrayContaining(['I_BUSINESSPARTNER', 'IBUSINESSPARTNER']));
    expect(graph.children.map((node) => node.name)).toEqual(['BUT000']);
    expect(graph.children[0]?.kind).toBe('TABLE');
    // The root carries its own access control here; the guard refuses an access-controlled root.
    expect(graph.accessControlled).toBe(true);
    expect(graph.children[0]?.accessControlled).toBe(false);
  });

  it('records access control from HAS_DCL/AC_STATE without treating DCL as data lineage', () => {
    const dcl = parseCdsDependencyGraph(loadFixture('cds-dependency-graph-758-dcl.xml'));
    const plain = parseCdsDependencyGraph(loadFixture('cds-dependency-graph-758.xml'));
    expect(dcl.accessControlled).toBe(true);
    expect(plain.accessControlled).toBe(false);
    const names = (node: typeof dcl): string[] => [node.name, ...node.children.flatMap(names)];
    expect(names(dcl)).not.toContain('DCLS_OBJECT_LIST');
    expect(names(dcl)).not.toContain('RELATED_OBJECTS_TREE');
  });

  it('classifies the live CDS_TABLE_FUNCTION node kind', () => {
    const graph = parseCdsDependencyGraph(loadFixture('cds-dependency-graph-758-table-function.xml'));
    const kinds = new Set<string>();
    const walk = (node: typeof graph): void => {
      kinds.add(node.kind);
      for (const child of node.children) walk(child);
    };
    walk(graph);
    expect(kinds).toContain('CDS_TABLE_FUNCTION');
    // SAP does not expand the AMDP USING list: the table-function nodes are childless.
    const findTf = (node: typeof graph): typeof graph | undefined =>
      node.kind === 'CDS_TABLE_FUNCTION' ? node : node.children.map(findTf).find(Boolean);
    expect(findTf(graph)?.children).toEqual([]);
  });

  it('orders siblings deterministically regardless of SAP response order', () => {
    const build = (first: string, second: string) =>
      `<elementInfo name="ROOT"><properties><entry key="TYPE" value="CDS_VIEW"/></properties>` +
      `<elementInfo name="${first}"><properties><entry key="TYPE" value="TABLE"/></properties></elementInfo>` +
      `<elementInfo name="${second}"><properties><entry key="TYPE" value="TABLE"/></properties></elementInfo>` +
      `</elementInfo>`;
    expect(parseCdsDependencyGraph(build('SPFLI', 'SCARR')).children.map((n) => n.name)).toEqual(['SCARR', 'SPFLI']);
    expect(parseCdsDependencyGraph(build('SCARR', 'SPFLI')).children.map((n) => n.name)).toEqual(['SCARR', 'SPFLI']);
  });

  it.each([
    ['an unknown SQL node kind', '<entry key="TYPE" value="EXTERNAL_THING"/>'],
    ['a node with no TYPE at all', ''],
  ])('fails closed on %s inside the SQL branch', (_label, typeEntry) => {
    const xml =
      `<elementInfo name="ROOT"><properties><entry key="TYPE" value="CDS_VIEW"/></properties>` +
      `<elementInfo name="X"><properties>${typeEntry}</properties></elementInfo></elementInfo>`;
    expect(() => parseCdsDependencyGraph(xml)).toThrow(/unsupported kind|missing TYPE/);
  });

  // "Do not broadly ignore a subtree merely because a name contains RELATED or DCLS."
  it('does not let an auxiliary-looking branch hide a real data source', () => {
    const xml =
      `<elementInfo name="ROOT"><properties><entry key="TYPE" value="CDS_VIEW"/></properties>` +
      `<elementInfo name="RELATED_OBJECTS_TREE"><properties><entry key="TYPE" value="RELATED_OBJECTS_TREE"/></properties>` +
      `<elementInfo name="USR02"><properties><entry key="TYPE" value="TABLE"/></properties></elementInfo>` +
      `</elementInfo></elementInfo>`;
    expect(() => parseCdsDependencyGraph(xml)).toThrow(/access-control branch expected RELATED_OBJECTS_ENTRY/);
  });

  it('fails closed when the access-control branch terminal is not a DCLS/DL object', () => {
    const xml =
      `<elementInfo name="ROOT"><properties><entry key="TYPE" value="CDS_VIEW"/></properties>` +
      `<elementInfo name="RELATED_OBJECTS_TREE"><properties><entry key="TYPE" value="RELATED_OBJECTS_TREE"/></properties>` +
      `<elementInfo name="E"><properties><entry key="TYPE" value="RELATED_OBJECTS_ENTRY"/></properties>` +
      `<elementInfo name="L"><properties><entry key="TYPE" value="DCLS_OBJECT_LIST"/></properties>` +
      `<elementInfo type="TABL/DT" name="USR02"><properties/></elementInfo>` +
      `</elementInfo></elementInfo></elementInfo></elementInfo>`;
    expect(() => parseCdsDependencyGraph(xml)).toThrow(/not a DCLS\/DL object/);
  });

  it('rejects malformed or unbounded graphs', () => {
    expect(() => parseCdsDependencyGraph('<elementInfo/>')).toThrow(/root|name/i);
    const deep = `${'<elementInfo name="X"><properties><entry key="TYPE" value="CDS_VIEW"/></properties>'.repeat(70)}${'</elementInfo>'.repeat(70)}`;
    expect(() => parseCdsDependencyGraph(deep)).toThrow(/depth/i);
    expect(() => parseCdsDependencyGraph(' '.repeat(5_000_001))).toThrow(/input limit/i);
  });
});

describe('parseTableReplacement', () => {
  const row = {
    TABNAME: 'DEMO_SUMDIST',
    TABCLASS: 'TRANSP',
    VIEWREF: 'DEMO_CDS_SUDI',
    VIEWREF_ERR: '',
    SQLTAB: '',
    DDLNAME: 'DEMO_CDS_SUMDIST',
  };
  // Live ECC 750 SP23: BSEG/BSEC/BSET are cluster tables in RFBLG, A004 is pooled in KAPOL; no pooled or
  // cluster table carries VIEWREF/VIEWREF_ERR (SAP forbids replacement objects for both classes).
  const cluster = { TABNAME: 'BSEG', TABCLASS: 'CLUSTER', VIEWREF: '', VIEWREF_ERR: '', SQLTAB: 'RFBLG', DDLNAME: '' };
  it('keeps SQL-view and DDLS names distinct', () => {
    expect(parseTableReplacement('DEMO_SUMDIST', [row])).toEqual({
      name: 'DEMO_CDS_SUDI',
      ddlSource: 'DEMO_CDS_SUMDIST',
    });
    expect(parseTableReplacement('DEMO_SUMDIST', [{ ...row, VIEWREF: '', DDLNAME: '' }])).toBeUndefined();
  });
  it.each([
    [],
    [row, row],
    [{}],
    [{ ...row, TABNAME: 'OTHER' }],
    [{ ...row, TABCLASS: 'VIEW' }],
    [{ ...row, VIEWREF_ERR: 'X' }],
    [{ ...row, DDLNAME: '' }],
    [{ ...row, VIEWREF: '' }],
    [{ ...row, DDLNAME: "X' OR 1=1" }],
    [{ TABNAME: 'DEMO_SUMDIST', TABCLASS: 'TRANSP', VIEWREF: '', VIEWREF_ERR: '', DDLNAME: '' }],
  ])('refuses unproven catalog results: %j', (...rows) => {
    expect(() => parseTableReplacement('DEMO_SUMDIST', rows as Record<string, string>[])).toThrow();
  });

  it.each([
    ['BSEG', 'CLUSTER', 'RFBLG'],
    ['A004', 'POOL', 'KAPOL'],
  ])('returns the physical container of the %s %s table', (table, tableClass, container) => {
    expect(
      parseTableReplacement(table, [{ ...cluster, TABNAME: table, TABCLASS: tableClass, SQLTAB: container }]),
    ).toEqual({ container });
  });

  it.each([
    [{ ...cluster, SQLTAB: '' }],
    [{ ...cluster, SQLTAB: '\u00a0RFBLG' }],
    [{ ...cluster, SQLTAB: "RFBLG' OR 1=1" }],
    [{ ...cluster, VIEWREF: 'DEMO_CDS_SUDI' }],
    [{ ...cluster, DDLNAME: 'DEMO_CDS_SUMDIST' }],
    [{ ...cluster, VIEWREF_ERR: 'X' }],
    [{ ...cluster, TABCLASS: 'VIEW' }],
    [{ ...cluster, TABCLASS: 'INTTAB' }],
  ])('refuses unproven pooled/cluster results: %j', (...rows) => {
    expect(() => parseTableReplacement('BSEG', rows as Record<string, string>[])).toThrow();
  });
});

describe('enforceBlockedDataSources', () => {
  it('does nothing, including no resolver call, when the list is empty', async () => {
    const r = resolver();
    await enforceBlockedDataSources(['SCARR'], [], r);
    expect(r.resolveDirectSource).not.toHaveBeenCalled();
  });

  it('denies a direct match without resolver calls', async () => {
    const r = resolver();
    await expect(enforceBlockedDataSources(['scarr'], ['SCARR'], r)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      sourcePath: ['SCARR'],
    });
    expect(r.resolveDirectSource).not.toHaveBeenCalled();
  });

  it('preflights every direct join/union source before resolving an earlier allowed source', async () => {
    const r = resolver();
    await expect(enforceBlockedDataSources(['SCARR', 'USR02'], ['USR02'], r)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      sourcePath: ['USR02'],
    });
    expect(r.resolveDirectSource).not.toHaveBeenCalled();
    expect(r.readTableReplacement).not.toHaveBeenCalled();
  });

  it('checks replacement metadata before allowing a table', async () => {
    const r = resolver();
    await enforceBlockedDataSources(['SCARR'], ['USR02'], r);
    expect(r.readTableReplacement).toHaveBeenCalledWith('SCARR');
  });

  it.each([
    [404, 'DATA_POLICY_UNAVAILABLE'],
    [403, 'DATA_LINEAGE_UNRESOLVED'],
  ])('fails closed on catalog HTTP %s', async (status, code) => {
    const r = resolver({
      readTableReplacement: vi.fn(async () => {
        throw new AdtApiError('SECRET', Number(status), '/sap/bc/adt/datapreview/freestyle');
      }),
    });
    await expect(enforceBlockedDataSources(['SCARR'], ['USR02'], r)).rejects.toMatchObject({
      code,
      sourcePath: ['SCARR'],
    });
  });

  it('denies a blocked graph alias before replacement inspection', async () => {
    const r = resolver({
      resolveDirectSource: vi.fn(async () => ({
        kind: 'cds' as const,
        name: 'DEMO_CDS_SUMDIST',
        ddlSource: 'DEMO_CDS_SUMDIST',
      })),
    });
    await expect(enforceBlockedDataSources(['DEMO_CDS_SUMDIST'], ['SPFLI'], r)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      sourcePath: ['DEMO_CDS_SUMDIST', 'SPFLI'],
    });
    expect(r.readTableReplacement).not.toHaveBeenCalled();
  });

  it.each(['DD02L', 'DDLDEPENDENCY'])('honors the catalog block %s before reading it', async (source) => {
    const r = resolver();
    await expect(enforceBlockedDataSources(['SCARR'], [source], r)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      sourcePath: ['SCARR', source],
      matchedSource: source,
    });
    expect(r.readTableReplacement).not.toHaveBeenCalled();
  });

  it('allows a pooled/cluster table whose container is not blocked', async () => {
    const r = resolver({ readTableReplacement: vi.fn(async () => ({ container: 'RFBLG' })) });
    await expect(enforceBlockedDataSources(['BSEG'], ['BSEC'], r)).resolves.toBeUndefined();
    expect(r.readTableReplacement).toHaveBeenCalledWith('BSEG');
  });

  it('denies a pooled/cluster table through its blocked container', async () => {
    const r = resolver({ readTableReplacement: vi.fn(async () => ({ container: 'RFBLG' })) });
    await expect(enforceBlockedDataSources(['BSEG'], ['RFBLG'], r)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      sourcePath: ['BSEG', 'RFBLG'],
      matchedSource: 'RFBLG',
    });
  });

  it.each([
    [['RFBLG'], { code: 'DATA_SOURCE_BLOCKED', sourcePath: ['ZV_CLUSTER', 'BSEG', 'RFBLG'], matchedSource: 'RFBLG' }],
    [['USR02'], undefined],
  ])('checks the container of a cluster table reached through a CDS graph (blocked %j)', async (blocked, denial) => {
    // SAP 750 does not emit such nodes for real views (no database view exists), but the graph path
    // must still apply the container rule if a table node carries one.
    const graph = parseCdsDependencyGraph(
      `<elementInfo name="ZV_CLUSTER"><properties><entry key="TYPE" value="CDS_VIEW"/></properties>` +
        `<elementInfo name="BSEG"><properties><entry key="TYPE" value="TABLE"/></properties></elementInfo>` +
        `</elementInfo>`,
    );
    const r = resolver({
      resolveDirectSource: vi.fn(async (name: string) => ({ kind: 'cds' as const, name, ddlSource: 'ZV_CLUSTER' })),
      readCdsDependencyGraph: vi.fn(async () => graph),
      readTableReplacement: vi.fn(async () => ({ container: 'RFBLG' })),
    });
    const decision = enforceBlockedDataSources(['ZV_CLUSTER'], blocked, r);
    if (denial) await expect(decision).rejects.toMatchObject(denial);
    else await expect(decision).resolves.toBeUndefined();
    expect(r.readTableReplacement).toHaveBeenCalledWith('BSEG');
  });

  it('expands a transparent-table replacement object', async () => {
    const resolveDirectSource = vi.fn(async (name: string) =>
      name === 'DEMO_SUMDIST'
        ? { kind: 'table' as const, name }
        : { kind: 'cds' as const, name, ddlSource: 'DEMO_CDS_SUMDIST' },
    );
    const r = resolver({
      resolveDirectSource,
      readTableReplacement: vi.fn(async () => ({ name: 'DEMO_CDS_SUDI', ddlSource: 'DEMO_CDS_SUMDIST' })),
    });
    await expect(enforceBlockedDataSources(['DEMO_SUMDIST'], ['SCARR'], r)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      sourcePath: ['DEMO_SUMDIST', 'DEMO_CDS_SUDI', 'DEMO_CDS_SUMDIST', 'SCARR'],
    });
  });

  it.each([
    { kind: 'classic-view' as const, name: 'V_USR_NAME' },
    { kind: 'structure' as const, name: 'SYST' },
    { kind: 'unknown' as const, name: 'MISSING' },
  ])('fails closed for unresolved $kind roots', async (resolved) => {
    const r = resolver({ resolveDirectSource: vi.fn(async () => resolved) });
    await expect(enforceBlockedDataSources([resolved.name], ['USR02'], r)).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
    });
  });

  it('fails closed on a real live CDS table-function graph', async () => {
    // Uses the captured live 758 response rather than a fabricated node type, so the refusal is
    // proven against the contract SAP actually returns.
    const graph = parseCdsDependencyGraph(loadFixture('cds-dependency-graph-758-table-function.xml'));
    const r = resolver({
      resolveDirectSource: vi.fn(async (name: string) => ({
        kind: 'cds' as const,
        name,
        ddlSource: 'CDS_WITH_TABLE_FUNCTION_3',
      })),
      readCdsDependencyGraph: vi.fn(async () => graph),
    });
    await expect(enforceBlockedDataSources(['CDS_WITH_TABLE_FUNCTION_3'], ['USR02'], r)).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
    });
  });

  it('allows a standard view whose only extra branch is access-control metadata', async () => {
    // Regression: the prototype refused the released standard view I_BUSINESSPARTNER because it
    // treated the auxiliary DCL branch as an unknown data node.
    const graph = parseCdsDependencyGraph(loadFixture('cds-dependency-graph-758-dcl.xml'));
    const r = resolver({
      resolveDirectSource: vi.fn(async (name: string) => ({
        kind: 'cds' as const,
        name,
        ddlSource: 'I_BUSINESSPARTNER',
      })),
      readCdsDependencyGraph: vi.fn(async () => graph),
      readTableReplacement: vi.fn(async () => undefined),
    });
    await expect(enforceBlockedDataSources(['I_BUSINESSPARTNER'], ['USR02'], r)).resolves.toBeUndefined();
  });

  it('still denies a blocked table reached through an access-controlled standard view', async () => {
    const graph = parseCdsDependencyGraph(loadFixture('cds-dependency-graph-758-dcl.xml'));
    const r = resolver({
      resolveDirectSource: vi.fn(async (name: string) => ({
        kind: 'cds' as const,
        name,
        ddlSource: 'I_BUSINESSPARTNER',
      })),
      readCdsDependencyGraph: vi.fn(async () => graph),
    });
    await expect(enforceBlockedDataSources(['I_BUSINESSPARTNER'], ['BUT000'], r)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      sourcePath: ['I_BUSINESSPARTNER', 'BUT000'],
    });
  });

  it('fails closed when SAP returns a graph for a different root', async () => {
    const r = resolver({
      resolveDirectSource: vi.fn(async () => ({
        kind: 'cds' as const,
        name: 'EXPECTED_VIEW',
        ddlSource: 'EXPECTED_DDLS',
      })),
    });
    await expect(enforceBlockedDataSources(['EXPECTED_VIEW'], ['USR02'], r)).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
      sourcePath: ['EXPECTED_VIEW'],
    });
  });

  it('denies on an unexpected internal failure without leaking it to the client', async () => {
    const r = resolver({
      resolveDirectSource: vi.fn(() => {
        throw new TypeError('cannot read properties of undefined');
      }),
    });
    const result = enforceBlockedDataSources(['SCARR'], ['USR02'], r);
    // Fail closed, and the client never sees the internal detail...
    await expect(result).rejects.toMatchObject({ code: 'DATA_LINEAGE_UNRESOLVED' });
    await expect(result).rejects.not.toThrow(/cannot read properties/);
  });

  it('wraps resolver failures and never treats them as allow', async () => {
    const r = resolver({
      resolveDirectSource: vi.fn(async () => {
        throw new Error('search unavailable');
      }),
    });
    const result = enforceBlockedDataSources(['SCARR'], ['USR02'], r);
    await expect(result).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
    });
    await expect(result).rejects.not.toThrow(/search unavailable/i);
  });

  it('redacts SAP metadata error details before constructing a client-visible policy error', async () => {
    const r = resolver({
      resolveDirectSource: vi.fn(async () => {
        throw new AdtApiError(
          'locked by SECRETUSER in DEVK900001',
          423,
          '/sap/bc/adt/repository/informationsystem/search',
        );
      }),
    });
    const result = enforceBlockedDataSources(['SCARR'], ['USR02'], r);
    await expect(result).rejects.toThrow(/HTTP 423 during lineage resolution/i);
    await expect(result).rejects.not.toThrow(/SECRETUSER|DEVK900001|informationsystem/i);
  });

  it('fails closed on a table -> CDS -> same table replacement cycle', async () => {
    const r = resolver({
      readTableReplacement: vi.fn(async () => ({ name: 'VIEW_A', ddlSource: 'DDL_A' })),
      readCdsDependencyGraph: vi.fn(async () => ({
        name: 'VIEW_A',
        aliases: ['VIEW_A'],
        kind: 'CDS_VIEW' as const,
        accessControlled: false,
        children: [
          { name: 'TABLE_A', aliases: ['TABLE_A'], kind: 'TABLE' as const, accessControlled: false, children: [] },
        ],
      })),
    });
    await expect(enforceBlockedDataSources(['TABLE_A'], ['USR02'], r)).rejects.toThrow(/cycle/);
  });

  it('uses the DDLS name for lookup and SQL-view alias for graph identity', async () => {
    const r = resolver({
      readTableReplacement: vi.fn(async (name: string) =>
        name === 'DEMO_SUMDIST' ? { name: 'DEMO_CDS_SUDI', ddlSource: 'DIFFERENT_DDLS' } : undefined,
      ),
    });
    await expect(enforceBlockedDataSources(['DEMO_SUMDIST'], ['USR02'], r)).resolves.toBeUndefined();
    expect(r.readCdsDependencyGraph).toHaveBeenCalledWith('DIFFERENT_DDLS');
    expect(r.resolveDirectSource).toHaveBeenCalledTimes(1);
  });

  it.each(['DEMO_CDS_SUDI', 'DIFFERENT_DDLS'])('blocks either identity of a replacement: %s', async (blocked) => {
    const r = resolver({
      readTableReplacement: vi.fn(async () => ({ name: 'DEMO_CDS_SUDI', ddlSource: 'DIFFERENT_DDLS' })),
    });
    await expect(enforceBlockedDataSources(['DEMO_SUMDIST'], [blocked], r)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      matchedSource: blocked,
    });
    expect(r.readCdsDependencyGraph).not.toHaveBeenCalled();
  });

  it('bounds the number of direct sources before resolver traffic', async () => {
    const r = resolver();
    const sources = Array.from({ length: 65 }, (_, index) => `TABLE_${index}`);
    await expect(enforceBlockedDataSources(sources, ['USR02'], r)).rejects.toMatchObject({
      code: 'DATA_LINEAGE_UNRESOLVED',
    });
    expect(r.resolveDirectSource).not.toHaveBeenCalled();
  });
});

describe('merged access-control runtime condition of an entry entity', () => {
  const E = 'ZARC1_ACM_ENTITY';
  const prove = (tables: AcmTables) => {
    const statements: string[] = [];
    const run = proveAccessControlRuntime(E, async (sql) => {
      statements.push(sql);
      return acmQuery(tables, sql);
    });
    return { run, statements };
  };
  const refusal = (tables: AcmTables, reason: RegExp) =>
    expect(prove(tables).run).rejects.toThrow(
      expect.objectContaining({ name: 'AccessControlRuntimeError', message: expect.stringMatching(reason) }),
    );
  const withLeaf = (leaf: AcmNode) => acmTables(E, [{ logic: 'OR', arity: 2 }, ALLOWED_TREE[1]!, leaf]);

  it('allows every whitelisted node and leaf form through fixed single-table reads', async () => {
    const { run, statements } = prove(acmTables(E));
    await expect(run).resolves.toEqual([]);
    expect(statements.map((sql) => sql.match(/FROM (\S+)/)?.[1])).toEqual([
      'ACMRTHEADER',
      'ACMENTITYSTATUS',
      'ACMRTCOND',
      'ACMDTCONDITION',
      'ACMACCONDITION',
      'ACMDCLMETADATAEN',
      'ACMDCLMETADATAIE',
      'ACMDCLMETADATAIN',
      'ACMROLE',
    ]);
    for (const sql of statements) expect(sql).not.toMatch(/JOIN|ORDER BY|~/);
  });

  it('matches negated operators against the ten characters SAP stores', async () => {
    const tree: AcmNode[] = [
      { logic: 'AND', arity: 3 },
      { path: 'FIELDVIEW', op: 'IS NOT INITIAL', cond: 'COMPANYCODE IS NOT INITIAL' },
      { path: 'FIELDVIEW', op: 'IS NOT NULL', cond: 'ADDRESSID IS NOT NULL' },
      { path: 'FIELDVIEW', op: 'NOT BETWEEN', cond: 'AMOUNT NOT BETWEEN 20 AND 300' },
    ];
    const tables = acmTables(E, tree);
    expect(tables.ACMACCONDITION!.map((row) => row.COMP_OPER)).toEqual(['IS NOT INI', 'IS NOT NUL', 'NOT BETWEE']);
    await expect(prove(tables).run).resolves.toEqual([]);
  });

  it.each([
    ['a toggle state', 'TOGGLE_RUNTIME_STATE( NAME => BUPA_DATA_CONTROLLER ) IS NOT INITIAL', 'IS NOT INITIAL'],
    ['a switch state', 'SWITCH_RUNTIME_STATE( NAME => EPPM_ENTERPRISE_PROJECT_AUTH ) IS INITIAL', 'IS INITIAL'],
    ['an SACF check', 'SACF_CHECK_IN_USE( NAME => SIT2_TYPE, OBJECT => S_SITNTYPE ) IS NOT INITIAL', 'IS NOT INITIAL'],
    ['an optional element', 'OPTIONAL_ELEMENT_EXISTS( NAME => _TOSELFOPTIONALFALSE ) IS NOT INITIAL', 'IS NOT INITIAL'],
  ] as const)('admits %s, which SAP evaluates from the system state', async (_, cond, op) => {
    await expect(prove(withLeaf({ path: 'FIELDVIEW', op, cond })).run).resolves.toEqual([]);
  });

  it.each([
    [
      'an own element',
      'FIELDVIEW',
      "( ABAPLANGUAGEVERSION ) = ASPECT PFCG_AUTH( S_ABPLNGVS IN SCENARIO ABAP_LANGUAGE_VERSION, ABP_LNG_VS, ACTVT = '03' )",
      '=',
    ],
    ['the caller only', 'NOVIEW', "( ) = ASPECT PFCG_AUTH( B_BUPA_CRS IN SCENARIO FSBP_RATINGS, ACTVT = '03' )", '='],
    [
      'a quoted scenario name',
      'FIELDVIEW',
      "( WAREHOUSE ) = ASPECT PFCG_AUTH( S_X IN SCENARIO '/SCWM/WHSE_ACTIVITY_CHECK', LGNUM, ACTVT = 'F4' )",
      '=',
    ],
    [
      'a date range',
      'FIELDVIEW',
      "( BILLINGDOCUMENTDATE ) ?= ASPECT PFCG_AUTH( S_BRWS_TIM IN SCENARIO EXTERNAL_AUDIT, DATE, DOBJ = '/SAIS/ACC_DOC' )",
      '?=',
    ],
  ] as const)('admits an SACF scenario on %s', async (_, path, cond, op) => {
    await expect(prove(withLeaf({ path, aspect: 'PFCG_AUTH', op, cond })).run).resolves.toEqual([]);
  });

  it('admits an element whose name contains SCENARIO', async () => {
    const leaf: AcmNode = { path: 'FIELDVIEW', op: '=', cond: "VALIDATIONSCENARIOID = 'FINCS'" };
    await expect(prove(withLeaf(leaf)).run).resolves.toEqual([]);
  });

  it.each([
    [
      'a user-defined aspect',
      '( RESPONSIBLE ) = ASPECT USER_BUSINESS_PARTNER_NUMBER',
      { aspect: 'GENERIC' },
      /user-defined aspect/,
    ],
    [
      'a configuration function off an own element',
      "CUSTOM_CONFIGURATION_VALUES( ENTITY => I_CONFIG, FIELD => VALUE, QUANTIFIER => EXISTS ) = 'X'",
      { path: 'NOVIEW' },
      /configuration function/,
    ],
    [
      'a configuration function whose operator differs from the text',
      "CUSTOM_CONFIGURATION_VALUES( ENTITY => I_CONFIG, FIELD => VALUE ) = 'X'",
      { op: '<>' },
      /configuration function/,
    ],
    [
      'a configuration function with a further argument',
      "CUSTOM_CONFIGURATION_VALUES( ENTITY => I_CONFIG, FIELD => VALUE, PARAMETERS => P_X ) = 'X'",
      {},
      /uses a function/,
    ],
    [
      'a configuration function compared with an element',
      'CUSTOM_CONFIGURATION_VALUES( ENTITY => I_CONFIG, FIELD => VALUE ) = COMPANYCODE',
      {},
      /uses a function/,
    ],
    [
      'a configuration function followed by another condition',
      "CUSTOM_CONFIGURATION_VALUES( ENTITY => I_CONFIG, FIELD => VALUE ) = 'X' OR CONTEXT_NODE_EXISTS( NAME => N ) = 'X'",
      {},
      /uses a function/,
    ],
    [
      'a system-state function with an object it does not take',
      'TOGGLE_RUNTIME_STATE( NAME => BUPA_CHECK, OBJECT => S_X ) IS NOT INITIAL',
      { op: 'IS NOT INITIAL' },
      /system-state function/,
    ],
    [
      'a system-state function off an own element',
      'TOGGLE_RUNTIME_STATE( NAME => BUPA_CHECK ) IS NOT INITIAL',
      { path: 'NOVIEW', op: 'IS NOT INITIAL' },
      /system-state function/,
    ],
    [
      'a system-state function whose operator differs from the text',
      'SWITCH_RUNTIME_STATE( NAME => EPPM_AUTH ) IS INITIAL',
      { op: 'IS NOT INITIAL' },
      /system-state function/,
    ],
    [
      'a system-state function compared with a literal',
      "TOGGLE_RUNTIME_STATE( NAME => BUPA_CHECK ) = 'X'",
      {},
      /function/,
    ],
    [
      'a context-node function',
      'CONTEXT_NODE_EXISTS( NAME => SOME_NODE ) IS NOT INITIAL',
      { op: 'IS NOT INITIAL' },
      /function/,
    ],
    [
      'a parameter',
      "( $PARAMETERS.P_AREA ) = ASPECT PFCG_AUTH( K_CSKS_SET, KOKRS, ACTVT = '03' )",
      { aspect: 'PFCG_AUTH' },
      /parameter/,
    ],
    [
      'a scenario clause without a scenario',
      '( BUKRS ) = ASPECT PFCG_AUTH( F_X IN SCENARIO, BUKRS )',
      { aspect: 'PFCG_AUTH' },
      /not a whitelisted/,
    ],
    [
      'IN without SCENARIO',
      '( BUKRS ) = ASPECT PFCG_AUTH( F_X IN S_Y, BUKRS )',
      { aspect: 'PFCG_AUTH' },
      /not a whitelisted/,
    ],
    ['an enumeration constant', 'STATUS = #ZSTATUS.#ACTIVE', {}, /enumeration/],
    [
      'a quantifier on an own element',
      "ALL ( CATEGORY ) = ASPECT PFCG_AUTH( M_X, CAT, ACTVT = '03' )",
      { aspect: 'PFCG_AUTH', quantifier: 'ALL' },
      /quantifier other than ALL or EXISTS/,
    ],
    [
      'runtime inheritance',
      'INHERITING RUNTIME BEHAVIOR OF ENTITY I_SOURCE APPLYING AUTOMAPPING',
      { path: 'NOVIEW', op: '', conditionType: 'RT_INHERIT' },
      /inherits runtime/,
    ],
    ['THROW', 'THROW', { path: 'NOVIEW', op: 'THROW' }, /not a whitelisted/],
    ['an element compared with another element', 'CREATEDBY = CHANGEDBY', {}, /not a whitelisted/],
    ['a bypass clause', "COUNTRY BYPASS WHEN IS INITIAL LIKE 'D%'", { op: 'LIKE' }, /not a whitelisted/],
    ['an unlisted session variable', 'CLIENT = $SESSION.CLIENT', {}, /not a whitelisted/],
    [
      'the session user as authorization field',
      '( $SESSION.USER ) = ASPECT PFCG_AUTH( S_DEMO, ORGID )',
      { aspect: 'PFCG_AUTH' },
      /not a whitelisted/,
    ],
    ['an unknown path type', "A = 'X'", { path: 'MASKVIEW' }, /not a whitelisted/],
    ['an unknown aspect type', "A = 'X'", { aspect: 'ORG' }, /not a whitelisted/],
    ['an operator that differs from the condition text', "A = 'X'", { op: '<>' }, /not a whitelisted/],
    ['a constant with unexpected text', '1 = 1', { path: 'NOVIEW', op: 'TRUE' }, /not a whitelisted/],
  ] as const)('refuses %s', async (_, cond, shape, reason) => {
    await refusal(withLeaf({ path: 'FIELDVIEW', op: '=', ...shape, cond }), reason);
  });

  it.each([
    ['a hierarchy operator', [{ logic: 'HLI', arity: 1 }, ALLOWED_TREE[1]!], /logical operator/],
    ['a TRY operator', [{ logic: 'TRY', arity: 1 }, ALLOWED_TREE[1]!], /logical operator/],
    ['IF with two operands', [{ logic: 'IF', arity: 2 }, ALLOWED_TREE[1]!, ALLOWED_TREE[3]!], /logical operator/],
    ['NOT with two operands', [{ logic: 'NOT', arity: 2 }, ALLOWED_TREE[1]!, ALLOWED_TREE[3]!], /logical operator/],
    ['an operand count above the rows', [{ logic: 'AND', arity: 3 }, ALLOWED_TREE[1]!, ALLOWED_TREE[3]!], /incomplete/],
    ['two roots', [ALLOWED_TREE[1]!, ALLOWED_TREE[3]!], /more than one root/],
  ] as const)('refuses a tree with %s', async (_, tree, reason) => {
    await refusal(acmTables(E, [...tree]), reason);
  });

  it.each([
    ['a logical node with a quantifier', (t: AcmTables) => (t.ACMRTCOND![0]!.QUANTIFIER = 'ALL'), /leaf metadata/],
    ['a repeated position', (t: AcmTables) => (t.ACMRTCOND![2]!.SEQUENCEPOS = '2 '), /repeats a position/],
    [
      'a logical operator without operands',
      (t: AcmTables) => (t.ACMRTCOND![1]!.LOGIC_OPER = 'AND'),
      /without operands/,
    ],
    ['a leaf without design-time condition', (t: AcmTables) => t.ACMDTCONDITION!.splice(1, 1), /design-time/],
    ['a leaf without access condition', (t: AcmTables) => t.ACMACCONDITION!.splice(0, 1), /no access condition/],
    ['a leaf of another entity', (t: AcmTables) => (t.ACMACCONDITION![0]!.ENTITY_ID = 'I_OTHER'), /another entity/],
    ['runtime metadata that differs', (t: AcmTables) => (t.ACMRTCOND![1]!.ASPECT_TYPE = ''), /inconsistent/],
    [
      'a runtime inheritance link on a leaf',
      (t: AcmTables) => (t.ACMRTCOND![1]!.ACCONDRTINH_ID = 'AC'.padEnd(32, '1')),
      /inherits runtime/,
    ],
    ['a missing header', (t: AcmTables) => (t.ACMRTHEADER = []), /header is missing/],
    ['two headers', (t: AcmTables) => t.ACMRTHEADER!.push({ ...t.ACMRTHEADER![0]! }), /ambiguous/],
    ['a masking header', (t: AcmTables) => (t.ACMRTHEADER![0]!.MASKING_ELEMENT = 'IBAN'), /plain SELECT/],
    ['an erroneous access control', (t: AcmTables) => (t.ACMRTHEADER![0]!.ERRONEOUS_DCL_EXISTS = 'X'), /plain SELECT/],
    ['another operation', (t: AcmTables) => (t.ACMRTHEADER![0]!.ACM_OPERATION = 'UPDATE'), /plain SELECT/],
    [
      'a functional grant without conditions',
      (t: AcmTables) => {
        t.ACMRTHEADER![0]!.FUNCTIONAL_GRANT = 'X';
        t.ACMRTCOND = [];
      },
      /no condition rows/,
    ],
    ['an unreadable timestamp', (t: AcmTables) => (t.ACMRTHEADER![0]!.CHANGED_AT = '0 '), /UTC timestamp/],
    ['an inactive entity status', (t: AcmTables) => (t.ACMENTITYSTATUS![0]!.STATUS = '1 '), /status/],
    ['an unexpected name-table status', (t: AcmTables) => (t.ACMENTITYSTATUS![0]!.NAMETAB_STATUS = '10 '), /status/],
    ['a missing entity status', (t: AcmTables) => (t.ACMENTITYSTATUS = []), /status/],
    ['a newer own role', (t: AcmTables) => (t.ACMROLE![0]!.CREATED_AT = '20230324070447.4863521 '), /older than/],
    ['a switchable role', (t: AcmTables) => (t.ACMROLE![0]!.SWITCHABLE = 'X'), /switchable/],
    ['a missing role', (t: AcmTables) => (t.ACMROLE = []), /role is missing/],
    ['no role on the entity', (t: AcmTables) => (t.ACMDCLMETADATAEN = []), /no access-control role/],
  ] as Array<[string, (t: AcmTables) => unknown, RegExp]>)('refuses %s', async (_, change, reason) => {
    const tables = acmTables(E);
    change(tables);
    await refusal(tables, reason);
  });

  it('accepts a header generated in the same instant as its role', async () => {
    const tables = acmTables(E);
    tables.ACMROLE![0]!.CREATED_AT = ACM_CHANGED_AT;
    await expect(prove(tables).run).resolves.toEqual([]);
  });

  const inherit = (tables: AcmTables, child: string, parent: string, via: 'entity' | 'role', createdAt: string) => {
    if (via === 'entity') {
      tables.ACMDCLMETADATAIE!.push({ ARTIFACTNAME: child, INHERIT_FROM_ENTITYNAME: parent });
      tables.ACMDCLMETADATAEN!.push({ ARTIFACTNAME: parent, ENTITY_ID: parent });
    } else {
      tables.ACMDCLMETADATAIN!.push({ ARTIFACTNAME: child, INHERIT_FROM_ROLENAME: parent });
    }
    tables.ACMROLE!.push({ NAME: parent, SWITCHABLE: '', CREATED_AT: createdAt });
  };

  it.each(['entity', 'role'] as const)('follows %s inheritance and checks every inherited role', async (via) => {
    const current = acmTables(E);
    inherit(current, E, 'I_PARENT', via, '20230324070000.0000000 ');
    inherit(current, 'I_PARENT', 'I_GRANDPARENT', via, '20230324060000.0000000 ');
    await expect(prove(current).run).resolves.toEqual([]);
    const stale = acmTables(E);
    inherit(stale, E, 'I_PARENT', via, '20230324070000.0000000 ');
    inherit(stale, 'I_PARENT', 'I_GRANDPARENT', via, '20230324073500.0000000 ');
    await refusal(stale, /older than a contributing role/);
  });

  it('refuses an inheritance cycle and an inheritance chain beyond the depth limit', async () => {
    const cycle = acmTables(E);
    inherit(cycle, E, 'I_PARENT', 'entity', ACM_ROLE_CREATED_AT);
    cycle.ACMDCLMETADATAIE!.push({ ARTIFACTNAME: 'I_PARENT', INHERIT_FROM_ENTITYNAME: E });
    await refusal(cycle, /cycle/);
    const deep = acmTables(E);
    for (let level = 0; level < 11; level += 1) {
      inherit(deep, level === 0 ? E : `I_LEVEL_${level - 1}`, `I_LEVEL_${level}`, 'role', ACM_ROLE_CREATED_AT);
    }
    await refusal(deep, /exceeds depth/);
  });

  it('refuses a truncated or incomplete read', async () => {
    const wide = acmTables(E, [{ logic: 'AND', arity: 1000 }, ...Array(1000).fill(ALLOWED_TREE[3]!)]);
    await refusal(wide, /exceeds row limit/);
    const partial = proveAccessControlRuntime(E, async (sql) => {
      const result = acmQuery(acmTables(E), sql);
      return { columns: result.columns.slice(1), rows: result.rows };
    });
    await expect(partial).rejects.toThrow(/omitted a requested column/);
  });

  describe('PFCG mappings', () => {
    const company =
      "( { COMPANYCODE } ) = ASPECT PFCG_AUTH( F_CC_HIER, PFCG_MAPPING = I_COMPANYCODEHIERAUTH, ACTVT = '03' )";
    const mapped = (cond: string, shape: Partial<Extract<AcmNode, { path: string }>> = {}): AcmTables => {
      const tables = withLeaf({ path: 'FIELDVIEW', aspect: 'PFCG_AUTH', op: '=', ...shape, cond });
      addPfcgMapping(tables, 'I_COMPANYCODEHIERAUTH', 'F_CC_HIER', 'I_COMPANYCODEHIERSUBTREE');
      return tables;
    };
    const subtree = { path: 'I_COMPANYCODEHIERAUTH', entity: 'I_COMPANYCODEHIERSUBTREE', origin: 'mapping' };

    it('returns the data source of a mapping and reads only the mapping and its policy', async () => {
      const { run, statements } = prove(mapped(company));
      await expect(run).resolves.toEqual([subtree]);
      expect(statements.slice(-2)).toEqual([
        "SELECT NAME, PARENT_ID, PARENT_TYPE, AUTH_OBJECT, SACF_SCENARIO, MAPPING_VIEW_ENTITYNAME, DATASOURCE_NAME FROM ACMPFCGMAPPING WHERE NAME IN ('I_COMPANYCODEHIERAUTH')",
        expect.stringMatching(/^SELECT ID, CREATED_AT FROM ACMAGGREGATE WHERE ID IN \('AC0A0+1'\)$/),
      ]);
    });

    it.each([
      [
        'a mapped group next to a plain field',
        "( { PROFITCENTER, CONTROLLINGAREA }, GLACCOUNT ) = ASPECT PFCG_AUTH( F_CC_HIER, PFCG_MAPPING = I_COMPANYCODEHIERAUTH, KSTAR, ACTVT = '03' )",
      ],
      [
        'a mapping within an SACF scenario',
        "( { COMPANYCODE } ) = ASPECT PFCG_AUTH( F_CC_HIER IN SCENARIO S_Y, PFCG_MAPPING = I_COMPANYCODEHIERAUTH, ACTVT = '03' )",
      ],
      [
        'a mapping without further fields',
        '( { COMPANYCODE } ) = ASPECT PFCG_AUTH( F_CC_HIER, PFCG_MAPPING = I_COMPANYCODEHIERAUTH )',
      ],
    ])('admits %s', async (_, cond) => {
      await expect(prove(mapped(cond)).run).resolves.toEqual([subtree]);
    });

    it('returns a path target and a mapping source of one leaf, each once', async () => {
      const cond =
        "( { _ACCESSCONTROLSOURCE.BUSINESSPARTNER } ) = ASPECT PFCG_AUTH( B_BUP_DCPD, PFCG_MAPPING = I_BPDATACONTROLLERAUTH, ACTVT = '03' )";
      const tables = acmTables(E, [
        { logic: 'OR', arity: 2 },
        { path: 'PATHVIEW', aspect: 'PFCG_AUTH', op: '=', cond },
        { path: 'PATHVIEW', aspect: 'PFCG_AUTH', op: '=', cond: cond.replace('CONTROLLERAUTH', 'CONTROLLERPRPSAUTH') },
      ]);
      tables.DD08B = [dd08b(E, '_ACCESSCONTROLSOURCE', 'I_BUSINESSPARTNER')];
      addPfcgMapping(tables, 'I_BPDATACONTROLLERAUTH', 'B_BUP_DCPD', 'I_BPDATACONTROLLERUSAGE');
      addPfcgMapping(tables, 'I_BPDATACONTROLLERPRPSAUTH', 'B_BUP_DCPD', 'I_BPDATACONTROLLERUSAGE');
      await expect(prove(tables).run).resolves.toEqual([
        { path: '_ACCESSCONTROLSOURCE', entity: 'I_BUSINESSPARTNER' },
        { path: 'I_BPDATACONTROLLERAUTH', entity: 'I_BPDATACONTROLLERUSAGE', origin: 'mapping' },
      ]);
    });

    it.each([
      ['a group without a mapping', "( { COMPANYCODE } ) = ASPECT PFCG_AUTH( F_CC_HIER, BUKRS, ACTVT = '03' )"],
      [
        'a mapping without a group',
        "( COMPANYCODE ) = ASPECT PFCG_AUTH( F_CC_HIER, PFCG_MAPPING = I_COMPANYCODEHIERAUTH, ACTVT = '03' )",
      ],
      [
        'two groups',
        '( { COMPANYCODE }, { LEDGER } ) = ASPECT PFCG_AUTH( F_CC_HIER, PFCG_MAPPING = I_COMPANYCODEHIERAUTH )',
      ],
      [
        'two mappings',
        '( { COMPANYCODE } ) = ASPECT PFCG_AUTH( F_CC_HIER, PFCG_MAPPING = I_COMPANYCODEHIERAUTH, PFCG_MAPPING = I_X )',
      ],
      [
        'a nested group',
        '( { { COMPANYCODE } } ) = ASPECT PFCG_AUTH( F_CC_HIER, PFCG_MAPPING = I_COMPANYCODEHIERAUTH )',
      ],
      [
        'a mapping name as literal',
        "( { COMPANYCODE } ) = ASPECT PFCG_AUTH( F_CC_HIER, PFCG_MAPPING = 'I_COMPANYCODEHIERAUTH' )",
      ],
    ])('refuses %s', async (_, cond) => {
      await refusal(mapped(cond), /not a whitelisted/);
    });

    it('refuses a mapping compared with ?=', async () => {
      await refusal(mapped(company.replace(') =', ') ?='), { op: '?=' }), /not a whitelisted/);
    });

    it.each([
      [
        'a mapping missing from the policies',
        (t: AcmTables): void => {
          t.ACMPFCGMAPPING = [];
        },
        /mapping I_COMPANYCODEHIERAUTH is missing/,
      ],
      [
        'an ambiguous mapping',
        (t: AcmTables): void => addPfcgMapping(t, 'I_COMPANYCODEHIERAUTH', 'F_CC_HIER', 'I_OTHER'),
        /is ambiguous/,
      ],
      [
        'another authorization object',
        (t: AcmTables): void => {
          t.ACMPFCGMAPPING![0]!.AUTH_OBJECT = 'F_OTHER';
        },
        /not a plain data-source mapping/,
      ],
      [
        'an SACF scenario on the mapping',
        (t: AcmTables): void => {
          t.ACMPFCGMAPPING![0]!.SACF_SCENARIO = 'S_Y';
        },
        /not a plain data-source mapping/,
      ],
      [
        'a mapping view',
        (t: AcmTables): void => {
          t.ACMPFCGMAPPING![0]!.MAPPING_VIEW_ENTITYNAME = 'I_VIEW';
        },
        /not a plain data-source mapping/,
      ],
      [
        'another parent type',
        (t: AcmTables): void => {
          t.ACMPFCGMAPPING![0]!.PARENT_TYPE = 'ROLE';
        },
        /not a plain data-source mapping/,
      ],
      [
        'an invalid data source',
        (t: AcmTables): void => {
          t.ACMPFCGMAPPING![0]!.DATASOURCE_NAME = '';
        },
        /not an access-control artifact name/,
      ],
      [
        'a missing policy',
        (t: AcmTables): void => {
          t.ACMAGGREGATE = [];
        },
        /access policy of PFCG mapping I_COMPANYCODEHIERAUTH is missing/,
      ],
      [
        'a policy newer than the header',
        (t: AcmTables): void => {
          t.ACMAGGREGATE![0]!.CREATED_AT = '20230324070447.4863521 ';
        },
        /older than a PFCG mapping policy/,
      ],
    ] as const)('refuses %s', async (_, change, reason) => {
      const tables = mapped(company);
      change(tables);
      await refusal(tables, reason);
    });

    it('admits a policy created in the same instant as the header', async () => {
      const tables = mapped(company);
      tables.ACMAGGREGATE![0]!.CREATED_AT = ACM_CHANGED_AT;
      await expect(prove(tables).run).resolves.toEqual([subtree]);
    });

    it('refuses more than 16 mappings', async () => {
      const leaves: AcmNode[] = Array.from({ length: 17 }, (_, index) => ({
        path: 'FIELDVIEW',
        aspect: 'PFCG_AUTH',
        op: '=',
        cond: `( { COMPANYCODE } ) = ASPECT PFCG_AUTH( F_CC_HIER, PFCG_MAPPING = I_MAP_${index} )`,
      }));
      await refusal(acmTables(E, [{ logic: 'OR', arity: 17 }, ...leaves]), /more than 16 PFCG mappings/);
    });
  });

  describe('configuration functions', () => {
    const configured = (entity: string, rest = ', QUANTIFIER => EXISTS'): AcmNode => ({
      path: 'FIELDVIEW',
      op: '=',
      cond: `CUSTOM_CONFIGURATION_VALUES( ENTITY => ${entity}, FIELD => CONFIG_VALUE${rest} ) = 'X'`,
    });
    const source = (entity: string) => ({
      path: 'CUSTOM_CONFIGURATION_VALUES',
      entity,
      origin: 'configuration',
    });

    it('returns each configuration entity once, without further reads', async () => {
      const tree = [
        { logic: 'OR', arity: 3 },
        configured('I_CONFIG'),
        configured('/NS/CONFIG'),
        configured('I_CONFIG'),
      ];
      const { run, statements } = prove(acmTables(E, tree as AcmNode[]));
      await expect(run).resolves.toEqual([source('I_CONFIG'), source('/NS/CONFIG')]);
      expect(statements).toHaveLength(9);
    });

    it.each(['', ', QUANTIFIER => ALL'])('admits the arguments "%s"', async (rest) => {
      await expect(prove(withLeaf(configured('I_CONFIG', rest))).run).resolves.toEqual([source('I_CONFIG')]);
    });

    it('refuses more than 16 configuration entities', async () => {
      const leaves = Array.from({ length: 17 }, (_, index) => configured(`I_CONFIG_${index}`));
      await refusal(acmTables(E, [{ logic: 'OR', arity: 17 }, ...leaves]), /more than 16 configuration entities/);
    });
  });

  it('refuses a truncated condition text', async () => {
    const tables = acmTables(E);
    tables.ACMACCONDITION![0]!.COND_CANON_EXTUSE = 'X';
    await refusal(tables, /truncated condition text/);
  });

  describe('association paths', () => {
    const path = (cond: string, shape: Partial<Extract<AcmNode, { path: string }>> = {}): AcmNode => ({
      path: 'PATHVIEW',
      op: '=',
      ...shape,
      cond,
    });
    const withPath = (leaf: AcmNode, rows: ReturnType<typeof dd08b>[]): AcmTables => ({
      ...withLeaf(leaf),
      DD08B: rows,
    });
    const supplier = [dd08b(E, '_SUPPLIER', 'I_SUPPLIER')];

    it.each([
      [
        'a to-one path compared with the caller authorization',
        path("( _SUPPLIER.AUTHORIZATIONGROUP ) ?= ASPECT PFCG_AUTH( F_BKPF_BEK, BRGRU, ACTVT = '03' )", {
          aspect: 'PFCG_AUTH',
          op: '?=',
        }),
        supplier,
        [{ path: '_SUPPLIER', entity: 'I_SUPPLIER' }],
      ],
      [
        'a prefix-renamed path from inherited conditions',
        path("( /SAP/1__SUPPLIER.AUTHORIZATIONGROUP ) ?= ASPECT PFCG_AUTH( F_BKPF_BEK, BRGRU, ACTVT = '03' )", {
          aspect: 'PFCG_AUTH',
          op: '?=',
        }),
        [dd08b(E, '/SAP/1__SUPPLIER', 'I_SUPPLIER')],
        [{ path: '/SAP/1__SUPPLIER', entity: 'I_SUPPLIER' }],
      ],
      [
        'own elements and paths in one authorization',
        path(
          "( SALESORGANIZATION, _SERVICEDOCUMENT.SALESOFFICE, _SERVICEDOCUMENT.SALESGROUP ) ?= ASPECT PFCG_AUTH( CRMS4_SLSO, VKORG, VKBUR, VKGRP, ACTVT = '03' )",
          { aspect: 'PFCG_AUTH', op: '?=' },
        ),
        [dd08b(E, '_SERVICEDOCUMENT', 'I_SRVCDOCBYDOCUMENTTYPE', 'W')],
        [{ path: '_SERVICEDOCUMENT', entity: 'I_SRVCDOCBYDOCUMENTTYPE' }],
      ],
      [
        'a path checked in an SACF scenario',
        path(
          "( _TYPE.SITNANCHOROBJECTSOT ) = ASPECT PFCG_AUTH( S_SITNTYPE IN SCENARIO SIT2_TYPE, SITAOSOT, ACTVT = '03' )",
          {
            aspect: 'PFCG_AUTH',
          },
        ),
        [dd08b(E, '_TYPE', 'I_SITNTYPE')],
        [{ path: '_TYPE', entity: 'I_SITNTYPE' }],
      ],
      [
        'a path compared with the user aspect',
        path('_CURRENTCOSTCENTER.COSTCTRRESPONSIBLEUSER = ASPECT USER', { aspect: 'USER' }),
        [dd08b(E, '_CURRENTCOSTCENTER', 'I_COSTCENTER')],
        [{ path: '_CURRENTCOSTCENTER', entity: 'I_COSTCENTER' }],
      ],
      [
        'a filtered two-step path',
        path(
          "_FIXEDASSET._FIXEDASSETASSGMT[ 1: VALIDITYENDDATE >= $SESSION.SYSTEM_DATE AND VALIDITYSTARTDATE <= $SESSION.SYSTEM_DATE ].COSTCENTER = ''",
        ),
        [dd08b(E, '_FIXEDASSET', 'I_FIXEDASSET'), dd08b('I_FIXEDASSET', '_FIXEDASSETASSGMT', 'I_FIXEDASSETASSGMT')],
        [
          { path: '_FIXEDASSET', entity: 'I_FIXEDASSET' },
          { path: '_FIXEDASSET._FIXEDASSETASSGMT', entity: 'I_FIXEDASSETASSGMT' },
        ],
      ],
      [
        'a path parameterized with the session',
        path("_CHARACTERISTIC( P_KEYDATE : $SESSION.SYSTEM_DATE ).CHARCMAINTAUTHGRP = ''"),
        [dd08b(E, '_CHARACTERISTIC', 'I_CLFNCHARACTERISTICFORKEYDATE', 'R')],
        [{ path: '_CHARACTERISTIC', entity: 'I_CLFNCHARACTERISTICFORKEYDATE' }],
      ],
      [
        'an ALL quantifier over a path',
        path("ALL ( _CHANGEREQUESTLOG.SALESDOCUMENTTYPE ) = ASPECT PFCG_AUTH( V_VBAK_AAT, AUART, ACTVT = '03' )", {
          aspect: 'PFCG_AUTH',
          quantifier: 'ALL',
        }),
        [dd08b(E, '_CHANGEREQUESTLOG', 'I_CHANGEREQUESTLOG')],
        [{ path: '_CHANGEREQUESTLOG', entity: 'I_CHANGEREQUESTLOG' }],
      ],
      [
        'an EXISTS quantifier over a path to a table',
        path('EXISTS _WORKITEM._TASKRECIPIENT.WORKFLOWTASKRECIPIENT = $SESSION.USER', { quantifier: 'EXISTS' }),
        [dd08b(E, '_WORKITEM', 'I_WORKITEM'), dd08b('I_WORKITEM', '_TASKRECIPIENT', 'SWWUSERWI', 'T')],
        [
          { path: '_WORKITEM', entity: 'I_WORKITEM' },
          { path: '_WORKITEM._TASKRECIPIENT', entity: 'SWWUSERWI' },
        ],
      ],
    ] as const)('returns the targets of %s', async (_, leaf, rows, targets) => {
      const { run, statements } = prove(withPath(leaf, [...rows]));
      await expect(run).resolves.toEqual(targets);
      const sources = new Set(rows.map((row) => row.STRUCOBJN));
      expect(statements.filter((sql) => sql.includes('FROM DD08B'))).toHaveLength(sources.size);
    });

    it('resolves an inherited path through the entry entity, not the inheritance source', async () => {
      const leaf = path('( _SUPPLIER.AUTHORIZATIONGROUP ) ?= ASPECT PFCG_AUTH( F_BKPF_BEK, BRGRU )', {
        aspect: 'PFCG_AUTH',
        op: '?=',
      });
      const rows = [dd08b('I_GLACCOUNTLINEITEM', '_SUPPLIER', 'I_OTHERSUPPLIER'), ...supplier];
      await expect(prove(withPath(leaf, rows)).run).resolves.toEqual([{ path: '_SUPPLIER', entity: 'I_SUPPLIER' }]);
      await refusal(
        withPath(leaf, rows.slice(0, 1)),
        /association _SUPPLIER of ZARC1_ACM_ENTITY is not in the catalog/,
      );
    });

    const deep = `${Array.from({ length: 9 }, (_, i) => `_A${i}`).join('.')}.X = 'A'`;
    const wide = `( ${Array.from({ length: 33 }, (_, i) => `_A${i}.X`).join(', ')} ) = ASPECT PFCG_AUTH( S_X, F )`;
    it.each([
      ['an association missing from the catalog', path("_SUPPLIER.X = 'A'"), [], /not in the catalog/],
      [
        'an ambiguous association',
        path("_SUPPLIER.X = 'A'"),
        [...supplier, { ...supplier[0]!, NODENAME: '.NODE2' }],
        /ambiguous/,
      ],
      ['an abstract target', path("_SUPPLIER.X = 'A'"), [dd08b(E, '_SUPPLIER', 'I_ABSTRACT', 'A')], /targets kind A/],
      ['a hierarchy target', path("_SUPPLIER.X = 'A'"), [dd08b(E, '_SUPPLIER', 'I_HIERARCHY', 'H')], /targets kind H/],
      ['a filter with a nested path', path("_SUPPLIER[ _BANK.COUNTRY = 'DE' ].X = 'A'"), supplier, /not a whitelisted/],
      [
        'a filter comparing elements',
        path("_SUPPLIER[ CREATEDBY = CHANGEDBY ].X = 'A'"),
        supplier,
        /not a whitelisted/,
      ],
      ['a filter with a function', path("_SUPPLIER[ UPPER( NAME ) = 'A' ].X = 'A'"), supplier, /not a whitelisted/],
      ['a parameter from an element', path("_SUPPLIER( P_DATE : POSTINGDATE ).X = 'A'"), supplier, /not a whitelisted/],
      ['a parameter from the caller', path("_SUPPLIER( P_DATE : $PARAMETERS.P_DATE ).X = 'A'"), supplier, /parameter/],
      ['a filter on the compared element', path("_SUPPLIER.X[ Y = 'B' ] = 'A'"), supplier, /not a whitelisted/],
      [
        'a bypass clause on a path',
        path("ALL _SUPPLIER.X BYPASS WHEN IS INITIAL = 'A'", { quantifier: 'ALL' }),
        supplier,
        /not a whitelisted/,
      ],
      ['a path leaf without a path', path("COMPANYCODE = '1000'"), supplier, /not a whitelisted/],
      [
        'a path on an own-element leaf',
        path("_SUPPLIER.X = 'A'", { path: 'FIELDVIEW' }),
        supplier,
        /not a whitelisted/,
      ],
      ['an unknown quantifier', path("SOME _SUPPLIER.X = 'A'", { quantifier: 'SOME' }), supplier, /quantifier/],
      ['a path deeper than the step limit', path(deep), [], /more than 8 associations/],
      [
        'more associations than the resolution limit',
        path(wide, { aspect: 'PFCG_AUTH' }),
        Array.from({ length: 33 }, (_, i) => dd08b(E, `_A${i}`, `I_A${i}`)),
        /exceed 32 associations/,
      ],
    ] as const)('refuses %s', async (_, leaf, rows, reason) => {
      await refusal(withPath(leaf, [...rows]), reason);
    });

    it('refuses a quantifier that differs between runtime and condition', async () => {
      const tables = withPath(path("ALL _SUPPLIER.X = 'A'", { quantifier: 'ALL' }), supplier);
      tables.ACMRTCOND![2]!.QUANTIFIER = 'EXISTS';
      await refusal(tables, /inconsistent/);
    });
  });
});
