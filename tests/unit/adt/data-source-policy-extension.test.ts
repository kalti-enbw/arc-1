import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { DataSourceBlocklistGuard } from '../../../src/adt/data-source-policy.js';
import { AdtApiError } from '../../../src/adt/errors.js';
import { analyzeSqlDataSources } from '../../../src/adt/sql-source-analyzer.js';
import { type AcmTables, acmQuery, acmTables } from '../../helpers/acm-runtime.js';

/**
 * CDS views with classic extend views and view entities with extensions under the blocklist. The graphs
 * are SAP_BASIS 816 captures of standard views; customer objects are replaced by neutral ZEXT_* names.
 */
const fixture = (name: string) =>
  readFileSync(new URL(`../../fixtures/xml/cds-dependency-graph-816-extended-${name}.xml`, import.meta.url), 'utf8');
const EXTENDED_VIEW = 'http://www.sap.com/adt/relations/ddic/ddl/extendedView';

type Extension = { name: string; type?: string; append: string; text: string };
interface World {
  base: string;
  graph: string;
  /** Classic CDS views only; a view entity (`kind: 'X'`) has none. */
  sqlView: string;
  /** `X`: the base is a view entity and `generated` holds its DDCDS_FROMCLAUSE sources. */
  kind?: 'X';
  /** DDLS name -> source text of every CDS node of the graph and of every extension. */
  sources: Record<string, string>;
  extensions: Extension[];
  /** DD26S rows of the generated SQL view of the base, or DDCDS_FROMCLAUSE rows of a view entity. */
  generated: string[];
  /** Entities whose repository search answers as CDS (all others are tables). */
  cds?: string[];
}

const PROFITCENTER: World = {
  base: 'I_PROFITCENTER',
  graph: fixture('profitcenter'),
  sqlView: 'IFIPROFITCENTER',
  sources: {
    I_PROFITCENTER:
      'define view I_ProfitCenter as select from cepc association [0..1] to E_ProfitCenter as _Extension on $projection.ProfitCenter = _Extension.ProfitCenter { key cepc.prctr as ProfitCenter, _Extension }',
    E_PROFITCENTER: 'define view E_ProfitCenter as select from cepc { key cepc.prctr as ProfitCenter }',
  },
  extensions: [
    {
      name: 'ZEXT_PROFITCENTERBASIC',
      append: 'ZEXTAPPPROFITCTR',
      text: `@AbapCatalog.sqlViewAppendName: 'ZEXTAPPPROFITCTR'
@EndUserText.label: 'Extension for I_ProfitCenter'
extend view I_ProfitCenter with ZEXT_ProfitCenterBasic
{
  _Extension.ZZApplication as ZZApplication,
  _Extension.ZZJointVenture
}`,
    },
  ],
  generated: ['CEPC', 'EFIPROFITCENTER'],
};

const BUSINESSPARTNER: World = {
  base: 'I_BUSINESSPARTNER',
  graph: fixture('businesspartner'),
  sqlView: 'IBUSINESSPARTNER',
  sources: {
    I_BUSINESSPARTNER: 'define view I_BusinessPartner as select from but000 { key but000.partner as BusinessPartner }',
    E_BP_D: 'define view E_BP_D as select from but000 { key but000.partner as BusinessPartner }',
    ZEXT_BPUTILS: 'define view entity ZEXT_BpUtils as select from ekun { key ekun.kunnr as BusinessPartnerID }',
  },
  extensions: [
    {
      name: 'X_I_BUSINESSPARTNER',
      append: 'XIBUSPART',
      text: 'extend view I_BusinessPartner with X_I_BusinessPartner { but000.xdele as IsMarkedForArchiving }',
    },
    {
      name: 'ZEXT_BP_BASIC',
      append: 'ZEXTBPB',
      text: 'extend view I_BusinessPartner with ZEXT_BP_Basic { _BusinessPartnerExt.ZZBPFlag as ZZBPFlag }',
    },
    {
      name: 'ZEXT_BP_UTILS',
      append: 'ZEXTBPUTILS',
      text: `extend view I_BusinessPartner with ZEXT_BP_Utils
  association [0..1] to ZEXT_BpUtils as _BusinessPartnerUtils on $projection.BusinessPartner = _BusinessPartnerUtils.BusinessPartnerID
{
  _BusinessPartnerUtils.BusinessPartnerID as ZZUtilsPartner,
  _BusinessPartnerUtils
}`,
    },
  ],
  // DDDDLCHARTYPES comes from the view generation and is never part of the SQL graph.
  generated: ['BUT000', 'EBP_D', 'ZEXT_BPUTILS', 'DDDDLCHARTYPES'],
  cds: ['I_BUSINESSPARTNER', 'ZEXT_BPUTILS', 'E_BP_D'],
};

const COUNTRY: World = {
  base: 'I_COUNTRY',
  graph: fixture('country'),
  sqlView: 'IFICOUNTRY',
  sources: { I_COUNTRY: 'define view I_Country as select from t005 { key t005.land1 as Country }' },
  extensions: [
    {
      name: 'X_BNK_I_COUNTRY',
      append: 'XBNKICOUNTRY',
      text: 'extend view I_Country with X_BNK_I_Country { cast( t005.land1 as abap.char( 3 ) preserving type ) as BankCountry }',
    },
    {
      name: 'X_S4C_I_COUNTRY',
      append: 'XS4CICOUNTRY',
      text: `extend view I_Country with X_S4C_I_Country
  association [0..*] to I_CountryHierNodeEnhanced as _hier on $projection.Country = _hier.Country
{
  _hier
}`,
    },
  ],
  generated: ['T005'],
};

function tables(world: World, change: (rows: AcmTables) => void = () => {}): AcmTables {
  const rows = world.kind === 'X' ? entityTables(world) : classicTables(world);
  // An entry entity with an access control needs the runtime proof; the allowed tree reads nothing.
  Object.assign(rows, acmTables(world.base));
  change(rows);
  return rows;
}

function classicTables({ base, sqlView, extensions, generated }: World): AcmTables {
  return {
    DDLDEPENDENCY: [{ DDLNAME: base, OBJECTTYPE: 'VIEW', STATE: 'A', OBJECTNAME: sqlView }],
    DDDDLSRC: extensions.map(({ name, type }) => ({
      DDLNAME: name,
      SOURCE_TYPE: type ?? 'E',
      PARENTNAME: base,
      AS4LOCAL: 'A',
    })),
    DD27S: extensions.map(({ append }) => ({
      VIEWNAME: sqlView,
      VIEWFIELD: '.APPEND',
      TABNAME: append,
      AS4LOCAL: 'A',
    })),
    DD26S: generated.map((TABNAME, index) => ({
      VIEWNAME: sqlView,
      TABPOS: String(index + 1).padStart(4, '0'),
      TABNAME,
      AS4LOCAL: 'A',
    })),
  };
}

/** A view entity has one dependency row, its CDS entity, and its sources in the CDS catalog. */
function entityTables({ base, extensions, generated }: World): AcmTables {
  return {
    DDLDEPENDENCY: [{ DDLNAME: base, OBJECTTYPE: 'STOB', STATE: 'A', OBJECTNAME: base }],
    DDDDLSRC: extensions.map(({ name, type }) => ({
      DDLNAME: name,
      SOURCE_TYPE: type ?? 'X',
      PARENTNAME: base,
      AS4LOCAL: 'A',
    })),
    DDCDS_FROMCLAUSE: generated.map((BASE_OBJ_NAME, index) => ({
      ENTITY_NAME: base,
      BASE_OBJ_POS: String(index + 1),
      BASE_OBJ_NAME,
      AS4LOCAL: 'A',
    })),
  };
}

function backend(world: World, rows: AcmTables = tables(world)) {
  const cds = new Set(world.cds ?? Object.keys(world.sources));
  const texts = { ...world.sources, ...Object.fromEntries(world.extensions.map((e) => [e.name, e.text])) };
  return {
    searchObject: vi.fn(async (name: string) => [
      cds.has(name)
        ? {
            objectName: name,
            objectType: 'STOB/DO',
            uri: `/sap/bc/adt/ddic/ddl/sources/${name.toLowerCase()}/source/main#name=${name.toLowerCase()}`,
          }
        : { objectName: name, objectType: 'TABL/DT', uri: `/sap/bc/adt/ddic/tables/${name.toLowerCase()}` },
    ]),
    readTableReplacement: vi.fn(async () => undefined),
    readAccessControlRows: vi.fn(async (sql: string) => acmQuery(rows, sql)),
    dependencyGraphAccept: () => undefined,
    readDependencyGraph: vi.fn(async (_path: string) => world.graph),
    readActiveDdlMetadata: vi.fn(async (name: string) => {
      const link =
        name === world.base ? `<atom:link rel="${EXTENDED_VIEW}" href="source/main#name=${world.base}"/>` : '';
      return `<ddl:ddlSource xmlns:ddl="http://www.sap.com/adt/ddic/ddlsources" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:name="${name}" adtcore:type="DDLS/DF" adtcore:version="active">${link}</ddl:ddlSource>`;
    }),
    readActiveDdlSource: vi.fn(async (name: string) => ({ statusCode: 200, source: texts[name] ?? '' })),
  };
}

const enforce = (world: World, blocked = ['USR02'], b = backend(world)) =>
  new DataSourceBlocklistGuard(blocked, b).enforceSources([world.base]);
const withExtension = (world: World, text: string): World => ({
  ...world,
  extensions: [{ ...world.extensions[0]!, text }],
  generated: world.generated,
});
const refusal = (reason: RegExp) =>
  expect.objectContaining({ code: 'DATA_LINEAGE_UNRESOLVED', reason: expect.stringMatching(reason) });

/** Graph leaf of the table CEPC. */
const CEPC =
  '<abapsource:elementInfo adtcore:uri="/sap/bc/adt/ddic/tables/cepc" adtcore:type="TABL/DT" adtcore:name="CEPC"><abapsource:properties><abapsource:entry abapsource:key="TYPE">TABLE</abapsource:entry><abapsource:entry abapsource:key="RELATION">FROM</abapsource:entry><abapsource:entry abapsource:key="NODE_NAME">CEPC</abapsource:entry><abapsource:entry abapsource:key="DB_EXISTS">X</abapsource:entry><abapsource:entry abapsource:key="AC_STATE">NA</abapsource:entry></abapsource:properties></abapsource:elementInfo>';

describe('CDS views with classic extend views', () => {
  it('admits a base view whose extension reads through path fields of the base', async () => {
    const b = backend(PROFITCENTER);
    await expect(enforce(PROFITCENTER, ['USR02'], b)).resolves.toBeUndefined();
    expect(b.readActiveDdlSource).toHaveBeenCalledWith('ZEXT_PROFITCENTERBASIC');
    // CEPC and EFIPROFITCENTER are graph nodes; neither needs a proof of its own.
    expect(b.searchObject.mock.calls.map(([name]) => name)).toEqual(['I_PROFITCENTER']);
    const statements = b.readAccessControlRows.mock.calls.map(([sql]) => sql.match(/FROM (\S+)/)?.[1]);
    expect(statements).toEqual(expect.arrayContaining(['DDLDEPENDENCY', 'DDDDLSRC', 'DD27S', 'DD26S']));
    for (const [sql] of b.readAccessControlRows.mock.calls.filter(([sql]) => /FROM DD/.test(sql))) {
      expect(sql).not.toMatch(/JOIN|\bSOURCE\b/);
    }
  });

  it('proves a generated-view source that the graph does not name, without a fixed allow list', async () => {
    const b = backend(BUSINESSPARTNER);
    await expect(enforce(BUSINESSPARTNER, ['USR02'], b)).resolves.toBeUndefined();
    expect(b.searchObject.mock.calls.map(([name]) => name)).toContain('DDDDLCHARTYPES');
    expect(b.readTableReplacement).toHaveBeenCalledWith('DDDDLCHARTYPES');
    for (const extension of BUSINESSPARTNER.extensions) {
      expect(b.readActiveDdlSource).toHaveBeenCalledWith(extension.name);
    }
  });

  it.each([
    ['a table the graph does not name', 'DDDDLCHARTYPES'],
    ['a table behind an extension join', 'EKUN'],
  ])('denies %s when it is blocked', async (_, blocked) => {
    await expect(enforce(BUSINESSPARTNER, [blocked])).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      matchedSource: blocked,
    });
  });

  it('denies a blocked generated-view source with its path when only DD26S lists it', async () => {
    const world = { ...PROFITCENTER, generated: [...PROFITCENTER.generated, 'USR02'] };
    await expect(enforce(world)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      matchedSource: 'USR02',
      sourcePath: ['I_PROFITCENTER', 'USR02'],
    });
  });

  it('refuses a generated-view source whose lineage is unresolved', async () => {
    const world = { ...PROFITCENTER, generated: [...PROFITCENTER.generated, 'ZEXT_UNKNOWN'] };
    const b = backend(world);
    const search = b.searchObject.getMockImplementation()!;
    b.searchObject.mockImplementation(async (name: string) => (name === 'ZEXT_UNKNOWN' ? [] : search(name)));
    await expect(enforce(world, ['USR02'], b)).rejects.toMatchObject({
      reason: expect.stringMatching(/extension outside the SQL graph: extension source ZEXT_UNKNOWN/),
    });
  });

  it('refuses a generated-view source whose lineage leads back to the extended view', async () => {
    const entry = (ddls: string, entity: string, node: string, relation: string, children: string) =>
      `<abapsource:elementInfo adtcore:uri="/sap/bc/adt/ddic/ddl/sources/${ddls.toLowerCase()}" adtcore:type="DDLS/DF" adtcore:name="${ddls}"><abapsource:properties><abapsource:entry abapsource:key="TYPE">CDS_VIEW</abapsource:entry><abapsource:entry abapsource:key="RELATION">${relation}</abapsource:entry><abapsource:entry abapsource:key="ENTITY_NAME">${entity}</abapsource:entry><abapsource:entry abapsource:key="NODE_NAME">${node}</abapsource:entry><abapsource:entry abapsource:key="DB_EXISTS">X</abapsource:entry><abapsource:entry abapsource:key="AC_STATE">NONE</abapsource:entry></abapsource:properties>${children}</abapsource:elementInfo>`;
    const xmlns = ' xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core"';
    const root = entry('I_PROFITCENTER', 'I_ProfitCenter', 'IFIPROFITCENTER', '', CEPC).replace(
      '<abapsource:elementInfo ',
      `<abapsource:elementInfo${xmlns} `,
    );
    const loop = entry(
      'ZEXT_LOOP',
      'ZEXT_Loop',
      'ZEXTLOOP',
      '',
      entry('I_PROFITCENTER', 'I_ProfitCenter', 'IFIPROFITCENTER', 'FROM', CEPC),
    ).replace('<abapsource:elementInfo ', `<abapsource:elementInfo${xmlns} `);
    const world: World = {
      ...PROFITCENTER,
      graph: root,
      sources: {
        ...PROFITCENTER.sources,
        ZEXT_LOOP: 'define view ZEXT_Loop as select from I_ProfitCenter { key ProfitCenter }',
      },
      generated: ['CEPC', 'ZEXT_LOOP'],
    };
    const b = backend(
      world,
      tables(world, (rows) => Object.assign(rows, { ACMRTHEADER: [] })),
    );
    b.readDependencyGraph.mockImplementation(async (path: string) => (path.includes('ZEXT_LOOP') ? loop : root));
    await expect(enforce(world, ['USR02'], b)).rejects.toMatchObject({
      reason: expect.stringMatching(/leads back to the view/),
    });
  });

  it('does not check an association an extension only exposes', async () => {
    const b = backend(COUNTRY);
    await expect(enforce(COUNTRY, ['USR02'], b)).resolves.toBeUndefined();
    // The target I_CountryHierNodeEnhanced is not part of any proof.
    expect(b.searchObject.mock.calls.map(([name]) => name)).toEqual(['I_COUNTRY']);
    expect(b.readActiveDdlSource).toHaveBeenCalledWith('X_S4C_I_COUNTRY');
  });

  // The rule above holds only while a path expression cannot reach such a target. If the analyzer ever
  // admits CDS path expressions under a blocklist, an exposed association needs its own lineage proof.
  it('depends on the analyzer refusing CDS association and column paths', () => {
    expect(() => analyzeSqlDataSources('SELECT * FROM i_country\\_hier')).toThrow(/CDS association path/);
    expect(() => analyzeSqlDataSources('SELECT \\_hier-country FROM i_country')).toThrow(/CDS column path/);
    expect(() => analyzeSqlDataSources('SELECT _hier.country FROM i_country')).toThrow();
  });

  describe('keeps the extension refusal', () => {
    const outside = /extension outside the SQL graph/;

    it.each([
      [
        'an extension count that differs from the append views',
        (rows: AcmTables) => rows.DD27S!.pop(),
        /has 0 append views/,
      ],
      [
        'a view entity extension of a view with an SQL view',
        (rows: AcmTables) => (rows.DDDDLSRC![0]!.SOURCE_TYPE = 'X'),
        /not a view entity/,
      ],
      [
        'an unknown extension type',
        (rows: AcmTables) => (rows.DDDDLSRC![0]!.SOURCE_TYPE = ''),
        /neither a classic extend view nor a view entity extension/,
      ],
      [
        'extensions of two kinds',
        (rows: AcmTables) => rows.DDDDLSRC!.push({ ...rows.DDDDLSRC![0]!, DDLNAME: 'ZEXT_OTHER', SOURCE_TYPE: 'X' }),
        /ZEXT_OTHER is of another kind/,
      ],
      ['no extension in the catalog', (rows: AcmTables) => (rows.DDDDLSRC = []), /no extend view/],
      ['no active SQL view', (rows: AcmTables) => (rows.DDLDEPENDENCY = []), /0 active SQL views/],
      [
        'two active SQL views',
        (rows: AcmTables) => rows.DDLDEPENDENCY!.push({ ...rows.DDLDEPENDENCY![0]!, OBJECTNAME: 'IOTHER' }),
        /has 2 active SQL views instead of one/,
      ],
      ['no generated-view source', (rows: AcmTables) => (rows.DD26S = []), /has no sources/],
      [
        'more than 64 generated-view sources',
        (rows: AcmTables) =>
          (rows.DD26S = Array.from({ length: 65 }, (_, i) => ({
            VIEWNAME: 'IFIPROFITCENTER',
            TABNAME: `T${i}`,
            AS4LOCAL: 'A',
          }))),
        /row limit 64/,
      ],
      [
        'more than 64 extensions',
        (rows: AcmTables) =>
          (rows.DDDDLSRC = Array.from({ length: 65 }, (_, i) => ({
            DDLNAME: `ZEXT_${i}`,
            SOURCE_TYPE: 'E',
            PARENTNAME: 'I_PROFITCENTER',
            AS4LOCAL: 'A',
          }))),
        /row limit 64/,
      ],
    ])('for %s', async (_, change, reason) => {
      const b = backend(PROFITCENTER, tables(PROFITCENTER, change));
      await expect(enforce(PROFITCENTER, ['USR02'], b)).rejects.toMatchObject({
        code: 'DATA_LINEAGE_UNRESOLVED',
        reason: expect.stringMatching(outside),
      });
      await expect(enforce(PROFITCENTER, ['USR02'], b)).rejects.toMatchObject({
        reason: expect.stringMatching(reason),
      });
      expect(b.readActiveDdlSource).not.toHaveBeenCalledWith('ZEXT_PROFITCENTERBASIC');
    });

    it.each([
      ['a catalog table that cannot be read', () => Promise.reject(new AdtApiError('no table', 400, '/q', ''))],
      ['a catalog read without the requested column', () => Promise.resolve({ columns: ['DDLNAME'], rows: [] })],
    ])('for %s', async (_, read) => {
      const b = backend(PROFITCENTER);
      const acm = b.readAccessControlRows.getMockImplementation()!;
      b.readAccessControlRows.mockImplementation(async (sql: string) =>
        /FROM (DDLDEPENDENCY|DDDDLSRC)/.test(sql) ? await read() : acm(sql),
      );
      await expect(enforce(PROFITCENTER, ['USR02'], b)).rejects.toMatchObject(refusal(outside));
    });

    it.each(['DDDDLSRC', 'DD26S', 'DD27S', 'DDLDEPENDENCY'])('when %s is on the blocklist', async (table) => {
      const b = backend(PROFITCENTER);
      await expect(enforce(PROFITCENTER, [table], b)).rejects.toMatchObject({ code: expect.any(String) });
      expect(b.readActiveDdlSource).not.toHaveBeenCalledWith('ZEXT_PROFITCENTERBASIC');
    });

    it('when an extension text cannot be read completely', async () => {
      const b = backend(PROFITCENTER);
      b.readActiveDdlSource.mockImplementation(async (name: string) =>
        name === 'ZEXT_PROFITCENTERBASIC'
          ? { statusCode: 206, source: PROFITCENTER.extensions[0]!.text }
          : { statusCode: 200, source: PROFITCENTER.sources[name] ?? '' },
      );
      await expect(enforce(PROFITCENTER, ['USR02'], b)).rejects.toMatchObject({
        reason: expect.stringMatching(/ZEXT_PROFITCENTERBASIC requires a complete response/),
      });
    });
  });

  describe('extension text', () => {
    const header = 'extend view I_ProfitCenter with ZEXT_ProfitCenterBasic';
    const association = `association [0..1] to I_CostCenter as _CostCenter on $projection.ProfitCenter = _CostCenter.ProfitCenter`;

    it.each([
      [
        'comments and literal annotations',
        `// header\n/* block */\n@EndUserText.label: 'a { b'\n${header} { cepc.prctr as ZZA }`,
      ],
      [
        'an annotation record before an element',
        `${header} {\n @Consumption: { filter: { selectionType: #SINGLE } }\n cepc.prctr as ZZA }`,
      ],
      [
        'a plain element, an alias element and a namespaced element',
        `${header} { prctr, cepc.kokrs as ZZB, equi./SPACE/IUUA_VOLTAGE as ZZC }`,
      ],
      [
        'a cast with the preserving type clause',
        `${header} { cast( cepc.prctr as abap.char( 10 ) preserving type ) as ZZD }`,
      ],
      ['a cast with decimals', `${header} { cast( amount as abap.dec( 13, 2 ) ) as ZZE }`],
      [
        'an enumeration annotation written as a literal',
        `@AccessControl.personalData.blocking: #('TRANSACTIONAL_DATA')\n${header} { cepc.prctr as ZZA }`,
      ],
      ['an association and a path element', `${header} ${association} { _CostCenter.CostCenter as ZZF, _CostCenter }`],
    ])('admits %s', async (_, text) => {
      await expect(enforce(withExtension(PROFITCENTER, text))).resolves.toBeUndefined();
    });

    it.each([
      ['a union', `${header} { cepc.prctr as ZZA } union select from cepc { cepc.prctr as ZZA }`],
      ['a join', `${header} { cepc.prctr as ZZA } join cepc as c2 on c2.prctr = cepc.prctr`],
      ['a where clause', `${header} { cepc.prctr as ZZA } where cepc.prctr = '1'`],
      ['a group by clause', `${header} { cepc.prctr as ZZA } group by cepc.prctr`],
      ['a select statement', `${header} select from cepc { cepc.prctr as ZZA }`],
      ['a view parameter', `${header} { $parameters.p_date as ZZA }`],
      ['a session variable element', `${header} { $session.user as ZZA }`],
      ['a case expression', `${header} { case cepc.prctr when '1' then 'A' else 'B' end as ZZA }`],
      ['a scalar function element', `${header} { concat( cepc.prctr, cepc.kokrs ) as ZZA }`],
      ['an arithmetic element', `${header} { cepc.menge + 1 as ZZA }`],
      ['a literal element', `${header} { 'X' as ZZA }`],
      ['a path with two steps', `${header} { _CostCenter._Hierarchy.Node as ZZA }`],
      ['an aggregate element', `${header} { max( cepc.prctr ) as ZZA }`],
      ['a key element', `${header} { key cepc.prctr as ZZA }`],
      ['a missing list', header],
      ['an unterminated list', `${header} { cepc.prctr as ZZA`],
      ['a trailing comma', `${header} { cepc.prctr as ZZA, }`],
      ['an empty list', `${header} { }`],
      [
        'an extend view entity statement',
        'extend view entity I_ProfitCenter with ZEXT_ProfitCenterBasic { cepc.prctr as ZZA }',
      ],
      ['another base view', 'extend view I_CostCenter with ZEXT_ProfitCenterBasic { cepc.prctr as ZZA }'],
      ['a view definition', 'define view ZEXT_ProfitCenterBasic as select from cepc { cepc.prctr as ZZA }'],
      ['a malformed annotation', `@ObjectModel.usageType: [{\n${header} { cepc.prctr as ZZA }`],
      [
        'an association with a subselect condition',
        `${header} association [0..1] to I_CostCenter as _CostCenter on exists select from usr02 { cepc.prctr as ZZA }`,
      ],
      [
        'an association without a target alias',
        `${header} association [0..1] to I_CostCenter on prctr = 'A' { cepc.prctr as ZZA }`,
      ],
    ])('refuses %s', async (_, text) => {
      await expect(enforce(withExtension(PROFITCENTER, text))).rejects.toMatchObject({
        code: 'DATA_LINEAGE_UNRESOLVED',
        reason: expect.stringMatching(/outside the SQL graph: extension ZEXT_PROFITCENTERBASIC /),
      });
    });

    it.each([
      [
        'an implicit data dependency',
        `${header} association [0..1] to I_CostCenter as _C on currency_conversion( amount = a ) = 1 { cepc.prctr as ZZA }`,
        /implicit data dependencies/,
      ],
      [
        'an unreviewed function in a condition',
        `${header} association [0..1] to I_CostCenter as _C on my_function( prctr ) = 1 { cepc.prctr as ZZA }`,
        /unverified function MY_FUNCTION/,
      ],
    ])('applies the function check to %s', async (_, text, reason) => {
      await expect(enforce(withExtension(PROFITCENTER, text))).rejects.toMatchObject({
        reason: expect.stringMatching(reason),
      });
    });
  });
});

describe('extension budget', () => {
  const extensionsOf = (base: string, entity: string, count: number): Extension[] =>
    Array.from({ length: count }, (_, i) => ({
      name: `ZEXT_${base}_${i}`,
      append: `ZEXTAPP${base}${i}`,
      text: `extend view ${entity} with ZEXT_${base}_${i} { cepc.prctr as ZZField${i} }`,
    }));

  it('admits 64 extensions of one view, apart from the active DDLS source budget', async () => {
    const world: World = { ...PROFITCENTER, extensions: extensionsOf('PC', 'I_ProfitCenter', 64) };
    const b = backend(world);
    await expect(enforce(world, ['USR02'], b)).resolves.toBeUndefined();
    expect(b.readActiveDdlSource).toHaveBeenCalledWith('ZEXT_PC_63');
  });

  /** Views I_VIEW<letter> over CEPC, each with 64 extensions, resolved in one request. */
  function views(letters: string[]) {
    const xmlns = ' xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core"';
    const graph = (base: string, entity: string) =>
      `<abapsource:elementInfo${xmlns} adtcore:uri="/sap/bc/adt/ddic/ddl/sources/${base.toLowerCase()}" adtcore:type="DDLS/DF" adtcore:name="${base}"><abapsource:properties><abapsource:entry abapsource:key="TYPE">CDS_VIEW</abapsource:entry><abapsource:entry abapsource:key="RELATION"></abapsource:entry><abapsource:entry abapsource:key="ENTITY_NAME">${entity}</abapsource:entry><abapsource:entry abapsource:key="NODE_NAME">${base.replace('_', '')}</abapsource:entry><abapsource:entry abapsource:key="DB_EXISTS">X</abapsource:entry><abapsource:entry abapsource:key="AC_STATE">NONE</abapsource:entry></abapsource:properties>${CEPC}</abapsource:elementInfo>`;
    const worlds: World[] = letters.map((letter) => {
      const base = `I_VIEW${letter}`;
      const entity = `I_View${letter}`;
      return {
        base,
        graph: graph(base, entity),
        sqlView: `IVIEW${letter}`,
        sources: { [base]: `define view ${entity} as select from cepc { key cepc.prctr as ProfitCenter }` },
        extensions: extensionsOf(base, entity, 64),
        generated: ['CEPC'],
      };
    });
    const rows: AcmTables = { DDLDEPENDENCY: [], DDDDLSRC: [], DD27S: [], DD26S: [] };
    for (const world of worlds) {
      for (const [table, list] of Object.entries(classicTables(world))) rows[table]!.push(...list);
    }
    Object.assign(rows, acmTables(worlds[0]!.base), { ACMRTHEADER: [] });
    const b = backend(
      {
        ...worlds[0]!,
        sources: Object.assign({}, ...worlds.map((world) => world.sources)),
        extensions: worlds.flatMap((world) => world.extensions),
      },
      rows,
    );
    b.readDependencyGraph.mockImplementation(
      async (path: string) => worlds.find((world) => path.includes(world.base))!.graph,
    );
    b.readActiveDdlMetadata.mockImplementation(async (name: string) => {
      const link = worlds.some((world) => world.base === name)
        ? `<atom:link rel="${EXTENDED_VIEW}" href="source/main#name=${name}"/>`
        : '';
      return `<ddl:ddlSource xmlns:ddl="http://www.sap.com/adt/ddic/ddlsources" xmlns:adtcore="http://www.sap.com/adt/core" xmlns:atom="http://www.w3.org/2005/Atom" adtcore:name="${name}" adtcore:type="DDLS/DF" adtcore:version="active">${link}</ddl:ddlSource>`;
    });
    return { bases: worlds.map((world) => world.base), b };
  }

  it('admits 128 extension texts over the views of one request', async () => {
    const { bases, b } = views(['A', 'B']);
    await expect(new DataSourceBlocklistGuard(['USR02'], b).enforceSources(bases)).resolves.toBeUndefined();
    expect(b.readActiveDdlSource).toHaveBeenCalledWith('ZEXT_I_VIEWB_63');
  });

  it('refuses a request whose views have more than 128 extension texts', async () => {
    const { bases, b } = views(['A', 'B', 'C']);
    await expect(new DataSourceBlocklistGuard(['USR02'], b).enforceSources(bases)).rejects.toMatchObject(
      refusal(/extension inspection limit would be exceeded/),
    );
    expect(b.readActiveDdlSource).not.toHaveBeenCalledWith('ZEXT_I_VIEWC_0');
  });
});

describe('concurrent reads of active DDLS sources', () => {
  /** One root over `count - 1` nested views over CEPC, without access controls or extensions. */
  function nested(count: number) {
    const names = Array.from({ length: count }, (_, i) => `I_NODE${i}`);
    const node = (name: string, relation: string, children: string) =>
      `<abapsource:elementInfo adtcore:uri="/sap/bc/adt/ddic/ddl/sources/${name.toLowerCase()}" adtcore:type="DDLS/DF" adtcore:name="${name}"><abapsource:properties><abapsource:entry abapsource:key="TYPE">CDS_VIEW</abapsource:entry><abapsource:entry abapsource:key="RELATION">${relation}</abapsource:entry><abapsource:entry abapsource:key="ENTITY_NAME">${name}</abapsource:entry><abapsource:entry abapsource:key="NODE_NAME">${name.replace('_', '')}</abapsource:entry><abapsource:entry abapsource:key="DB_EXISTS">X</abapsource:entry><abapsource:entry abapsource:key="AC_STATE">NONE</abapsource:entry></abapsource:properties>${children}</abapsource:elementInfo>`;
    const graph = node(
      names[0]!,
      '',
      names
        .slice(1)
        .map((name) => node(name, 'FROM', CEPC))
        .join(''),
    ).replace(
      '<abapsource:elementInfo',
      '<abapsource:elementInfo xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core"',
    );
    const world: World = {
      base: 'I_NODE0',
      graph,
      sqlView: 'INODE0',
      sources: Object.fromEntries(names.map((name) => [name, `define view ${name} as select from cepc { key prctr }`])),
      extensions: [],
      generated: [],
    };
    const b = backend(world);
    const describeSource = b.readActiveDdlMetadata.getMockImplementation()!;
    b.readActiveDdlMetadata.mockImplementation(async (name: string) =>
      (await describeSource(name)).replace(/<atom:link[^>]*>/, ''),
    );
    return { world, b };
  }

  /** Every DDLS read takes one macrotask; returns the highest number in flight and the number still running. */
  function slowReads(b: ReturnType<typeof backend>) {
    const flight = { now: 0, peak: 0 };
    const slow =
      <T>(read: (name: string) => Promise<T>) =>
      async (name: string) => {
        flight.peak = Math.max(flight.peak, ++flight.now);
        await new Promise((resolve) => setTimeout(resolve, 1));
        flight.now--;
        return read(name);
      };
    b.readActiveDdlMetadata.mockImplementation(slow(b.readActiveDdlMetadata.getMockImplementation()!));
    b.readActiveDdlSource.mockImplementation(slow(b.readActiveDdlSource.getMockImplementation()!));
    return flight;
  }

  it('reads the sources of the CDS nodes at most five at a time and each one once', async () => {
    const { world, b } = nested(20);
    const flight = slowReads(b);
    await expect(enforce(world, ['USR02'], b)).resolves.toBeUndefined();
    expect(flight.peak).toBe(5);
    expect(b.readActiveDdlMetadata).toHaveBeenCalledTimes(20);
    expect(b.readActiveDdlSource).toHaveBeenCalledTimes(20);
  });

  it('reads the extension texts of one view at most five at a time', async () => {
    const extension = PROFITCENTER.extensions[0]!;
    const extensions = Array.from({ length: 12 }, (_, i) => ({
      name: `ZEXT_PC_${i}`,
      append: `ZEXTAPPPC${i}`,
      text: extension.text.replaceAll('ZEXT_ProfitCenterBasic', `ZEXT_PC_${i}`),
    }));
    const world: World = { ...PROFITCENTER, extensions };
    const b = backend(world);
    const read = b.readActiveDdlSource.getMockImplementation()!;
    let now = 0;
    let peak = 0;
    b.readActiveDdlSource.mockImplementation(async (name: string) => {
      if (!name.startsWith('ZEXT_PC_')) return read(name);
      peak = Math.max(peak, ++now);
      await new Promise((resolve) => setTimeout(resolve, 1));
      now--;
      return read(name);
    });
    await expect(enforce(world, ['USR02'], b)).resolves.toBeUndefined();
    expect(peak).toBe(5);
  });

  it('refuses for the first source in graph order, not for the read that fails first', async () => {
    const { world, b } = nested(4);
    const read = b.readActiveDdlSource.getMockImplementation()!;
    b.readActiveDdlSource.mockImplementation(async (name: string) => {
      if (name === 'I_NODE2') throw new Error('late node fails at once');
      if (name !== 'I_NODE1') return read(name);
      await new Promise((resolve) => setTimeout(resolve, 5));
      return { statusCode: 200, source: 'define view I_NODE1 as select from cepc { z_hidden( prctr ) as x }' };
    });
    await expect(enforce(world, ['USR02'], b)).rejects.toMatchObject(refusal(/Z_HIDDEN/));
  });

  it('drops queued reads on a refusal and lets no running read outlive it', async () => {
    const { world, b } = nested(40);
    world.sources.I_NODE0 = 'define view I_NODE0 as select from cepc { z_hidden( prctr ) as x }';
    const broken = backend(world);
    broken.readActiveDdlMetadata.mockImplementation(b.readActiveDdlMetadata.getMockImplementation()!);
    const flight = slowReads(broken);
    await expect(enforce(world, ['USR02'], broken)).rejects.toMatchObject(refusal(/Z_HIDDEN/));
    const reads = () => broken.readActiveDdlMetadata.mock.calls.length + broken.readActiveDdlSource.mock.calls.length;
    const started = reads();
    expect(flight.now).toBe(0);
    expect(started).toBeLessThan(20);
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(reads()).toBe(started);
  });

  it('admits 64 CDS nodes and refuses 65 without reading more than 64 sources', async () => {
    const full = nested(64);
    await expect(enforce(full.world, ['USR02'], full.b)).resolves.toBeUndefined();
    const { world, b } = nested(65);
    await expect(enforce(world, ['USR02'], b)).rejects.toMatchObject(
      refusal(/active DDLS source inspection limit exceeded/),
    );
    expect(b.readActiveDdlMetadata).toHaveBeenCalledTimes(64);
    // The parser orders children by name.
    expect(b.readActiveDdlMetadata).not.toHaveBeenCalledWith('I_NODE9');
  });
});

describe('concurrent catalog reads', () => {
  /** A root over `count` extended views, each over a table of its own. */
  function extended(count: number) {
    const names = Array.from({ length: count }, (_, i) => `I_NODE${i}`);
    const node = (name: string, relation: string, children: string) =>
      `<abapsource:elementInfo adtcore:uri="/sap/bc/adt/ddic/ddl/sources/${name.toLowerCase()}" adtcore:type="DDLS/DF" adtcore:name="${name}"><abapsource:properties><abapsource:entry abapsource:key="TYPE">CDS_VIEW</abapsource:entry><abapsource:entry abapsource:key="RELATION">${relation}</abapsource:entry><abapsource:entry abapsource:key="ENTITY_NAME">${name}</abapsource:entry><abapsource:entry abapsource:key="NODE_NAME">${name.replace('_', '')}</abapsource:entry><abapsource:entry abapsource:key="DB_EXISTS">X</abapsource:entry><abapsource:entry abapsource:key="AC_STATE">NONE</abapsource:entry></abapsource:properties>${children}</abapsource:elementInfo>`;
    const table = (i: number) => CEPC.replaceAll('CEPC', `ZTAB${i}`).replaceAll('cepc', `ztab${i}`);
    const graph = node('I_ROOT', '', names.map((name, i) => node(name, 'FROM', table(i))).join('')).replace(
      '<abapsource:elementInfo',
      '<abapsource:elementInfo xmlns:abapsource="http://www.sap.com/adt/abapsource" xmlns:adtcore="http://www.sap.com/adt/core"',
    );
    const sources = { I_ROOT: 'define view I_ROOT as select from I_NODE0 { key prctr }' };
    const world: World = {
      base: 'I_ROOT',
      graph,
      sqlView: 'IROOT',
      sources: Object.assign(
        sources,
        Object.fromEntries(names.map((name, i) => [name, `define view ${name} as select from ztab${i} { key prctr }`])),
      ),
      extensions: names.map((name, i) => ({
        name: `ZEXT_${i}`,
        append: `ZAPP${i}`,
        text: `extend view ${name} with ZEXT_${i} { ztab${i}.zz as ZZ }`,
      })),
      generated: [],
    };
    const rows: AcmTables = { DDLDEPENDENCY: [], DDDDLSRC: [], DD27S: [], DD26S: [] };
    names.forEach((name, i) => {
      const sqlView = name.replace('_', '');
      // A classic view owns its CDS entity next to its SQL view.
      for (const [OBJECTTYPE, OBJECTNAME] of [
        ['STOB', name],
        ['VIEW', sqlView],
      ] as const) {
        rows.DDLDEPENDENCY!.push({ DDLNAME: name, OBJECTTYPE, STATE: 'A', OBJECTNAME });
      }
      rows.DDDDLSRC!.push({ DDLNAME: `ZEXT_${i}`, SOURCE_TYPE: 'E', PARENTNAME: name, AS4LOCAL: 'A' });
      rows.DD27S!.push({ VIEWNAME: sqlView, VIEWFIELD: '.APPEND', TABNAME: `ZAPP${i}`, AS4LOCAL: 'A' });
      rows.DD26S!.push({ VIEWNAME: sqlView, TABNAME: `ZTAB${i}`, AS4LOCAL: 'A' });
    });
    const b = backend(world, rows);
    const metadata = b.readActiveDdlMetadata.getMockImplementation()!;
    b.readActiveDdlMetadata.mockImplementation(async (name: string) => {
      const xml = await metadata(name);
      const link = `<atom:link rel="${EXTENDED_VIEW}" href="source/main#name=${name}"/>`;
      return name === 'I_ROOT'
        ? xml.replace(/<atom:link[^>]*>/, '')
        : xml.replace('</ddl:ddlSource>', `${link}</ddl:ddlSource>`);
    });
    return { world, b };
  }

  const pause = (ms = 1) => new Promise((resolve) => setTimeout(resolve, ms));

  /** Let each call take one macrotask; returns the highest number in flight and the number still running. */
  function slow<A extends unknown[], T>(read: {
    getMockImplementation(): ((...args: A) => Promise<T>) | undefined;
    mockImplementation(implementation: (...args: A) => Promise<T>): unknown;
  }) {
    const flight = { now: 0, peak: 0 };
    const answer = read.getMockImplementation()!;
    read.mockImplementation(async (...args: A) => {
      flight.peak = Math.max(flight.peak, ++flight.now);
      await pause();
      flight.now--;
      return answer(...args);
    });
    return flight;
  }

  const tableOf = (sql: string) => sql.match(/FROM (\S+)/)?.[1];

  it('reads the extension catalog of several views at most five at a time and each row set once', async () => {
    const { world, b } = extended(6);
    const flight = slow(b.readAccessControlRows);
    await expect(enforce(world, ['USR02'], b)).resolves.toBeUndefined();
    expect(flight.peak).toBe(5);
    const statements = b.readAccessControlRows.mock.calls.map(([sql]) => sql);
    expect(new Set(statements).size).toBe(statements.length);
    for (const table of ['DDDDLSRC', 'DDLDEPENDENCY', 'DD27S', 'DD26S']) {
      expect(statements.filter((sql) => tableOf(sql) === table)).toHaveLength(6);
    }
  });

  it('reads the table replacements of one graph at most five at a time and each table once', async () => {
    const { world, b } = extended(12);
    const flight = slow(b.readTableReplacement);
    await expect(enforce(world, ['USR02'], b)).resolves.toBeUndefined();
    expect(flight.peak).toBe(5);
    expect(b.readTableReplacement).toHaveBeenCalledTimes(12);
  });

  it('refuses for the first table in graph order, not for the read that fails first', async () => {
    const { world, b } = extended(3);
    b.readTableReplacement.mockImplementation((async (name: string) => {
      if (name === 'ZTAB2') throw new Error('late table fails at once');
      await pause(5);
      return name === 'ZTAB0' ? { container: 'USR02' } : undefined;
    }) as () => Promise<undefined>);
    await expect(enforce(world, ['USR02'], b)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      sourcePath: ['I_ROOT', 'I_NODE0', 'ZTAB0', 'USR02'],
    });
  });

  it('refuses for the first extended view in graph order, not for the catalog read that fails first', async () => {
    const { world, b } = extended(3);
    const answer = b.readAccessControlRows.getMockImplementation()!;
    b.readAccessControlRows.mockImplementation(async (sql: string) => {
      if (tableOf(sql) === 'DDDDLSRC' && sql.includes('I_NODE2')) throw new Error('late view fails at once');
      await pause(5);
      const result = await answer(sql);
      return tableOf(sql) === 'DDDDLSRC' && sql.includes('I_NODE0') ? { ...result, rows: [] } : result;
    });
    await expect(enforce(world, ['USR02'], b)).rejects.toMatchObject(refusal(/I_NODE0 has no extend view/));
  });

  it('drops queued catalog reads on a refusal and lets no running read outlive it', async () => {
    const { world, b } = extended(20);
    world.sources.I_ROOT = 'define view I_ROOT as select from I_NODE0 { z_hidden( prctr ) as x }';
    const broken = backend(world);
    broken.readActiveDdlMetadata.mockImplementation(b.readActiveDdlMetadata.getMockImplementation()!);
    broken.readAccessControlRows.mockImplementation(b.readAccessControlRows.getMockImplementation()!);
    const flight = slow(broken.readAccessControlRows);
    await expect(enforce(world, ['USR02'], broken)).rejects.toMatchObject(refusal(/Z_HIDDEN/));
    const started = broken.readAccessControlRows.mock.calls.length;
    expect(flight.now).toBe(0);
    expect(started).toBeLessThan(40);
    await pause(10);
    expect(broken.readAccessControlRows).toHaveBeenCalledTimes(started);
  });

  it('reads no catalog row ahead when a table the proof reads is on the blocklist', async () => {
    const extension = extended(3);
    await expect(enforce(extension.world, ['DD26S'], extension.b)).rejects.toMatchObject(
      refusal(/a table the extension proof reads is on the blocklist/),
    );
    expect(extension.b.readAccessControlRows).not.toHaveBeenCalled();
    const replacement = extended(3);
    await expect(enforce(replacement.world, ['DD02L'], replacement.b)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      matchedSource: 'DD02L',
    });
    expect(replacement.b.readTableReplacement).not.toHaveBeenCalled();
  });
});

describe('CDS view entities with extensions', () => {
  const ADDRESS: World = {
    base: 'I_ADDRORGNAMEPOSTALADDRESS',
    graph: fixture('addrorgnamepostaladdress'),
    sqlView: '',
    kind: 'X',
    sources: {
      I_ADDRORGNAMEPOSTALADDRESS:
        'define view entity I_AddrOrgNamePostalAddress as select from adrc { key adrc.addrnumber as AddressID }',
    },
    extensions: [
      {
        name: 'ZEXT_ADDRESS',
        append: '',
        text: `extend view entity I_AddrOrgNamePostalAddress with
{
  adrc.name_co as ZZCareOfName,
  adrc.str_suppl1
}`,
      },
    ],
    generated: ['ADRC'],
    cds: ['I_ADDRORGNAMEPOSTALADDRESS'],
  };
  const header = 'extend view entity I_AddrOrgNamePostalAddress with';

  it('admits a view entity whose extension reads its catalog sources', async () => {
    const b = backend(ADDRESS);
    await expect(enforce(ADDRESS, ['USR02'], b)).resolves.toBeUndefined();
    expect(b.readActiveDdlSource).toHaveBeenCalledWith('ZEXT_ADDRESS');
    // ADRC is a graph node; it needs no proof of its own.
    expect(b.searchObject.mock.calls.map(([name]) => name)).toEqual(['I_ADDRORGNAMEPOSTALADDRESS']);
    const statements = b.readAccessControlRows.mock.calls.map(([sql]) => sql.match(/FROM (\S+)/)?.[1]);
    expect(statements).toEqual(expect.arrayContaining(['DDDDLSRC', 'DDLDEPENDENCY', 'DDCDS_FROMCLAUSE']));
    expect(statements).not.toContain('DD26S');
    expect(statements).not.toContain('DD27S');
  });

  it.each([
    [
      'an exposed association with an annotation',
      `${header}
  association [0..1] to I_Country as _ZZCountry on $projection.ZZCountry = _ZZCountry.Country
{
  @UI.textArrangement: #TEXT_FIRST
  adrc.country as ZZCountry,
  _ZZCountry
}`,
    ],
    ['a path field and an association of the source', `${header} { _Base.ZZField as ZZField, _Base._ZZAssociation }`],
    ['a cast element', `${header} { cast( adrc.name_co as abap.char( 40 ) ) as ZZName }`],
  ])('admits %s', async (_, text) => {
    const b = backend(withExtension(ADDRESS, text));
    await expect(enforce(withExtension(ADDRESS, text), ['USR02'], b)).resolves.toBeUndefined();
    expect(b.searchObject.mock.calls.map(([name]) => name)).toEqual(['I_ADDRORGNAMEPOSTALADDRESS']);
  });

  it('proves a catalog source that the graph does not name', async () => {
    const world: World = { ...ADDRESS, generated: ['ADRC', 'ZEXT_ADDRESSTABLE'] };
    const b = backend(world);
    await expect(enforce(world, ['USR02'], b)).resolves.toBeUndefined();
    expect(b.readTableReplacement).toHaveBeenCalledWith('ZEXT_ADDRESSTABLE');
  });

  it('denies a blocked catalog source with its path when only the catalog lists it', async () => {
    const world: World = { ...ADDRESS, generated: ['ADRC', 'USR02'] };
    await expect(enforce(world)).rejects.toMatchObject({
      code: 'DATA_SOURCE_BLOCKED',
      matchedSource: 'USR02',
      sourcePath: ['I_ADDRORGNAMEPOSTALADDRESS', 'USR02'],
    });
  });

  describe('keeps the extension refusal', () => {
    it.each([
      [
        'a base with an SQL view',
        (rows: AcmTables) => (rows.DDLDEPENDENCY![0]!.OBJECTTYPE = 'VIEW'),
        /not a view entity with one active CDS entity/,
      ],
      ['a base without a CDS entity', (rows: AcmTables) => (rows.DDLDEPENDENCY = []), /not a view entity/],
      [
        'a base with a second dependency',
        (rows: AcmTables) => rows.DDLDEPENDENCY!.push({ ...rows.DDLDEPENDENCY![0]!, OBJECTTYPE: 'VIEW' }),
        /not a view entity with one active CDS entity/,
      ],
      ['no catalog source', (rows: AcmTables) => (rows.DDCDS_FROMCLAUSE = []), /CDS entity of .* has no sources/],
      [
        'more than 64 catalog sources',
        (rows: AcmTables) =>
          (rows.DDCDS_FROMCLAUSE = Array.from({ length: 65 }, (_, i) => ({
            ENTITY_NAME: 'I_ADDRORGNAMEPOSTALADDRESS',
            BASE_OBJ_NAME: `T${i}`,
            AS4LOCAL: 'A',
          }))),
        /DDCDS_FROMCLAUSE exceeds row limit 64/,
      ],
      [
        'a classic extend view next to a view entity extension',
        (rows: AcmTables) => rows.DDDDLSRC!.push({ ...rows.DDDDLSRC![0]!, DDLNAME: 'ZEXT_OTHER', SOURCE_TYPE: 'E' }),
        /ZEXT_OTHER is of another kind/,
      ],
    ])('for %s', async (_, change, reason) => {
      const b = backend(ADDRESS, tables(ADDRESS, change));
      await expect(enforce(ADDRESS, ['USR02'], b)).rejects.toMatchObject(refusal(/extension outside the SQL graph/));
      await expect(enforce(ADDRESS, ['USR02'], b)).rejects.toMatchObject({ reason: expect.stringMatching(reason) });
      expect(b.readActiveDdlSource).not.toHaveBeenCalledWith('ZEXT_ADDRESS');
    });

    it.each([
      [
        'a classic extend view statement',
        'extend view I_AddrOrgNamePostalAddress with ZEXT_Address { adrc.name_co as ZZA }',
      ],
      ['another base view', 'extend view entity I_Country with { adrc.name_co as ZZA }'],
      ['a case expression', `${header} { case adrc.name_co when '1' then 'A' else 'B' end as ZZA }`],
      ['a path with two steps', `${header} { _Base._Country.Country as ZZA }`],
      ['a key element', `${header} { key adrc.name_co as ZZA }`],
    ])('for %s in the extension text', async (_, text) => {
      await expect(enforce(withExtension(ADDRESS, text))).rejects.toMatchObject({
        code: 'DATA_LINEAGE_UNRESOLVED',
        reason: expect.stringMatching(/outside the SQL graph: extension ZEXT_ADDRESS /),
      });
    });

    it('when DDCDS_FROMCLAUSE is on the blocklist', async () => {
      const b = backend(ADDRESS);
      await expect(enforce(ADDRESS, ['DDCDS_FROMCLAUSE'], b)).rejects.toMatchObject({
        reason: expect.stringMatching(/a table the extension proof reads is on the blocklist/),
      });
      expect(b.readActiveDdlSource).not.toHaveBeenCalledWith('ZEXT_ADDRESS');
    });

    it('applies the function check to the extension text', async () => {
      const text = `${header} association [0..1] to I_Country as _C on currency_conversion( amount = a ) = 1 { adrc.name_co as ZZA }`;
      await expect(enforce(withExtension(ADDRESS, text))).rejects.toMatchObject({
        reason: expect.stringMatching(/implicit data dependencies/),
      });
    });
  });
});
