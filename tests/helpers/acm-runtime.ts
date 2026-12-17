/**
 * In-memory ACM runtime tables for the data-source policy tests.
 *
 * Values follow the TABLE_QUERY shapes observed on SAP_BASIS 816: RAW16 ids as 32 hex digits (initial =
 * 32 zeros), INT4 counts with a trailing blank, UTC TIMESTAMPL as `YYYYMMDDhhmmss.fffffff `, and
 * logical rows with blank COMP_OPER/ASPECT_TYPE, COMP_OPER cut to its ten characters.
 */

export type AcmRow = Record<string, string>;
export type AcmTables = Record<string, AcmRow[]>;

/** One pre-order node: a logical operator with its arity, or a leaf condition. */
export type AcmNode =
  | { logic: string; arity: number }
  | { path: string; aspect?: string; op: string; cond: string; conditionType?: string; quantifier?: string };

const INITIAL = '0'.repeat(32);
const id = (prefix: string, index: number) => `${prefix}${String(index).padStart(32 - prefix.length, '0')}`;
export const ACM_HEADER_ID = id('AC23', 1);
export const ACM_CHANGED_AT = '20230324070447.4863520 ';
export const ACM_ROLE_CREATED_AT = '20230324070447.4562480 ';

/** Whitelisted leaves of every allowed form under OR/AND/NOT/IF. */
export const ALLOWED_TREE: AcmNode[] = [
  { logic: 'OR', arity: 4 },
  {
    path: 'FIELDVIEW',
    aspect: 'PFCG_AUTH',
    op: '=',
    cond: "( CONTROLLINGAREA, COSTCENTER ) = ASPECT PFCG_AUTH( K_CSKS, KOKRS, KOSTL, ACTVT = '03' )",
  },
  { logic: 'AND', arity: 4 },
  { path: 'FIELDVIEW', op: '=', cond: "COMPANYCODE = '1000'" },
  { path: 'NOVIEW', aspect: 'PFCG_AUTH', op: '=', cond: "( ) = ASPECT PFCG_AUTH( S_TCODE, TCD = 'SE16' )" },
  { logic: 'NOT', arity: 1 },
  { path: 'FIELDVIEW', op: 'IS NULL', cond: 'ADDRESSID IS NULL' },
  { path: 'FIELDVIEW', aspect: 'USER', op: '=', cond: 'RESPONSIBLEUSER = ASPECT USER' },
  { logic: 'IF', arity: 3 },
  { path: 'FIELDVIEW', op: 'BETWEEN', cond: 'AMOUNT BETWEEN 20 AND 300' },
  { path: 'FIELDVIEW', op: 'NOT LIKE', cond: "/SAP/1_RUNID NOT LIKE '_____P'" },
  {
    path: 'FIELDVIEW',
    aspect: 'PFCG_AUTH',
    op: '?=',
    cond: "( AUTHGROUP ) ?= ASPECT PFCG_AUTH( B_GRP, BEGRU, ACTVT = '03' )",
  },
  { path: 'NOVIEW', op: 'VOID', cond: 'VOID' },
];

/**
 * ACM runtime tables for `entity` with one current role and the given merged tree. Tables of several
 * entities can be merged when each has its own `series` of runtime ids.
 */
export function acmTables(entity: string, tree: AcmNode[] = ALLOWED_TREE, series = 0): AcmTables {
  const header = id('AC23', series * 1_000 + 1);
  const tables: AcmTables = {
    ACMRTHEADER: [
      {
        ID: header,
        ACM_RESOURCE: entity,
        ACM_OPERATION: 'SELECT',
        MASKING_ELEMENT: '',
        FUNCTIONAL_GRANT: '',
        ERRONEOUS_DCL_EXISTS: '',
        CHANGED_AT: ACM_CHANGED_AT,
      },
    ],
    ACMENTITYSTATUS: [{ ENTITY_NAME: entity, STATUS: '0 ', NAMETAB_STATUS: '11 ' }],
    ACMRTCOND: [],
    ACMDTCONDITION: [],
    ACMACCONDITION: [],
    ACMDCLMETADATAEN: [{ ARTIFACTNAME: entity, ENTITY_ID: entity }],
    ACMDCLMETADATAIE: [],
    ACMDCLMETADATAIN: [],
    ACMROLE: [{ NAME: entity, SWITCHABLE: '', CREATED_AT: ACM_ROLE_CREATED_AT }],
    ACMPFCGMAPPING: [],
    ACMAGGREGATE: [],
  };
  tree.forEach((node, index) => {
    const leaf = 'path' in node ? node : undefined;
    const number = series * 1_000 + index + 1;
    tables.ACMRTCOND!.push({
      RTHEADER_ID: header,
      SEQUENCEPOS: `${index + 1} `,
      LOGIC_OPER: leaf ? '' : (node as { logic: string }).logic,
      ARITY: `${leaf ? 0 : (node as { arity: number }).arity} `,
      CONDITION_TYPE: leaf?.conditionType ?? '',
      QUANTIFIER: leaf?.quantifier ?? '',
      DTCONDITION_ID: id('AC03', number),
      COMP_OPER: leaf?.op.slice(0, 10) ?? '',
      ASPECT_TYPE: leaf?.aspect ?? '',
      ACCONDRTINH_ID: INITIAL,
    });
    tables.ACMDTCONDITION!.push({ ID: id('AC03', number), ACCONDITION: leaf ? id('AC06', number) : INITIAL });
    if (!leaf) return;
    tables.ACMACCONDITION!.push({
      ID: id('AC06', number),
      ENTITY_ID: entity,
      PATH_TYPE: leaf.path,
      CONDITION_TYPE: leaf.conditionType ?? '',
      ASPECT_TYPE: leaf.aspect ?? '',
      COMP_OPER: leaf.op.slice(0, 10),
      QUANTIFIER_CANON: leaf.quantifier ?? '',
      COND_CANON: leaf.cond,
      COND_CANON_EXTUSE: '',
    });
  });
  return tables;
}

/**
 * One active association catalog (DD08B) row as TABLE_QUERY returns it on 816: `source.name` leads
 * to `target` of kind B (CDS entity), W (view entity), R (projection) or T (table).
 */
export const dd08b = (source: string, name: string, target: string, kind = 'B'): AcmRow => ({
  STRUCOBJN: source,
  NODENAME: '.NODE1',
  ASSOCIATIONNAME: name,
  AS4LOCAL: 'A',
  STRUCOBJN_T: target,
  TYPEKIND_T: kind,
});

/** Answer one fixed `SELECT cols FROM table WHERE field = | IN (...) [AND ...]` statement. */
export function acmQuery(tables: AcmTables, sql: string): { columns: string[]; rows: AcmRow[] } {
  const match = sql.replace(/\r?\n/g, ' ').match(/^SELECT (.+?) FROM (\S+) WHERE (.+)$/);
  if (!match) throw new Error(`unexpected ACM statement: ${sql}`);
  const [, list, table, where] = match as unknown as [string, string, string, string];
  const filters = where.split(/ AND (?=[A-Z_0-9]+ (?:=|IN) )/).map((clause) => {
    const filter = clause.match(/^(\S+) (?:=|IN) (.+)$/);
    if (!filter) throw new Error(`unexpected ACM filter: ${clause}`);
    const values = [...filter[2]!.matchAll(/'((?:[^']|'')*)'/g)].map((value) => value[1]!.replaceAll("''", "'"));
    return { field: filter[1]!, values };
  });
  const columns = list.split(', ');
  const rows = (tables[table] ?? [])
    .filter((row) => filters.every(({ field, values }) => values.includes((row[field] ?? '').trim())))
    .map((row) => Object.fromEntries(columns.map((column) => [column, row[column] ?? ''])));
  return { columns, rows };
}

const escapeXml = (text: string) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

/** The data-preview response SAP returns for `acmQuery`. */
export function acmPreviewXml(result: { columns: string[]; rows: AcmRow[] }): string {
  const columns = result.columns
    .map(
      (column) =>
        `<dataPreview:columns><dataPreview:metadata dataPreview:name="${column}" dataPreview:type="C"/><dataPreview:dataSet>${result.rows
          .map((row) =>
            row[column] ? `<dataPreview:data>${escapeXml(row[column]!)}</dataPreview:data>` : '<dataPreview:data/>',
          )
          .join('')}</dataPreview:dataSet></dataPreview:columns>`,
    )
    .join('');
  return `<?xml version="1.0" encoding="utf-8"?><dataPreview:tableData xmlns:dataPreview="http://www.sap.com/adt/dataPreview"><dataPreview:totalRows>${result.rows.length}</dataPreview:totalRows>${columns}</dataPreview:tableData>`;
}

/** Mapping policies as SAP stores them on 816: one aggregate per policy, created before the header. */
export const ACM_POLICY_CREATED_AT = '20230324070159.4999740 ';
export function addPfcgMapping(
  tables: AcmTables,
  name: string,
  object: string,
  source: string,
  overrides: AcmRow = {},
  createdAt = ACM_POLICY_CREATED_AT,
): void {
  const index = (tables.ACMPFCGMAPPING ??= []).length + 1;
  const parent = id('AC0A', index);
  tables.ACMPFCGMAPPING.push({
    ID: id('AC09', index),
    PARENT_ID: parent,
    PARENT_TYPE: 'AGGREGATE',
    NAME: name,
    AUTH_OBJECT: object,
    SACF_SCENARIO: '',
    MAPPING_VIEW_ENTITYNAME: '',
    DATASOURCE_NAME: source,
    ...overrides,
  });
  (tables.ACMAGGREGATE ??= []).push({ ID: parent, CREATED_AT: createdAt });
}
