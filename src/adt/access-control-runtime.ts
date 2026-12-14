/**
 * Proof that the merged CDS access-control runtime condition of one entry entity reads no other data source.
 *
 * SAP merges every role that applies to an entity, including inherited ones, into one runtime condition
 * tree (ACMRTHEADER -> ACMRTCOND -> ACMDTCONDITION -> ACMACCONDITION, SAP_BASIS 816). The tree is read
 * through fixed single-table TABLE_QUERY statements and accepted only when every node matches a strict
 * whitelist: logical AND/OR/NOT/IF nodes, and leaves that compare one of the entity's own elements with a
 * literal, the session or the caller's PFCG authorization, or that are constant (TRUE/FALSE/VOID).
 * Association paths, user-defined aspects, PFCG mappings, DCL functions, quantifiers, parameters,
 * SACF scenarios, runtime inheritance and any unknown value are refused. The header must not be older
 * than any contributing role (both UTC), found through the role and inheritance metadata.
 */

import { buildTableQuerySql } from './table-query.js';

export type AccessControlRowReader = (
  sql: string,
  maxRows: number,
) => Promise<{ columns: string[]; rows: Record<string, string>[] }>;

/**
 * Sources behind the caller authorization that `aspect pfcg_auth` evaluates. The check reads the
 * user buffer (`USRBF2`), which SAP fills from the user master: assigned profiles (`USR04`, `UST04`),
 * profile headers and their expansion into composite and single profiles (`USR10`, `UST10C`,
 * `UST10S`) and authorization values (`USR12`, `UST12`). Role tables such as `AGR_1251` and
 * `AGR_USERS` are design-time sources of generated profiles and are not read by the check.
 */
export const PFCG_AUTHORIZATION_SOURCES = ['USRBF2', 'USR04', 'UST04', 'USR10', 'UST10C', 'UST10S', 'USR12', 'UST12'];

/** Any refusal; the caller falls back to the access-control refusal. */
export class AccessControlRuntimeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AccessControlRuntimeError';
  }
}

const MAX_CONDITION_ROWS = 1_000;
const MAX_IN_VALUES = 100;
const MAX_INHERITANCE_ROUNDS = 10;
const MAX_CONTRIBUTORS = 64;
const RUNTIME_ID = /^[0-9A-F]{32}$/;
const INITIAL_ID = '0'.repeat(32);
const ARTIFACT_NAME = /^[A-Z0-9_/]{1,30}$/;
const INNER_ARITY: Record<string, (arity: number) => boolean> = {
  AND: (arity) => arity >= 1,
  OR: (arity) => arity >= 1,
  NOT: (arity) => arity === 1,
  IF: (arity) => arity === 3,
};
const COMPARISONS = new Set(['=', '<>', '<', '<=', '>', '>=', '?=']);
const CONSTANTS = new Set(['TRUE', 'FALSE', 'VOID']);
const SESSION_VARIABLES = new Set([
  '$SESSION.USER',
  '$SESSION.SYSTEM_DATE',
  '$SESSION.USER_TIMEZONE',
  '$SESSION.USER_DATE',
]);
const KEYWORDS = new Set(['ASPECT', 'IS', 'NOT', 'NULL', 'INITIAL', 'LIKE', 'BETWEEN', 'AND', 'OR', 'BYPASS', 'WHEN']);
/** Markers of a condition that reads configuration, parameters or another entity. */
const REFUSED_MARKERS = ['=>', 'PFCG_MAPPING', '$PARAMETERS', 'SCENARIO', '.#'];

type Row = Record<string, string>;
type Token = { kind: 'literal' | 'number' | 'session' | 'word' | 'symbol'; text: string };

const refuse = (message: string) => new AccessControlRuntimeError(message);

function value(row: Row, column: string): string {
  const text = row[column];
  if (typeof text !== 'string') throw refuse(`column ${column} is missing`);
  return text.trim();
}

function count(row: Row, column: string): number {
  const text = value(row, column);
  if (!/^\d{1,9}$/.test(text)) throw refuse(`column ${column} is not a count`);
  return Number(text);
}

function runtimeId(row: Row, column: string): string {
  const id = value(row, column).toUpperCase();
  if (!RUNTIME_ID.test(id) || id === INITIAL_ID) throw refuse(`column ${column} is not a runtime id`);
  return id;
}

function initialId(row: Row, column: string): boolean {
  const id = value(row, column);
  return id === '' || id === INITIAL_ID;
}

/** UTC TIMESTAMPL as a fixed-width digit string, so string order is time order. */
function timestamp(row: Row, column: string): string {
  const match = value(row, column).match(/^(\d{14})(?:\.(\d{1,7}))?$/);
  if (!match || /^0+$/.test(match[1]!)) throw refuse(`column ${column} is not a UTC timestamp`);
  return `${match[1]}${(match[2] ?? '').padEnd(7, '0')}`;
}

function artifact(row: Row, column: string): string {
  const name = value(row, column).toUpperCase();
  if (!ARTIFACT_NAME.test(name)) throw refuse(`column ${column} is not an access-control artifact name`);
  return name;
}

async function select(
  read: AccessControlRowReader,
  table: string,
  columns: string[],
  filter: { field: string; op: '=' | 'IN'; value: string },
  limit: number,
): Promise<Row[]> {
  const result = await read(buildTableQuerySql(table, columns, [filter]), limit + 1);
  if (columns.some((column) => !result.columns.includes(column))) throw refuse(`${table} omitted a requested column`);
  if (result.rows.length > limit) throw refuse(`${table} exceeds row limit ${limit}`);
  return result.rows;
}

async function selectIn(
  read: AccessControlRowReader,
  table: string,
  columns: string[],
  field: string,
  values: readonly string[],
): Promise<Row[]> {
  const rows: Row[] = [];
  for (let start = 0; start < values.length; start += MAX_IN_VALUES) {
    const chunk = values.slice(start, start + MAX_IN_VALUES);
    rows.push(...(await select(read, table, columns, { field, op: 'IN', value: chunk.join(',') }, MAX_CONDITION_ROWS)));
  }
  return rows;
}

function tokenize(text: string): Token[] | undefined {
  const pattern =
    /\s*(?:('(?:[^']|'')*')|([+-]?\d+(?:\.\d+)?)(?![\w/$.])|(\$SESSION\.[A-Z_]+)(?![\w/$.])|([A-Z_/][A-Z0-9_/]*)(?![A-Z0-9_/$.])|(\?=|<>|<=|>=|[=<>(),]))/iy;
  const tokens: Token[] = [];
  let offset = 0;
  while (offset < text.length) {
    if (/^\s*$/.test(text.slice(offset))) break;
    pattern.lastIndex = offset;
    const match = pattern.exec(text);
    if (!match) return undefined;
    offset = pattern.lastIndex;
    if (match[1]) tokens.push({ kind: 'literal', text: match[1] });
    else if (match[2]) tokens.push({ kind: 'number', text: match[2] });
    else if (match[3]) tokens.push({ kind: 'session', text: match[3].toUpperCase() });
    else if (match[4]) tokens.push({ kind: 'word', text: match[4].toUpperCase() });
    else tokens.push({ kind: 'symbol', text: match[5]! });
  }
  return tokens;
}

/**
 * Parse one whitelisted leaf form. Returns the comparison operator and the aspect it uses, or
 * undefined for anything outside the grammar.
 */
function parseLeaf(tokens: Token[], ownElement: boolean): { operator: string; aspect: string } | undefined {
  let index = 0;
  const peek = () => tokens[index];
  const take = (kind: Token['kind'], text?: string): Token | undefined => {
    const token = tokens[index];
    if (!token || token.kind !== kind || (text !== undefined && token.text !== text)) return undefined;
    index += 1;
    return token;
  };
  const element = () => (peek()?.kind === 'word' && !KEYWORDS.has(peek()!.text) ? take('word') : undefined);
  const scalar = () => take('literal') ?? take('number');
  // ASPECT PFCG_AUTH( object {, field [= 'value']} ) without mapping, scenario or other options.
  const pfcgAuth = (): boolean => {
    if (!take('word', 'ASPECT') || !take('word', 'PFCG_AUTH') || !take('symbol', '(') || !take('word')) return false;
    while (take('symbol', ',')) {
      if (!element()) return false;
      if (take('symbol', '=') && !take('literal')) return false;
    }
    return take('symbol', ')') !== undefined;
  };
  const done = (operator: string, aspect = '') => (index === tokens.length ? { operator, aspect } : undefined);

  if (take('symbol', '(')) {
    // ( ) = ASPECT PFCG_AUTH(...) checks only the caller; ( e1, e2 ) = ... compares own elements.
    if (ownElement) {
      if (!element()) return undefined;
      while (take('symbol', ',')) if (!element()) return undefined;
    }
    if (!take('symbol', ')')) return undefined;
    const operator = take('symbol', '=') ?? (ownElement ? take('symbol', '?=') : undefined);
    return operator && pfcgAuth() ? done(operator.text, 'PFCG_AUTH') : undefined;
  }
  if (!ownElement || !element()) return undefined;
  const comparison = peek()?.kind === 'symbol' && COMPARISONS.has(peek()!.text) ? take('symbol') : undefined;
  if (comparison) {
    if (scalar()) return done(comparison.text);
    const session = take('session');
    if (session) return SESSION_VARIABLES.has(session.text) ? done(comparison.text) : undefined;
    return take('word', 'ASPECT') && take('word', 'USER') ? done(comparison.text, 'USER') : undefined;
  }
  if (take('word', 'IS')) {
    const negated = take('word', 'NOT') ? 'NOT ' : '';
    const check = take('word', 'NULL') ?? take('word', 'INITIAL');
    return check ? done(`IS ${negated}${check.text}`) : undefined;
  }
  const negated = take('word', 'NOT') ? 'NOT ' : '';
  if (take('word', 'LIKE')) return take('literal') ? done(`${negated}LIKE`) : undefined;
  if (take('word', 'BETWEEN') && scalar() && take('word', 'AND') && scalar()) return done(`${negated}BETWEEN`);
  return undefined;
}

/** Validate one runtime leaf against its access condition; `position` only labels the refusal. */
function checkLeaf(entity: string, runtime: Row, definition: Row, position: number): void {
  const at = `leaf ${position}`;
  const pathType = value(definition, 'PATH_TYPE');
  const aspect = value(definition, 'ASPECT_TYPE');
  const operator = value(definition, 'COMP_OPER');
  const text = value(definition, 'COND_CANON').toUpperCase();
  if (value(definition, 'ENTITY_ID').toUpperCase() !== entity) throw refuse(`${at} belongs to another entity`);
  if (
    value(definition, 'CONDITION_TYPE') ||
    value(runtime, 'CONDITION_TYPE') ||
    !initialId(runtime, 'ACCONDRTINH_ID')
  ) {
    throw refuse(`${at} inherits runtime behavior`);
  }
  if (value(definition, 'QUANTIFIER_CANON') || value(runtime, 'QUANTIFIER')) throw refuse(`${at} has a quantifier`);
  if (value(runtime, 'COMP_OPER') !== operator || value(runtime, 'ASPECT_TYPE') !== aspect) {
    throw refuse(`${at} has inconsistent runtime and condition metadata`);
  }
  if (pathType === 'PATHVIEW') throw refuse(`${at} follows an association path`);
  if (aspect === 'GENERIC') throw refuse(`${at} uses a user-defined aspect`);
  if (REFUSED_MARKERS.some((marker) => text.includes(marker))) {
    throw refuse(`${at} uses a function, mapping, parameter, scenario or enumeration`);
  }
  if (pathType === 'NOVIEW' && CONSTANTS.has(operator) && text === operator && aspect === '') return;
  const tokens = tokenize(text);
  const parsed =
    tokens && (pathType === 'FIELDVIEW' || pathType === 'NOVIEW')
      ? parseLeaf(tokens, pathType === 'FIELDVIEW')
      : undefined;
  if (!parsed || parsed.operator !== operator || parsed.aspect !== aspect) {
    throw refuse(`${at} is not a whitelisted own-element or authorization condition`);
  }
}

/** Validate the pre-order tree and return its leaves in order. */
function checkTree(rows: Row[]): Row[] {
  const ordered = rows
    .map((row) => ({ row, position: count(row, 'SEQUENCEPOS') }))
    .sort((a, b) => a.position - b.position);
  let open = 1;
  const leaves: Row[] = [];
  for (const [index, { row, position }] of ordered.entries()) {
    if (index > 0 && ordered[index - 1]!.position === position) throw refuse('runtime tree repeats a position');
    if (open === 0) throw refuse('runtime tree has more than one root');
    const arity = count(row, 'ARITY');
    const logic = value(row, 'LOGIC_OPER');
    open += arity - 1;
    if (arity === 0) {
      if (logic) throw refuse(`node ${position} is a logical operator without operands`);
      runtimeId(row, 'DTCONDITION_ID');
      leaves.push(row);
      continue;
    }
    const valid = INNER_ARITY[logic];
    if (!valid?.(arity)) throw refuse(`node ${position} is not a whitelisted logical operator`);
    for (const column of ['CONDITION_TYPE', 'QUANTIFIER', 'COMP_OPER', 'ASPECT_TYPE']) {
      if (value(row, column)) throw refuse(`node ${position} carries leaf metadata`);
    }
    if (!initialId(row, 'ACCONDRTINH_ID')) throw refuse(`node ${position} inherits runtime behavior`);
  }
  if (open !== 0) throw refuse('runtime tree is incomplete');
  return leaves;
}

/** Collect every role that contributes to `entity`, following inheritance to a fixed point. */
async function contributingRoles(read: AccessControlRowReader, entity: string): Promise<string[]> {
  const edges = new Map<string, Set<string>>();
  const link = (from: string, to: string): boolean => {
    const targets = edges.get(from) ?? new Set<string>();
    edges.set(from, targets);
    const known = edges.has(to);
    targets.add(to);
    if (!known) edges.set(to, new Set());
    return !known;
  };
  edges.set(`E:${entity}`, new Set());
  let entities = [entity];
  let roles: string[] = [];
  for (let round = 0; entities.length > 0 || roles.length > 0; round += 1) {
    if (round >= MAX_INHERITANCE_ROUNDS) throw refuse(`role inheritance exceeds depth ${MAX_INHERITANCE_ROUNDS}`);
    for (const row of await selectIn(read, 'ACMDCLMETADATAEN', ['ARTIFACTNAME', 'ENTITY_ID'], 'ENTITY_ID', entities)) {
      const role = artifact(row, 'ARTIFACTNAME');
      if (link(`E:${artifact(row, 'ENTITY_ID')}`, `R:${role}`)) roles.push(role);
    }
    if (round === 0 && roles.length === 0) throw refuse('no access-control role names the entry entity');
    const [byEntity, byRole] = [
      await selectIn(read, 'ACMDCLMETADATAIE', ['ARTIFACTNAME', 'INHERIT_FROM_ENTITYNAME'], 'ARTIFACTNAME', roles),
      await selectIn(read, 'ACMDCLMETADATAIN', ['ARTIFACTNAME', 'INHERIT_FROM_ROLENAME'], 'ARTIFACTNAME', roles),
    ];
    entities = [];
    roles = [];
    for (const row of byEntity) {
      const source = artifact(row, 'INHERIT_FROM_ENTITYNAME');
      if (link(`R:${artifact(row, 'ARTIFACTNAME')}`, `E:${source}`)) entities.push(source);
    }
    for (const row of byRole) {
      const source = artifact(row, 'INHERIT_FROM_ROLENAME');
      if (link(`R:${artifact(row, 'ARTIFACTNAME')}`, `R:${source}`)) roles.push(source);
    }
    if (edges.size > 2 * MAX_CONTRIBUTORS) throw refuse(`role inheritance exceeds ${MAX_CONTRIBUTORS} artifacts`);
  }
  // A role that reaches itself again has no defined generation order.
  const state = new Map<string, 'open' | 'done'>();
  const visit = (node: string): void => {
    if (state.get(node) === 'open') throw refuse('role inheritance contains a cycle');
    if (state.has(node)) return;
    state.set(node, 'open');
    for (const next of edges.get(node) ?? []) visit(next);
    state.set(node, 'done');
  };
  visit(`E:${entity}`);
  return [...edges.keys()].filter((node) => node.startsWith('R:')).map((node) => node.slice(2));
}

/**
 * Throw AccessControlRuntimeError unless the merged runtime condition of `entity` is current and
 * whitelisted. Read failures propagate unchanged; the caller treats them as unresolved too.
 * `onAuthorizationLeaf` sees every pfcg_auth leaf before the leaf shapes are checked and may throw.
 */
export async function proveAccessControlRuntime(
  entity: string,
  read: AccessControlRowReader,
  onAuthorizationLeaf?: (position: number) => void,
): Promise<void> {
  if (!ARTIFACT_NAME.test(entity)) throw refuse('entry entity name is not a runtime resource name');
  const headers = await select(
    read,
    'ACMRTHEADER',
    ['ID', 'ACM_OPERATION', 'MASKING_ELEMENT', 'FUNCTIONAL_GRANT', 'ERRONEOUS_DCL_EXISTS', 'CHANGED_AT'],
    { field: 'ACM_RESOURCE', op: '=', value: entity },
    2,
  );
  if (headers.length !== 1)
    throw refuse(headers.length === 0 ? 'runtime header is missing' : 'runtime header is ambiguous');
  const header = headers[0]!;
  if (
    value(header, 'ACM_OPERATION') !== 'SELECT' ||
    value(header, 'MASKING_ELEMENT') ||
    value(header, 'ERRONEOUS_DCL_EXISTS') ||
    !['', 'X'].includes(value(header, 'FUNCTIONAL_GRANT'))
  ) {
    throw refuse('runtime header is not a plain SELECT condition');
  }
  const headerId = runtimeId(header, 'ID');
  const changedAt = timestamp(header, 'CHANGED_AT');

  const status = await select(
    read,
    'ACMENTITYSTATUS',
    ['STATUS', 'NAMETAB_STATUS'],
    {
      field: 'ENTITY_NAME',
      op: '=',
      value: entity,
    },
    1,
  );
  if (
    status.length !== 1 ||
    count(status[0]!, 'STATUS') !== 0 ||
    ![11, 21].includes(count(status[0]!, 'NAMETAB_STATUS'))
  ) {
    throw refuse('access-control entity status is not active');
  }

  const conditions = await select(
    read,
    'ACMRTCOND',
    [
      'SEQUENCEPOS',
      'LOGIC_OPER',
      'ARITY',
      'CONDITION_TYPE',
      'QUANTIFIER',
      'DTCONDITION_ID',
      'COMP_OPER',
      'ASPECT_TYPE',
      'ACCONDRTINH_ID',
    ],
    { field: 'RTHEADER_ID', op: '=', value: headerId },
    MAX_CONDITION_ROWS,
  );
  // A header without condition rows is a bare functional grant; its semantics are not proven.
  if (conditions.length === 0) throw refuse('runtime header has no condition rows');
  const leaves = checkTree(conditions);

  const designIds = [...new Set(leaves.map((leaf) => runtimeId(leaf, 'DTCONDITION_ID')))];
  const designs = new Map<string, string>();
  for (const row of await selectIn(read, 'ACMDTCONDITION', ['ID', 'ACCONDITION'], 'ID', designIds)) {
    designs.set(runtimeId(row, 'ID'), runtimeId(row, 'ACCONDITION'));
  }
  const conditionIds = [...new Set(designIds.map((id) => designs.get(id) ?? ''))];
  if (conditionIds.includes('')) throw refuse('a runtime leaf has no design-time condition');
  const definitions = new Map<string, Row>();
  const columns = [
    'ID',
    'ENTITY_ID',
    'PATH_TYPE',
    'CONDITION_TYPE',
    'ASPECT_TYPE',
    'COMP_OPER',
    'QUANTIFIER_CANON',
    'COND_CANON',
  ];
  for (const row of await selectIn(read, 'ACMACCONDITION', columns, 'ID', conditionIds)) {
    definitions.set(runtimeId(row, 'ID'), row);
  }
  const checked = leaves.map((leaf) => {
    const definition = definitions.get(designs.get(runtimeId(leaf, 'DTCONDITION_ID'))!);
    if (!definition) throw refuse('a runtime leaf has no access condition');
    return { leaf, definition, position: count(leaf, 'SEQUENCEPOS') };
  });
  // A pfcg_auth leaf of any shape reads the caller's authorization data; report it before shape checks.
  for (const { leaf, definition, position } of checked) {
    const aspects = [value(leaf, 'ASPECT_TYPE'), value(definition, 'ASPECT_TYPE')];
    if (aspects.includes('PFCG_AUTH') || value(definition, 'COND_CANON').toUpperCase().includes('PFCG_AUTH')) {
      onAuthorizationLeaf?.(position);
    }
  }
  for (const { leaf, definition, position } of checked) checkLeaf(entity, leaf, definition, position);

  const roles = await contributingRoles(read, entity);
  const found = new Set<string>();
  for (const row of await selectIn(read, 'ACMROLE', ['NAME', 'SWITCHABLE', 'CREATED_AT'], 'NAME', roles)) {
    found.add(artifact(row, 'NAME'));
    if (value(row, 'SWITCHABLE')) throw refuse('a contributing role is switchable');
    if (timestamp(row, 'CREATED_AT') > changedAt) throw refuse('runtime header is older than a contributing role');
  }
  if (roles.some((role) => !found.has(role))) throw refuse('a contributing role is missing');
}
