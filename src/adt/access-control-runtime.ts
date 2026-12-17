/**
 * Proof that the merged CDS access-control runtime condition of one entry entity reads no other data source.
 *
 * SAP merges every role that applies to an entity, including inherited ones, into one runtime condition
 * tree (ACMRTHEADER -> ACMRTCOND -> ACMDTCONDITION -> ACMACCONDITION, SAP_BASIS 816). The tree is read
 * through fixed single-table TABLE_QUERY statements and accepted only when every node matches a strict
 * whitelist: logical AND/OR/NOT/IF nodes, and leaves that compare one of the entity's own elements with a
 * literal, the session or the caller's PFCG authorization, or that are constant (TRUE/FALSE/VOID).
 * A leaf may also compare an element reached through association paths of the entry entity, optionally
 * quantified, filtered or parameterized with constants and the session. Every association is resolved
 * from the active association catalog (DD08B) of the entity the step starts from, never from the entity
 * the condition was inherited from, and every entity a path reads is returned to the caller, which must
 * prove its SQL lineage. A PFCG mapping is resolved through its access policy (ACMPFCGMAPPING) to the
 * data source SAP reads it from, which is returned the same way, as is the entity that
 * CUSTOM_CONFIGURATION_VALUES names in the condition text. User-defined aspects, other DCL
 * functions, quantifiers outside paths, parameters, runtime inheritance, truncated condition texts and
 * any unknown value are refused. The header must not be older than any contributing role or mapping
 * policy (all UTC), found through the role and inheritance metadata.
 */

import { buildTableQuerySql } from './table-query.js';

export type AccessControlRowReader = (
  sql: string,
  maxRows: number,
) => Promise<{ columns: string[]; rows: Record<string, string>[] }>;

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
const MAX_PATH_STEPS = 8;
const MAX_PATH_ASSOCIATIONS = 32;
const MAX_MAPPINGS = 16;
const MAX_CONFIGURATIONS = 16;
/** DD08B target kinds: table, CDS entity, view entity, projection view. The caller proves their lineage. */
const PATH_TARGET_KINDS = new Set(['T', 'B', 'W', 'R']);
const QUANTIFIERS = new Set(['ALL', 'EXISTS']);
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
/** COMP_OPER is CHAR10: SAP stores `IS NOT INITIAL` as `IS NOT INI` and `NOT BETWEEN` as `NOT BETWEE`. */
const COMP_OPER_LENGTH = 10;
const SESSION_VARIABLES = new Set([
  '$SESSION.USER',
  '$SESSION.SYSTEM_DATE',
  '$SESSION.USER_TIMEZONE',
  '$SESSION.USER_DATE',
]);
const KEYWORDS = new Set([
  'ASPECT',
  'IS',
  'NOT',
  'NULL',
  'INITIAL',
  'LIKE',
  'BETWEEN',
  'AND',
  'OR',
  'BYPASS',
  'WHEN',
  'ALL',
  'EXISTS',
]);
/** Markers of a condition that reads configuration, parameters or another entity. */
const REFUSED_MARKERS = ['=>', '$PARAMETERS', '.#'];
/**
 * A DCL function that SAP evaluates to true or false before the statement runs, from the switch,
 * toggle or SACF state of the system or from the entity's own metadata; it reads no table of the
 * statement. Only SACF_CHECK_IN_USE takes an object.
 */
const STATE_FUNCTION =
  /^(?<name>TOGGLE_RUNTIME_STATE|SWITCH_RUNTIME_STATE|SACF_CHECK_IN_USE|OPTIONAL_ELEMENT_EXISTS)\s*\(\s*NAME\s*=>\s*[A-Z0-9_/]{1,40}(?<object>\s*,\s*OBJECT\s*=>\s*[A-Z0-9_/]{1,40})?\s*\)\s+IS\s+(?<negated>NOT\s+)?INITIAL$/;

/**
 * A DCL function that compares a field of another entity, a customizing view, with a literal. The
 * condition text is the only place that names the entity.
 */
const CONFIGURATION_VALUES =
  /^CUSTOM_CONFIGURATION_VALUES\s*\(\s*ENTITY\s*=>\s*(?<entity>[A-Z0-9_/]{1,30})\s*,\s*FIELD\s*=>\s*[A-Z0-9_/]{1,30}(?:\s*,\s*QUANTIFIER\s*=>\s*(?:EXISTS|ALL))?\s*\)\s*=\s*'(?:[^']|'')*'$/;

type Row = Record<string, string>;
type Filter = { field: string; op: '=' | 'IN'; value: string };
type Token = { kind: 'literal' | 'number' | 'session' | 'word' | 'symbol'; text: string };

/**
 * An entity an access condition reads: through the first association chain that reaches it, as the
 * data source of a PFCG mapping (`path` is then the mapping name), or as the configuration entity of a
 * DCL function (`path` is then the function name).
 */
export interface AccessControlPathTarget {
  path: string;
  entity: string;
  origin?: 'mapping' | 'configuration';
}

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

/** One fixed single-table read; refuses a missing column or more rows than `limit`. */
export async function select(
  read: AccessControlRowReader,
  table: string,
  columns: string[],
  filters: Filter[],
  limit: number,
): Promise<Row[]> {
  const result = await read(buildTableQuerySql(table, columns, filters), limit + 1);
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
    rows.push(
      ...(await select(read, table, columns, [{ field, op: 'IN', value: chunk.join(',') }], MAX_CONDITION_ROWS)),
    );
  }
  return rows;
}

function tokenize(text: string): Token[] | undefined {
  const pattern =
    /\s*(?:('(?:[^']|'')*')|([+-]?\d+(?:\.\d+)?)(?![\w/$.])|(\$SESSION\.[A-Z_]+)(?![\w/$.])|([A-Z_/][A-Z0-9_/]*)(?![A-Z0-9_/$])|(\?=|<>|<=|>=|[=<>(),.[\]:{}]))/iy;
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

/** Leaf forms by PATH_TYPE: own elements only, no element at all, or at least one association path. */
type LeafForm = 'own' | 'none' | 'path';
type Mapping = { name: string; object: string };
type ParsedLeaf = { operator: string; aspect: string; paths: string[][]; mapping?: Mapping };
/** What one leaf reads beyond the entity: association chains, PFCG mappings and configuration entities. */
type LeafReads = { paths: string[][]; mappings: Mapping[]; configurations: string[] };

/**
 * Parse one whitelisted leaf form. Returns the comparison operator, the aspect it uses and the
 * association chains it follows, or undefined for anything outside the grammar.
 */
function parseLeaf(tokens: Token[], form: LeafForm, quantifier: string): ParsedLeaf | undefined {
  let index = 0;
  const paths: string[][] = [];
  const peek = (offset = 0) => tokens[index + offset];
  const take = (kind: Token['kind'], text?: string): Token | undefined => {
    const token = tokens[index];
    if (!token || token.kind !== kind || (text !== undefined && token.text !== text)) return undefined;
    index += 1;
    return token;
  };
  const name = () => (peek()?.kind === 'word' && !KEYWORDS.has(peek()!.text) ? take('word') : undefined);
  const scalar = () => take('literal') ?? take('number');
  const session = () => (SESSION_VARIABLES.has(peek()?.text ?? '') ? take('session') : undefined);
  const comparison = () => (peek()?.kind === 'symbol' && COMPARISONS.has(peek()!.text) ? take('symbol') : undefined);
  // A path filter compares elements of the step's target with constants or the session only.
  const predicate = (): boolean => {
    if (take('word', 'NOT')) return predicate();
    if (take('symbol', '(')) return condition() && take('symbol', ')') !== undefined;
    if (!name()) return false;
    if (comparison()) return (scalar() ?? session()) !== undefined;
    if (take('word', 'IS')) {
      take('word', 'NOT');
      return (take('word', 'NULL') ?? take('word', 'INITIAL')) !== undefined;
    }
    take('word', 'NOT');
    if (take('word', 'LIKE')) return take('literal') !== undefined;
    return Boolean(take('word', 'BETWEEN') && scalar() && take('word', 'AND') && scalar());
  };
  const condition = (): boolean => {
    if (!predicate()) return false;
    while (take('word', 'AND') ?? take('word', 'OR')) if (!predicate()) return false;
    return true;
  };
  // Own element, or association steps (each optionally `( p : constant, ... )` and `[ filter ]`)
  // ending in an element of the last target.
  const operand = (): boolean => {
    const steps: string[] = [];
    for (;;) {
      const step = name();
      if (!step) return false;
      let decorated = false;
      if (form === 'path' && take('symbol', '(')) {
        do {
          if (!name() || !take('symbol', ':') || !(scalar() ?? session())) return false;
        } while (take('symbol', ','));
        if (!take('symbol', ')')) return false;
        decorated = true;
      }
      if (form === 'path' && take('symbol', '[')) {
        if (peek()?.kind === 'number' && peek(1)?.text === ':') index += 2;
        if (!condition() || !take('symbol', ']')) return false;
        decorated = true;
      }
      if (!take('symbol', '.')) {
        if (decorated) return false;
        if (steps.length > 0) paths.push(steps);
        return true;
      }
      if (form !== 'path') return false;
      steps.push(step.text);
    }
  };
  // ASPECT PFCG_AUTH( object [IN SCENARIO name] {, field [= 'value'] | , PFCG_MAPPING = name} ) without
  // other options. An SACF scenario only switches the caller's authorization check on or off; a
  // mapping names an access policy whose data source the caller must prove.
  let mapping: Mapping | undefined;
  const pfcgAuth = (): boolean => {
    if (!take('word', 'ASPECT') || !take('word', 'PFCG_AUTH') || !take('symbol', '(')) return false;
    const object = take('word');
    if (!object) return false;
    if (take('word', 'IN') && !(take('word', 'SCENARIO') && (take('word') ?? take('literal')))) return false;
    while (take('symbol', ',')) {
      if (take('word', 'PFCG_MAPPING')) {
        const mapped = take('symbol', '=') && take('word');
        if (!mapped || mapping) return false;
        mapping = { name: mapped.text, object: object.text };
        continue;
      }
      if (!name()) return false;
      if (take('symbol', '=') && !take('literal')) return false;
    }
    return take('symbol', ')') !== undefined;
  };
  const done = (operator: string, aspect = ''): ParsedLeaf | undefined =>
    index === tokens.length && (form === 'path') === paths.length > 0
      ? { operator, aspect, paths, ...(mapping && { mapping }) }
      : undefined;

  if (quantifier && !take('word', quantifier)) return undefined;
  if (take('symbol', '(')) {
    // ( ) = ASPECT PFCG_AUTH(...) checks only the caller; ( e1, e2 ) = ... compares elements, and one
    // group { e1, e2 } is compared through the PFCG mapping, which it requires.
    let grouped = false;
    const item = (): boolean => {
      if (!take('symbol', '{')) return operand();
      if (grouped || !operand()) return false;
      grouped = true;
      while (take('symbol', ',')) if (!operand()) return false;
      return take('symbol', '}') !== undefined;
    };
    if (form !== 'none') {
      if (!item()) return undefined;
      while (take('symbol', ',')) if (!item()) return undefined;
    }
    if (!take('symbol', ')')) return undefined;
    const operator = take('symbol', '=') ?? (form !== 'none' ? take('symbol', '?=') : undefined);
    if (!operator || !pfcgAuth() || grouped !== (mapping !== undefined)) return undefined;
    return mapping && operator.text !== '=' ? undefined : done(operator.text, 'PFCG_AUTH');
  }
  if (form === 'none' || !operand()) return undefined;
  const compared = comparison();
  if (compared) {
    if (scalar() ?? session()) return done(compared.text);
    return take('word', 'ASPECT') && take('word', 'USER') ? done(compared.text, 'USER') : undefined;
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

/**
 * Validate one runtime leaf against its access condition and return the association chains it
 * follows, the PFCG mappings it uses and the configuration entities it names; `position` only labels the refusal.
 */
function checkLeaf(entity: string, runtime: Row, definition: Row, position: number): LeafReads {
  const none: LeafReads = { paths: [], mappings: [], configurations: [] };
  const at = `leaf ${position}`;
  const pathType = value(definition, 'PATH_TYPE');
  const aspect = value(definition, 'ASPECT_TYPE');
  const operator = value(definition, 'COMP_OPER');
  const quantifier = value(definition, 'QUANTIFIER_CANON');
  const text = value(definition, 'COND_CANON').toUpperCase();
  if (value(definition, 'ENTITY_ID').toUpperCase() !== entity) throw refuse(`${at} belongs to another entity`);
  // SAP keeps only the first 1,333 characters in COND_CANON; the rest could hold anything.
  if (value(definition, 'COND_CANON_EXTUSE')) throw refuse(`${at} has a truncated condition text`);
  if (
    value(definition, 'CONDITION_TYPE') ||
    value(runtime, 'CONDITION_TYPE') ||
    !initialId(runtime, 'ACCONDRTINH_ID')
  ) {
    throw refuse(`${at} inherits runtime behavior`);
  }
  if (
    value(runtime, 'QUANTIFIER') !== quantifier ||
    value(runtime, 'COMP_OPER') !== operator ||
    value(runtime, 'ASPECT_TYPE') !== aspect
  ) {
    throw refuse(`${at} has inconsistent runtime and condition metadata`);
  }
  // A quantifier ranges over the rows of an association target; on an own element it has no target.
  if (quantifier && (pathType !== 'PATHVIEW' || !QUANTIFIERS.has(quantifier))) {
    throw refuse(`${at} has a quantifier other than ALL or EXISTS over an association path`);
  }
  if (aspect === 'GENERIC') throw refuse(`${at} uses a user-defined aspect`);
  const state = STATE_FUNCTION.exec(text)?.groups;
  if (state) {
    const checked = `IS ${state.negated ? 'NOT ' : ''}INITIAL`.slice(0, COMP_OPER_LENGTH);
    if (
      pathType !== 'FIELDVIEW' ||
      aspect ||
      checked !== operator ||
      (state.object && state.name !== 'SACF_CHECK_IN_USE')
    ) {
      throw refuse(`${at} is not a whitelisted system-state function`);
    }
    return none;
  }
  const configuration = CONFIGURATION_VALUES.exec(text)?.groups?.entity;
  if (configuration) {
    if (pathType !== 'FIELDVIEW' || aspect || operator !== '=') {
      throw refuse(`${at} is not a whitelisted configuration function`);
    }
    return { ...none, configurations: [configuration] };
  }
  if (REFUSED_MARKERS.some((marker) => text.includes(marker))) {
    throw refuse(`${at} uses a function, mapping, parameter or enumeration`);
  }
  if (pathType === 'NOVIEW' && CONSTANTS.has(operator) && text === operator && aspect === '') return none;
  const forms: Record<string, LeafForm> = { FIELDVIEW: 'own', NOVIEW: 'none', PATHVIEW: 'path' };
  const tokens = tokenize(text);
  const form = forms[pathType];
  const parsed = tokens && form ? parseLeaf(tokens, form, quantifier) : undefined;
  if (!parsed || parsed.operator.slice(0, COMP_OPER_LENGTH) !== operator || parsed.aspect !== aspect) {
    throw refuse(`${at} is not a whitelisted own-element, association-path or authorization condition`);
  }
  for (const steps of parsed.paths) {
    if (steps.length > MAX_PATH_STEPS) throw refuse(`${at} follows more than ${MAX_PATH_STEPS} associations`);
    if (steps.some((step) => !ARTIFACT_NAME.test(step))) throw refuse(`${at} names an invalid association`);
  }
  if (parsed.mapping && !ARTIFACT_NAME.test(parsed.mapping.name)) throw refuse(`${at} names an invalid mapping`);
  return { ...none, paths: parsed.paths, mappings: parsed.mapping ? [parsed.mapping] : [] };
}

/**
 * Resolve each PFCG mapping through its access policy to the one data source SAP reads it from.
 * Refuses a mapping that is missing, ambiguous, bound to another authorization object, a scenario or
 * a mapping view, or whose policy is newer than the runtime header.
 */
async function resolveMappings(
  read: AccessControlRowReader,
  mappings: Mapping[],
  changedAt: string,
): Promise<AccessControlPathTarget[]> {
  const names = [...new Set(mappings.map((mapping) => mapping.name))];
  if (names.length > MAX_MAPPINGS)
    throw refuse(`access-control conditions use more than ${MAX_MAPPINGS} PFCG mappings`);
  const rows = await selectIn(
    read,
    'ACMPFCGMAPPING',
    ['NAME', 'PARENT_ID', 'PARENT_TYPE', 'AUTH_OBJECT', 'SACF_SCENARIO', 'MAPPING_VIEW_ENTITYNAME', 'DATASOURCE_NAME'],
    'NAME',
    names,
  );
  const policies = new Map<string, Row>();
  for (const name of names) {
    const matches = rows.filter((row) => artifact(row, 'NAME') === name);
    if (matches.length !== 1) throw refuse(`PFCG mapping ${name} is ${matches.length ? 'ambiguous' : 'missing'}`);
    const row = matches[0]!;
    if (
      value(row, 'PARENT_TYPE') !== 'AGGREGATE' ||
      value(row, 'SACF_SCENARIO') ||
      value(row, 'MAPPING_VIEW_ENTITYNAME') ||
      mappings.some((mapping) => mapping.name === name && value(row, 'AUTH_OBJECT').toUpperCase() !== mapping.object)
    ) {
      throw refuse(`PFCG mapping ${name} is not a plain data-source mapping of its authorization object`);
    }
    policies.set(name, row);
  }
  const parents = [...new Set([...policies.values()].map((row) => runtimeId(row, 'PARENT_ID')))];
  const created = new Map<string, string>();
  for (const row of await selectIn(read, 'ACMAGGREGATE', ['ID', 'CREATED_AT'], 'ID', parents)) {
    created.set(runtimeId(row, 'ID'), timestamp(row, 'CREATED_AT'));
  }
  const targets = new Map<string, AccessControlPathTarget>();
  for (const [name, row] of policies) {
    const createdAt = created.get(runtimeId(row, 'PARENT_ID'));
    if (createdAt === undefined) throw refuse(`the access policy of PFCG mapping ${name} is missing`);
    if (createdAt > changedAt) throw refuse('runtime header is older than a PFCG mapping policy');
    const source = artifact(row, 'DATASOURCE_NAME');
    if (!targets.has(source)) targets.set(source, { path: name, entity: source, origin: 'mapping' });
  }
  return [...targets.values()];
}

/**
 * Resolve every association chain step by step from the entry entity through the active association
 * catalog of the entity each step starts from. Returns each entity a path reads, once.
 */
async function resolvePaths(
  read: AccessControlRowReader,
  entity: string,
  paths: string[][],
): Promise<AccessControlPathTarget[]> {
  const resolved = new Map<string, string>();
  const targets = new Map<string, AccessControlPathTarget>();
  let pending = paths.map((steps) => ({ steps, depth: 0, source: entity }));
  while (pending.length > 0) {
    const wanted = new Map<string, Set<string>>();
    for (const { steps, depth, source } of pending) {
      if (resolved.has(`${source}\u0000${steps[depth]}`)) continue;
      wanted.set(source, (wanted.get(source) ?? new Set()).add(steps[depth]!));
    }
    for (const [source, names] of wanted) {
      if (resolved.size + names.size > MAX_PATH_ASSOCIATIONS) {
        throw refuse(`access-control paths exceed ${MAX_PATH_ASSOCIATIONS} associations`);
      }
      const rows = await select(
        read,
        'DD08B',
        ['STRUCOBJN', 'ASSOCIATIONNAME', 'STRUCOBJN_T', 'TYPEKIND_T'],
        [
          { field: 'STRUCOBJN', op: '=', value: source },
          { field: 'ASSOCIATIONNAME', op: 'IN', value: [...names].join(',') },
          { field: 'AS4LOCAL', op: '=', value: 'A' },
        ],
        MAX_PATH_ASSOCIATIONS,
      );
      for (const name of names) {
        const matches = rows.filter(
          (row) => artifact(row, 'STRUCOBJN') === source && artifact(row, 'ASSOCIATIONNAME') === name,
        );
        if (matches.length !== 1) {
          throw refuse(`association ${name} of ${source} is ${matches.length ? 'ambiguous' : 'not in the catalog'}`);
        }
        const kind = value(matches[0]!, 'TYPEKIND_T');
        if (!PATH_TARGET_KINDS.has(kind)) throw refuse(`association ${name} of ${source} targets kind ${kind}`);
        resolved.set(`${source}\u0000${name}`, artifact(matches[0]!, 'STRUCOBJN_T'));
      }
    }
    const next: typeof pending = [];
    for (const { steps, depth, source } of pending) {
      const target = resolved.get(`${source}\u0000${steps[depth]}`)!;
      if (!targets.has(target)) targets.set(target, { path: steps.slice(0, depth + 1).join('.'), entity: target });
      if (depth + 1 < steps.length) next.push({ steps, depth: depth + 1, source: target });
    }
    pending = next;
  }
  return [...targets.values()];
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
 * whitelisted. Returns the entities its association paths, PFCG mappings and configuration functions
 * read; the caller must prove their lineage.
 * Read failures propagate unchanged; the caller treats them as unresolved too.
 */
export async function proveAccessControlRuntime(
  entity: string,
  read: AccessControlRowReader,
): Promise<AccessControlPathTarget[]> {
  if (!ARTIFACT_NAME.test(entity)) throw refuse('entry entity name is not a runtime resource name');
  const headers = await select(
    read,
    'ACMRTHEADER',
    ['ID', 'ACM_OPERATION', 'MASKING_ELEMENT', 'FUNCTIONAL_GRANT', 'ERRONEOUS_DCL_EXISTS', 'CHANGED_AT'],
    [{ field: 'ACM_RESOURCE', op: '=', value: entity }],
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
    [{ field: 'ENTITY_NAME', op: '=', value: entity }],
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
    [{ field: 'RTHEADER_ID', op: '=', value: headerId }],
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
    'COND_CANON_EXTUSE',
  ];
  for (const row of await selectIn(read, 'ACMACCONDITION', columns, 'ID', conditionIds)) {
    definitions.set(runtimeId(row, 'ID'), row);
  }
  const paths: string[][] = [];
  const mappings: Mapping[] = [];
  const configurations = new Set<string>();
  for (const leaf of leaves) {
    const definition = definitions.get(designs.get(runtimeId(leaf, 'DTCONDITION_ID'))!);
    if (!definition) throw refuse('a runtime leaf has no access condition');
    const reads = checkLeaf(entity, leaf, definition, count(leaf, 'SEQUENCEPOS'));
    paths.push(...reads.paths);
    mappings.push(...reads.mappings);
    for (const name of reads.configurations) configurations.add(name);
  }
  if (configurations.size > MAX_CONFIGURATIONS) {
    throw refuse(`access-control conditions name more than ${MAX_CONFIGURATIONS} configuration entities`);
  }

  const roles = await contributingRoles(read, entity);
  const found = new Set<string>();
  for (const row of await selectIn(read, 'ACMROLE', ['NAME', 'SWITCHABLE', 'CREATED_AT'], 'NAME', roles)) {
    found.add(artifact(row, 'NAME'));
    if (value(row, 'SWITCHABLE')) throw refuse('a contributing role is switchable');
    if (timestamp(row, 'CREATED_AT') > changedAt) throw refuse('runtime header is older than a contributing role');
  }
  if (roles.some((role) => !found.has(role))) throw refuse('a contributing role is missing');
  const targets = paths.length > 0 ? await resolvePaths(read, entity, paths) : [];
  const sources = mappings.length > 0 ? await resolveMappings(read, mappings, changedAt) : [];
  return [
    ...targets,
    ...sources.filter((source) => !targets.some((target) => target.entity === source.entity)),
    ...[...configurations].map(
      (entity): AccessControlPathTarget => ({ path: 'CUSTOM_CONFIGURATION_VALUES', entity, origin: 'configuration' }),
    ),
  ];
}
