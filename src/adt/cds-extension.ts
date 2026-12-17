/**
 * Proof inputs for a CDS view that carries classic extend views or view entity extensions.
 *
 * SAP advertises an extension only as one `extendedView` link on the base view. The SQL dependency
 * graph of the base already holds the sources that extension fields join, but not the helper tables of
 * the view generation, and not an association an extension declares and only exposes. The extensions
 * are therefore enumerated from the active repository tables. A classic extend view has its own append
 * SQL view, the base SQL view names each of them in one `.APPEND` row of DD27S, and the sources are
 * read from DD26S of the generated SQL view. A view entity has no SQL view; its sources, including the
 * joins that path fields of its extensions add, are read from the CDS catalog (DDCDS_FROMCLAUSE). The
 * caller proves every source that the graph does not name, and every extension text must stay inside a
 * strict grammar: annotations, one `extend view` or `extend view entity` statement, associations, and a
 * list of plain, path and cast elements.
 *
 * Associations an extension only exposes are deliberately not checked. A target is reachable only
 * through a CDS path expression, and the SQL analyzer refuses every one of them while the blocklist is
 * active (`SQLPathForColumn`, `SQLPathForEntity`, path syntax errors in sql-source-analyzer.ts). A path
 * field that an extension reads through an association is a join in the SQL graph and is proven there.
 * Loosening path expressions in the analyzer must therefore revisit this module; a test pins that.
 */

import { type AccessControlRowReader, select } from './access-control-runtime.js';
import { canonicalDataSourceName } from './data-source-name.js';
import { INTERNAL_DATA_OPERATIONS } from './internal-data-operations.js';

/** Any refusal; the caller keeps the extension refusal. */
export class CdsExtensionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CdsExtensionError';
  }
}

/** Upper bound for extensions and for generated-view sources of one base view. */
export const MAX_EXTENSION_ROWS = 64;

const refuse = (message: string) => new CdsExtensionError(message);

/** `E`: classic extend views of a CDS view with an SQL view. `X`: extensions of a view entity. */
export type ExtensionKind = 'E' | 'X';

export interface ViewExtensions {
  kind: ExtensionKind;
  /** DDLS names of the extensions, 1 to 64. */
  extensions: string[];
  /** Every source of the base, 1 to 64: of its generated SQL view (`E`) or of its CDS entity (`X`). */
  sources: string[];
}

const name = (row: Record<string, string>, column: string): string => canonicalDataSourceName(row[column] ?? '');

/** The extension catalog of one request: every base view is read once, also when its read starts ahead of its proof. */
export class ExtensionCatalog {
  private readonly views = new Map<string, Promise<ViewExtensions>>();

  constructor(
    private readonly read: AccessControlRowReader,
    private readonly blockedSources: readonly string[],
  ) {}

  /** A failure surfaces in the proof that awaits the result. */
  readExtensions(base: string): Promise<ViewExtensions> {
    let view = this.views.get(base);
    if (!view) {
      view = this.enumerate(base);
      view.catch(() => undefined);
      this.views.set(base, view);
    }
    return view;
  }

  private async enumerate(base: string): Promise<ViewExtensions> {
    const blocked = new Set(this.blockedSources.map((source) => canonicalDataSourceName(source)));
    if (INTERNAL_DATA_OPERATIONS.extension_lineage.sources.some((table) => blocked.has(table))) {
      throw refuse('a table the extension proof reads is on the blocklist');
    }
    return readExtensions(this.read, base);
  }
}

/** Start both reads at once, but report a failure of the first one before a failure of the second. */
async function readBoth<A, B>(first: Promise<A>, second: Promise<B>): Promise<[A, B]> {
  second.catch(() => undefined);
  return [await first, await second];
}

/** Enumerate the extensions and the sources of a base DDLS from the active catalog. */
async function readExtensions(read: AccessControlRowReader, base: string): Promise<ViewExtensions> {
  const [rows, objects] = await readBoth(
    select(
      read,
      'DDDDLSRC',
      ['DDLNAME', 'SOURCE_TYPE'],
      [
        { field: 'PARENTNAME', op: '=', value: base },
        { field: 'AS4LOCAL', op: '=', value: 'A' },
      ],
      MAX_EXTENSION_ROWS,
    ),
    select(
      read,
      'DDLDEPENDENCY',
      ['OBJECTNAME', 'OBJECTTYPE'],
      [
        { field: 'DDLNAME', op: '=', value: base },
        { field: 'STATE', op: '=', value: 'A' },
      ],
      MAX_EXTENSION_ROWS,
    ),
  );
  if (rows.length === 0) throw refuse(`${base} has no extend view in the catalog`);
  const kind = (rows[0]!.SOURCE_TYPE ?? '').trim();
  if (kind !== 'E' && kind !== 'X') {
    throw refuse(`extension ${name(rows[0]!, 'DDLNAME')} is neither a classic extend view nor a view entity extension`);
  }
  const other = rows.find((row) => (row.SOURCE_TYPE ?? '').trim() !== kind);
  if (other) throw refuse(`extension ${name(other, 'DDLNAME')} is of another kind than ${name(rows[0]!, 'DDLNAME')}`);
  const extensions = rows.map((row) => name(row, 'DDLNAME'));
  const sources =
    kind === 'E'
      ? await readGeneratedViewSources(read, base, objects, rows.length)
      : await readEntitySources(read, base, objects);
  return { kind, extensions, sources };
}

/** The sources of the generated SQL view of a classic CDS view, after its append views match the extensions. */
async function readGeneratedViewSources(
  read: AccessControlRowReader,
  base: string,
  objects: Record<string, string>[],
  extensions: number,
): Promise<string[]> {
  const views = objects.filter((row) => (row.OBJECTTYPE ?? '').trim() === 'VIEW');
  if (views.length !== 1) throw refuse(`${base} has ${views.length} active SQL views instead of one`);
  const sqlView = name(views[0]!, 'OBJECTNAME');

  const [appends, sources] = await readBoth(
    select(
      read,
      'DD27S',
      ['TABNAME'],
      [
        { field: 'VIEWNAME', op: '=', value: sqlView },
        { field: 'VIEWFIELD', op: '=', value: '.APPEND' },
        { field: 'AS4LOCAL', op: '=', value: 'A' },
      ],
      MAX_EXTENSION_ROWS,
    ),
    select(
      read,
      'DD26S',
      ['TABNAME'],
      [
        { field: 'VIEWNAME', op: '=', value: sqlView },
        { field: 'AS4LOCAL', op: '=', value: 'A' },
      ],
      MAX_EXTENSION_ROWS,
    ),
  );
  if (appends.length !== extensions) {
    throw refuse(`${base} lists ${extensions} extend views but its SQL view has ${appends.length} append views`);
  }
  if (sources.length === 0) throw refuse(`the SQL view of ${base} has no sources`);
  return [...new Set(sources.map((row) => name(row, 'TABNAME')))];
}

/**
 * The sources of a view entity from the CDS catalog. A view entity owns exactly one dependency row, its
 * CDS entity, and no SQL view. DDCDS_FROMCLAUSE lists every data source of that entity, including the
 * joins that path fields add; a parameterized source repeats once per parameter.
 */
async function readEntitySources(
  read: AccessControlRowReader,
  base: string,
  objects: Record<string, string>[],
): Promise<string[]> {
  if (objects.length !== 1 || (objects[0]!.OBJECTTYPE ?? '').trim() !== 'STOB') {
    throw refuse(`${base} is not a view entity with one active CDS entity`);
  }
  const entity = name(objects[0]!, 'OBJECTNAME');

  const sources = await select(
    read,
    'DDCDS_FROMCLAUSE',
    ['BASE_OBJ_NAME'],
    [
      { field: 'ENTITY_NAME', op: '=', value: entity },
      { field: 'AS4LOCAL', op: '=', value: 'A' },
    ],
    MAX_EXTENSION_ROWS,
  );
  if (sources.length === 0) throw refuse(`the CDS entity of ${base} has no sources`);
  return [...new Set(sources.map((row) => name(row, 'BASE_OBJ_NAME')))];
}

/**
 * Offset after the annotations that start at `offset`, or null for malformed ones. The text has its
 * comments and literals masked already, so a record or array value nests across lines freely.
 */
export function skipAnnotations(text: string, offset: number): number | null {
  const annotation = /\s*@\s*[A-Za-z_][\w/]*(?:\s*\.\s*[A-Za-z_][\w/]*)*(?:\s*:\s*)?/y;
  // An enumeration value can also be written as a literal, `#('VALUE')`, which the masking turns into `#(0 …)`.
  const scalar = /(?:#\(\s*0\s*\)|#[\w.]+|true\b|false\b|[+-]?\d+(?:\.\d+)?)/iy;
  for (;;) {
    annotation.lastIndex = offset;
    const entry = annotation.exec(text);
    if (!entry) return offset;
    offset = annotation.lastIndex;
    if (!entry[0].trimEnd().endsWith(':')) continue;
    if (text[offset] === '{' || text[offset] === '[') {
      const closing: string[] = [];
      do {
        const char = text[offset++];
        if (char === '{' || char === '[') closing.push(char === '{' ? '}' : ']');
        else if ((char === '}' || char === ']') && closing.pop() !== char) return null;
      } while (closing.length && offset < text.length);
      if (closing.length) return null;
    } else {
      scalar.lastIndex = offset;
      if (!scalar.test(text)) return null;
      offset = scalar.lastIndex;
    }
  }
}

const NAME = '[A-Za-z_/][A-Za-z0-9_/]*';
const HEAD: Record<ExtensionKind, RegExp> = {
  E: /\s*extend\s+view\s+([A-Za-z0-9_/$]+)\s+with\s+[A-Za-z0-9_/$]+\s*/iy,
  X: /\s*extend\s+view\s+entity\s+([A-Za-z0-9_/$]+)\s+with\s*/iy,
};
const ASSOCIATION = new RegExp(
  `\\s*association\\s*(?:\\[[^\\]]*\\])?\\s*to\\s+[A-Za-z0-9_/$]+\\s+as\\s+${NAME}\\s+on\\s`,
  'iy',
);
// `$projection.x`, fields of the target, literals (masked to 0), and, =, parentheses. Calls are scanned by the caller.
const CONDITION = /^[\w/$.\s=<>!()]+$/;
const NESTED_SELECT = /\b(?:select|from|exists|join|union|case|where)\b/i;
const ELEMENT = new RegExp(
  `\\s*(?:cast\\s*\\(\\s*(?:${NAME}\\.)?${NAME}\\s+as\\s+[A-Za-z_/][A-Za-z0-9_/.]*(?:\\s*\\(\\s*\\d+(?:\\s*,\\s*\\d+)?\\s*\\))?(?:\\s+preserving\\s+type)?\\s*\\)\\s+as\\s+${NAME}` +
    `|(?:${NAME}\\.)?${NAME}(?:\\s+as\\s+${NAME})?)`,
  'iy',
);

/**
 * Check the text of extension `extension` of `base`, masked like `executableDdlText`, against the strict grammar
 * of its kind. Function calls are not judged here; the caller scans them like in every other active source.
 */
export function checkExtensionGrammar(text: string, base: string, extension: string, kind: ExtensionKind): void {
  const fail = (what: string) => refuse(`extension ${extension} ${what}`);
  const start = skipAnnotations(text, 0);
  if (start === null) throw fail('has a malformed annotation');
  let at = start;
  const take = (pattern: RegExp): boolean => {
    pattern.lastIndex = at;
    if (!pattern.test(text)) return false;
    at = pattern.lastIndex;
    return true;
  };
  const statement = HEAD[kind];
  statement.lastIndex = at;
  const head = statement.exec(text);
  if (!head || canonicalDataSourceName(head[1]!) !== base) {
    throw fail(`does not start with an ${kind === 'E' ? 'extend view' : 'extend view entity'} statement`);
  }
  at = statement.lastIndex;
  while (take(ASSOCIATION)) {
    const end = text.slice(at).search(/\{|\bassociation\b/i);
    const condition = text.slice(at, at + end);
    if (end < 0 || !CONDITION.test(condition) || NESTED_SELECT.test(condition))
      throw fail('has an association outside the grammar');
    at += end;
  }
  if (!take(/\s*\{/y)) throw fail('has no element list');
  for (;;) {
    const next = skipAnnotations(text, at);
    if (next === null) throw fail('has a malformed annotation');
    at = next;
    if (!take(ELEMENT)) throw fail('has an element outside the grammar');
    if (take(/\s*\}\s*$/y)) return;
    if (!take(/\s*,/y)) throw fail('has an element list outside the grammar');
  }
}
