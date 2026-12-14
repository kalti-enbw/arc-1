/**
 * Proof inputs for a CDS view that carries classic extend views.
 *
 * SAP advertises an extension only as one `extendedView` link on the base view. The SQL dependency
 * graph of the base already holds the sources that extension fields join, but not the helper tables of
 * the view generation, and not an association an extension declares and only exposes. The extensions
 * are therefore enumerated from the active repository tables (a classic extend view has its own append
 * SQL view, the base SQL view names each of them in one `.APPEND` row of DD27S) and their sources are
 * read from DD26S of the generated SQL view. The caller proves every source that the graph does not
 * name, and every extension text must stay inside a strict grammar: annotations, one `extend view`
 * statement, associations, and a list of plain, path and cast elements.
 *
 * Associations an extension only exposes are deliberately not checked. A target is reachable only
 * through a CDS path expression, and the SQL analyzer refuses every one of them while the blocklist is
 * active (`SQLPathForColumn`, `SQLPathForEntity`, path syntax errors in sql-source-analyzer.ts). A path
 * field that an extension reads through an association is a join in the SQL graph and is proven there.
 * Loosening path expressions in the analyzer must therefore revisit this module; a test pins that.
 */

import { type AccessControlRowReader, select } from './access-control-runtime.js';
import { canonicalDataSourceName } from './data-source-name.js';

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

export interface ClassicExtensions {
  /** DDLS names of the extend views, 1 to 64. */
  extensions: string[];
  /** Every source (table, view or entity SQL name) of the generated SQL view of the base, 1 to 64. */
  sources: string[];
}

const name = (row: Record<string, string>, column: string): string => canonicalDataSourceName(row[column] ?? '');

/** Enumerate the extend views and the generated-view sources of a base DDLS from the active catalog. */
export async function readClassicExtensions(read: AccessControlRowReader, base: string): Promise<ClassicExtensions> {
  const views = await select(
    read,
    'DDLDEPENDENCY',
    ['OBJECTNAME'],
    [
      { field: 'DDLNAME', op: '=', value: base },
      { field: 'OBJECTTYPE', op: '=', value: 'VIEW' },
      { field: 'STATE', op: '=', value: 'A' },
    ],
    1,
  );
  if (views.length !== 1) throw refuse(`${base} has ${views.length} active SQL views instead of one`);
  const sqlView = name(views[0]!, 'OBJECTNAME');

  const rows = await select(
    read,
    'DDDDLSRC',
    ['DDLNAME', 'SOURCE_TYPE'],
    [
      { field: 'PARENTNAME', op: '=', value: base },
      { field: 'AS4LOCAL', op: '=', value: 'A' },
    ],
    MAX_EXTENSION_ROWS,
  );
  if (rows.length === 0) throw refuse(`${base} has no extend view in the catalog`);
  const other = rows.find((row) => (row.SOURCE_TYPE ?? '').trim() !== 'E');
  if (other) throw refuse(`extension ${name(other, 'DDLNAME')} is not a classic extend view`);

  const appends = await select(
    read,
    'DD27S',
    ['TABNAME'],
    [
      { field: 'VIEWNAME', op: '=', value: sqlView },
      { field: 'VIEWFIELD', op: '=', value: '.APPEND' },
      { field: 'AS4LOCAL', op: '=', value: 'A' },
    ],
    MAX_EXTENSION_ROWS,
  );
  if (appends.length !== rows.length) {
    throw refuse(`${base} lists ${rows.length} extend views but its SQL view has ${appends.length} append views`);
  }

  const sources = await select(
    read,
    'DD26S',
    ['TABNAME'],
    [
      { field: 'VIEWNAME', op: '=', value: sqlView },
      { field: 'AS4LOCAL', op: '=', value: 'A' },
    ],
    MAX_EXTENSION_ROWS,
  );
  if (sources.length === 0) throw refuse(`the SQL view of ${base} has no sources`);
  return {
    extensions: rows.map((row) => name(row, 'DDLNAME')),
    sources: [...new Set(sources.map((row) => name(row, 'TABNAME')))],
  };
}

/**
 * Offset after the annotations that start at `offset`, or null for malformed ones. The text has its
 * comments and literals masked already, so a record or array value nests across lines freely.
 */
export function skipAnnotations(text: string, offset: number): number | null {
  const annotation = /\s*@\s*[A-Za-z_][\w/]*(?:\s*\.\s*[A-Za-z_][\w/]*)*(?:\s*:\s*)?/y;
  const scalar = /(?:#[\w.]+|true\b|false\b|[+-]?\d+(?:\.\d+)?)/iy;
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
const HEAD = /\s*extend\s+view\s+([A-Za-z0-9_/$]+)\s+with\s+[A-Za-z0-9_/$]+\s*/iy;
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
 * Check the text of extend view `extension` of `base`, masked like `executableDdlText`, against the strict grammar.
 * Function calls are not judged here; the caller scans them like in every other active source.
 */
export function checkExtensionGrammar(text: string, base: string, extension: string): void {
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
  HEAD.lastIndex = at;
  const head = HEAD.exec(text);
  if (!head || canonicalDataSourceName(head[1]!) !== base) throw fail('does not start with an extend view statement');
  at = HEAD.lastIndex;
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
