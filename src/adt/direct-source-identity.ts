/** Exact identity of one direct data source from the hits of the ADT repository search. */

import { asciiTrim, canonicalDataSourceName } from './data-source-name.js';

export type ResolvedDirectDataSource =
  | { kind: 'table'; name: string }
  | { kind: 'cds'; name: string; ddlSource: string }
  | { kind: 'classic-view' | 'structure' | 'unknown'; name: string };

/** The kind of `name`; `unknown` unless the hits name exactly one source of one kind. */
export function identifyDirectSource(
  name: string,
  found: ReadonlyArray<{ objectName: string; objectType: string; uri: string }>,
): ResolvedDirectDataSource {
  const requested = canonicalDataSourceName(name);
  const canonicalSearchName = (displayName: string): string | undefined => {
    // 7.50 decorates names with a parenthesized type label. Extract only that known suffix,
    // then validate the RAW technical name before ASCII folding. Unicode uppercasing can turn
    // invalid repository metadata such as `ſCARR` into an apparently exact `SCARR` match.
    const match = asciiTrim(displayName).match(/^([^ ()]+)(?: \([^)]*\))?$/);
    if (!match) return undefined;
    try {
      return canonicalDataSourceName(match[1]!, 'ADT repository search result');
    } catch {
      return undefined;
    }
  };
  // NW 7.50 decorates exact names (for example "SCARR (Database Table)"
  // and "X (Entity)"). Fuzzy search hits cannot prove source identity.
  const matches = found.filter((match) => canonicalSearchName(match.objectName) === requested);
  const stobMatches = matches.filter((match) => match.objectType.toUpperCase().startsWith('STOB/'));
  const ddlsMatches = matches.filter((match) => match.objectType.toUpperCase() === 'DDLS/DF');
  const tableMatches = matches.filter((match) => match.objectType.toUpperCase() === 'TABL/DT');
  const structureMatches = matches.filter((match) => match.objectType.toUpperCase() === 'TABL/DS');
  const viewMatches = matches.filter((match) => match.objectType.toUpperCase() === 'VIEW/DV');

  const competingKinds =
    Number(stobMatches.length > 0) + Number(tableMatches.length > 0) + Number(viewMatches.length > 0);
  if (competingKinds > 1) return { kind: 'unknown', name };

  if (stobMatches.length > 0) {
    const ddlSources = new Set<string>();
    for (const match of [...stobMatches, ...ddlsMatches]) {
      const sourceMatch = match.uri.match(/\/ddic\/ddl\/sources\/([^/?#]+)(?:\/source\/main)?(?:#|$)/i);
      if (!sourceMatch?.[1]) continue;
      try {
        ddlSources.add(canonicalDataSourceName(decodeURIComponent(sourceMatch[1])));
      } catch {
        return { kind: 'unknown', name };
      }
    }
    if (ddlSources.size !== 1) return { kind: 'unknown', name };
    return { kind: 'cds', name, ddlSource: [...ddlSources][0]! };
  }

  if (tableMatches.length === 1) return { kind: 'table', name };
  if (tableMatches.length > 1) return { kind: 'unknown', name };
  if (viewMatches.length > 0) return { kind: 'classic-view', name };
  if (structureMatches.length > 0) return { kind: 'structure', name };
  return { kind: 'unknown', name };
}
