/**
 * Overlapping reads of active DDLS metadata and texts, extension catalog rows, table replacements,
 * repository searches and dependency graphs for one data-source policy decision.
 *
 * The policy judges the sources one by one in graph order, so the outcome and its reason do not depend
 * on which read ends first. Only the reads overlap, behind a small limit of their own and the
 * server-wide SAP concurrency limit of the HTTP client.
 */

import type { SourceReadResult } from './client.js';
import { Semaphore } from './semaphore.js';

/** Distinct active DDLS sources of CDS nodes in one request. */
const MAX_ACTIVE_DDL_SOURCES = 64;
/** Reads in flight at once, like the dependency reads of SAPContext. */
const MAX_CONCURRENT_READS = 5;

export type ActiveDdlText = Pick<SourceReadResult, 'statusCode' | 'source'>;

interface ActiveDdlReads {
  metadata: Promise<string>;
  text: Promise<ActiveDdlText>;
}

export class ActiveDdlReader {
  private readonly sources = new Map<string, ActiveDdlReads>();
  private readonly keyed = new Map<string, Promise<unknown>>();
  private readonly slots = new Semaphore(MAX_CONCURRENT_READS);
  private readonly settled: Promise<unknown>[] = [];
  private readonly stopped = new AbortController();

  constructor(
    private readonly backend: {
      readActiveDdlMetadata(name: string): Promise<string>;
      readActiveDdlSource(name: string): Promise<ActiveDdlText>;
    },
    private readonly onRequest: () => void,
  ) {}

  /** Start both reads of a CDS node's DDLS, once per request; undefined for a source beyond the limit. */
  readSource(name: string): ActiveDdlReads | undefined {
    let reads = this.sources.get(name);
    if (!reads && this.sources.size < MAX_ACTIVE_DDL_SOURCES) {
      reads = { metadata: this.start(() => this.backend.readActiveDdlMetadata(name)), text: this.readText(name) };
      this.sources.set(name, reads);
    }
    return reads;
  }

  /** Start one text read that does not count as a CDS node; the caller bounds the number of extensions. */
  readText(name: string): Promise<ActiveDdlText> {
    return this.start(() => this.backend.readActiveDdlSource(name));
  }

  /** Start one read per key and request; `key` names everything the result depends on. */
  once<T>(key: string, read: () => Promise<T>): Promise<T> {
    let result = this.keyed.get(key) as Promise<T> | undefined;
    if (!result) {
      result = this.start(read);
      this.keyed.set(key, result);
    }
    return result;
  }

  /** Drop queued reads and wait for the running ones, so that no read outlives a refusal. */
  async stop(): Promise<void> {
    this.stopped.abort();
    await Promise.all(this.settled);
  }

  /** A failure surfaces where the result is awaited; a result nobody awaits belongs to a refusal. */
  start<T>(read: () => Promise<T>): Promise<T> {
    const result = this.slots.run(() => {
      this.onRequest();
      return read();
    }, this.stopped.signal);
    this.settled.push(result.catch(() => undefined));
    return result;
  }
}
