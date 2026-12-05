// A small IndexedDB that lives in memory, for unit tests of extension/shared/storage.js
// under Node, which has none. It covers what that module uses and no more: object stores
// with in-line keys (a key path of one field or of several), put, get, getAll and
// getAllKeys with a range and a count, delete, clear, count, and transactions that commit
// by themselves.
//
// What it keeps from the real thing, because the tests rely on it:
//   - values are structured clones, on the way in and on the way out, so a CryptoKey is
//     stored as one and a stored row cannot be changed from outside;
//   - keys sort as IndexedDB sorts them: number, date, string, array;
//   - a transaction commits once its requests are answered and none was added, and it
//     cannot be used after that; an aborted transaction leaves its stores as they were.
// What it leaves out: indexes, cursors, key generators, blocking between connections, and
// the rule that a transaction goes inactive while script waits for something else.

const rank = (key) => (typeof key === 'number' ? 1 : key instanceof Date ? 2 : typeof key === 'string' ? 3 : 4);

function validKey(key) {
  if (typeof key === 'number') return !Number.isNaN(key);
  if (typeof key === 'string') return true;
  if (key instanceof Date) return !Number.isNaN(key.getTime());
  return Array.isArray(key) && key.every(validKey);
}

export function compareKeys(a, b) {
  const ra = rank(a);
  const rb = rank(b);
  if (ra !== rb) return ra - rb;
  if (ra === 4) {
    for (let i = 0; i < Math.min(a.length, b.length); i += 1) {
      const c = compareKeys(a[i], b[i]);
      if (c) return c;
    }
    return a.length - b.length;
  }
  const x = ra === 2 ? a.getTime() : a;
  const y = ra === 2 ? b.getTime() : b;
  return x < y ? -1 : x > y ? 1 : 0;
}

class KeyRange {
  constructor(lower, upper, lowerOpen, upperOpen) {
    Object.assign(this, { lower, upper, lowerOpen: Boolean(lowerOpen), upperOpen: Boolean(upperOpen) });
  }

  static bound(lower, upper, lowerOpen = false, upperOpen = false) {
    if (!validKey(lower) || !validKey(upper) || compareKeys(lower, upper) > 0) throw new DOMException('The range is not valid.', 'DataError');
    return new KeyRange(lower, upper, lowerOpen, upperOpen);
  }

  static only(key) {
    return KeyRange.bound(key, key);
  }

  static lowerBound(lower, open = false) {
    if (!validKey(lower)) throw new DOMException('The range is not valid.', 'DataError');
    return new KeyRange(lower, undefined, open, true);
  }

  includes(key) {
    const low = compareKeys(key, this.lower);
    const high = this.upper === undefined ? -1 : compareKeys(key, this.upper);
    return (low > 0 || (low === 0 && !this.lowerOpen)) && (high < 0 || (high === 0 && !this.upperOpen));
  }
}

const asRange = (query) => {
  if (query === undefined || query === null) return null;
  if (query instanceof KeyRange) return query;
  if (!validKey(query)) throw new DOMException('The key is not valid.', 'DataError');
  return KeyRange.only(query);
};

class Transaction {
  constructor(database, names, mode) {
    for (const name of names) if (!database.stores.has(name)) throw new DOMException(`No object store named ${name}.`, 'NotFoundError');
    Object.assign(this, { database, names, mode, queue: [], finished: false, error: null, before: new Map(), oncomplete: null, onerror: null, onabort: null });
    setImmediate(() => this.step());
  }

  objectStore(name) {
    if (!this.names.includes(name)) throw new DOMException(`${name} is not in the scope of this transaction.`, 'NotFoundError');
    return new ObjectStore(this, this.database.stores.get(name));
  }

  /** Queue one request. `write` names the store it changes, when it changes one. */
  ask(run, write = null) {
    if (this.finished) throw new DOMException('The transaction has finished.', 'TransactionInactiveError');
    if (write && this.mode !== 'readwrite') throw new DOMException('The transaction is read-only.', 'ReadOnlyError');
    const req = { result: undefined, error: null, onsuccess: null, onerror: null };
    this.queue.push({ req, run, write });
    return req;
  }

  /** Answer one request per turn of the event loop, so that script waiting on it runs in between. */
  step() {
    const next = this.queue.shift();
    if (!next) {
      this.finished = true;
      this.oncomplete?.();
      return;
    }
    const { req, run, write } = next;
    try {
      if (write) {
        if (this.database.factory.failWrites?.(write.name)) throw new DOMException('The write failed (set by the test).', 'QuotaExceededError');
        if (!this.before.has(write)) this.before.set(write, write.rows.slice());
      }
      req.result = run();
    } catch (error) {
      // An error nobody handles aborts the transaction and undoes what it wrote.
      for (const [store, rows] of this.before) store.rows = rows;
      Object.assign(this, { finished: true, error, queue: [] });
      req.error = error;
      req.onerror?.();
      this.onabort?.();
      return;
    }
    req.onsuccess?.();
    setImmediate(() => this.step());
  }
}

class ObjectStore {
  constructor(tx, store) {
    Object.assign(this, { tx, store });
  }

  keyOf(value) {
    const { keyPath } = this.store;
    const key = Array.isArray(keyPath) ? keyPath.map((part) => value?.[part]) : value?.[keyPath];
    if (!validKey(key)) throw new DOMException('The value has no valid key at the key path.', 'DataError');
    return key;
  }

  write(value, replace) {
    // The clone and the key are taken when the request is made, as IndexedDB does.
    const copy = structuredClone(value);
    const key = this.keyOf(copy);
    return this.tx.ask(() => {
      const { rows } = this.store;
      let at = rows.findIndex((row) => compareKeys(row.key, key) >= 0);
      if (at < 0) at = rows.length;
      const there = at < rows.length && compareKeys(rows[at].key, key) === 0;
      if (there && !replace) throw new DOMException('A row with this key exists.', 'ConstraintError');
      rows.splice(at, there ? 1 : 0, { key, value: copy });
      return key;
    }, this.store);
  }

  put(value) { return this.write(value, true); }

  add(value) { return this.write(value, false); }

  get(query) {
    const range = asRange(query);
    if (!range) throw new DOMException('A key or a range is needed.', 'DataError');
    return this.tx.ask(() => {
      const row = this.store.rows.find((r) => range.includes(r.key));
      return row ? structuredClone(row.value) : undefined;
    });
  }

  getAll(query, count) {
    const range = asRange(query);
    return this.tx.ask(() => {
      const rows = this.store.rows.filter((r) => !range || range.includes(r.key));
      return (count ? rows.slice(0, count) : rows).map((r) => structuredClone(r.value));
    });
  }

  getAllKeys(query, count) {
    const range = asRange(query);
    return this.tx.ask(() => {
      const rows = this.store.rows.filter((r) => !range || range.includes(r.key));
      return (count ? rows.slice(0, count) : rows).map((r) => structuredClone(r.key));
    });
  }

  count(query) {
    const range = asRange(query);
    return this.tx.ask(() => this.store.rows.filter((r) => !range || range.includes(r.key)).length);
  }

  delete(query) {
    const range = asRange(query);
    if (!range) throw new DOMException('A key or a range is needed.', 'DataError');
    return this.tx.ask(() => { this.store.rows = this.store.rows.filter((r) => !range.includes(r.key)); }, this.store);
  }

  clear() {
    return this.tx.ask(() => { this.store.rows = []; }, this.store);
  }
}

class Connection {
  constructor(database) {
    Object.assign(this, { database, upgrading: false, onversionchange: null });
  }

  get name() { return this.database.name; }

  get version() { return this.database.version; }

  get objectStoreNames() {
    const names = [...this.database.stores.keys()].sort();
    return Object.assign(names, { contains: (name) => names.includes(name) });
  }

  createObjectStore(name, { keyPath } = {}) {
    if (!this.upgrading) throw new DOMException('Stores are made in an upgrade only.', 'InvalidStateError');
    if (keyPath === undefined) throw new Error('This IndexedDB keeps stores with a key path only.');
    if (this.database.stores.has(name)) throw new DOMException(`${name} exists.`, 'ConstraintError');
    this.database.stores.set(name, { name, keyPath, rows: [] });
  }

  transaction(names, mode = 'readonly') {
    return new Transaction(this.database, [].concat(names), mode);
  }

  close() {}
}

/**
 * @returns {{indexedDB: object, IDBKeyRange: typeof KeyRange}} a fresh, empty IndexedDB.
 *   `indexedDB.failWrites = (storeName) => boolean` makes writes to a store fail, as when
 *   the disk is full; `indexedDB.rows(dbName, storeName)` gives clones of the stored rows.
 */
export function createIndexedDB() {
  const databases = new Map();
  const factory = {
    failWrites: null,
    open(name, version) {
      const req = { result: undefined, error: null, onupgradeneeded: null, onsuccess: null, onerror: null, onblocked: null };
      setImmediate(() => {
        let database = databases.get(name);
        const wanted = version ?? database?.version ?? 1;
        if (database && wanted < database.version) {
          req.error = new DOMException('The stored database is newer.', 'VersionError');
          req.onerror?.();
          return;
        }
        if (!database) {
          database = { name, version: 0, stores: new Map(), factory };
          databases.set(name, database);
        }
        const connection = new Connection(database);
        req.result = connection;
        if (wanted > database.version) {
          const oldVersion = database.version;
          database.version = wanted;
          connection.upgrading = true;
          req.onupgradeneeded?.({ oldVersion, newVersion: wanted });
          connection.upgrading = false;
        }
        req.onsuccess?.();
      });
      return req;
    },
    /** Clones of the rows of a store, in key order; an empty list when the store is not there. */
    rows(name, storeName) {
      return (databases.get(name)?.stores.get(storeName)?.rows ?? []).map((row) => structuredClone(row.value));
    },
    storeNames(name) {
      return [...(databases.get(name)?.stores.keys() ?? [])].sort();
    },
    versionOf(name) {
      return databases.get(name)?.version ?? 0;
    },
  };
  return { indexedDB: factory, IDBKeyRange: KeyRange };
}
