async function (most) {
  let left = 0;
  let size = 0;
  const bytes = (buffer) => {
    const all = new Uint8Array(buffer);
    let words = "";
    for (let at = 0; at < all.length; at += 32768) {
      words += String.fromCharCode(...all.subarray(at, at + 32768));
    }
    return btoa(words);
  };
  const written = async (value, depth) => {
    if (depth > 40) throw new Error("too deep");
    if (value === null || typeof value === "boolean") return value;
    if (typeof value === "string") {
      size += value.length;
      return value;
    }
    if (typeof value === "number") return Number.isFinite(value) ? value : ["n", String(value)];
    if (value === undefined) return ["u"];
    if (typeof value === "bigint") return ["i", String(value)];
    const each = async (items) => {
      const out = [];
      for (const item of items) out.push(await written(item, depth + 1));
      return out;
    };
    if (Array.isArray(value)) return ["a", await each(value)];
    if (value instanceof Date) return ["d", value.getTime()];
    if (value instanceof Map) return ["m", await each([...value].map((pair) => [...pair]))];
    if (value instanceof Set) return ["s", await each(value)];
    if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
      size += value.byteLength;
      const of = value.buffer ? value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength) : value;
      return ["b", value.constructor.name, bytes(of)];
    }
    if (value instanceof Blob) {
      size += value.size;
      if (size > most) throw new Error("too large");
      return ["f", value.type, bytes(await value.arrayBuffer())];
    }
    if (globalThis.CryptoKey && value instanceof CryptoKey) {
      const key = await crypto.subtle.exportKey("jwk", value);
      return ["k", key, await written({ ...value.algorithm }, depth + 1), value.usages];
    }
    if (![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw new Error("no words");
    return ["o", await each(Object.entries(value).map((pair) => [...pair]))];
  };
  const answered = (request) =>
    new Promise((done, failed) => {
      request.onsuccess = () => done(request.result);
      request.onerror = () => failed(request.error);
    });
  const local = {};
  for (let at = 0; at < localStorage.length; at++) {
    local[localStorage.key(at)] = localStorage.getItem(localStorage.key(at));
  }
  const databases = [];
  for (const { name, version } of (await indexedDB.databases?.()) ?? []) {
    const before = size;
    const database = await answered(indexedDB.open(name));
    try {
      const stores = [];
      for (const of of database.objectStoreNames) {
        const store = database.transaction(of).objectStore(of);
        const { keyPath, autoIncrement } = store;
        const indexes = [...store.indexNames].map((name) => {
          const { keyPath, unique, multiEntry } = store.index(name);
          return { name, keyPath, unique, multiEntry };
        });
        const [keys, values] = await Promise.all([answered(store.getAllKeys()), answered(store.getAll())]);
        const rows = [];
        for (let at = 0; at < keys.length; at++) {
          try {
            rows.push([await written(keys[at], 0), await written(values[at], 0)]);
          } catch {
            left++;
          }
          if (size > most) throw new Error("too large");
        }
        stores.push({ name: of, keyPath, autoIncrement, indexes, rows });
      }
      databases.push({ name, version, stores });
    } catch {
      // One larger than what a sign-in is kept in is what the site fetched, and it fetches it again.
      size = before;
      left++;
    } finally {
      database.close();
    }
  }
  return JSON.stringify({ local, databases, left });
}
