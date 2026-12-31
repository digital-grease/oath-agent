async function (kept) {
  const { local, databases } = JSON.parse(kept);
  const bytes = (words) => Uint8Array.from(atob(words), (sign) => sign.charCodeAt(0));
  const read = async (value) => {
    if (!Array.isArray(value)) return value;
    const [kind, held, more, last] = value;
    const each = async (items) => {
      const out = [];
      for (const item of items) out.push(await read(item));
      return out;
    };
    switch (kind) {
      case "n":
        return Number(held);
      case "u":
        return undefined;
      case "i":
        return BigInt(held);
      case "a":
        return each(held);
      case "d":
        return new Date(held);
      case "m":
        return new Map(await each(held));
      case "s":
        return new Set(await each(held));
      case "b": {
        const all = bytes(more);
        if (held === "ArrayBuffer") return all.buffer;
        const View = globalThis[held];
        return new View(all.buffer, 0, all.byteLength / (View.BYTES_PER_ELEMENT ?? 1));
      }
      case "f":
        return new Blob([bytes(more)], { type: held });
      case "k":
        return crypto.subtle.importKey("jwk", held, await read(more), true, last);
      case "o":
        return Object.fromEntries(await each(held));
    }
    throw new Error("another build's");
  };
  for (const [name, value] of Object.entries(local)) localStorage.setItem(name, value);
  for (const { name, version, stores } of databases) {
    const database = await new Promise((done, failed) => {
      const opening = indexedDB.open(name, version);
      opening.onupgradeneeded = () => {
        for (const { name, keyPath, autoIncrement, indexes } of stores) {
          const store = opening.result.createObjectStore(name, { keyPath, autoIncrement });
          for (const { name, keyPath, unique, multiEntry } of indexes) {
            store.createIndex(name, keyPath, { unique, multiEntry });
          }
        }
      };
      opening.onsuccess = () => done(opening.result);
      opening.onerror = () => failed(opening.error);
    });
    for (const { name, keyPath, rows } of stores) {
      const ready = [];
      for (const [key, value] of rows) ready.push([await read(key), await read(value)]);
      if (!ready.length) continue;
      await new Promise((done, failed) => {
        const writing = database.transaction(name, "readwrite");
        const store = writing.objectStore(name);
        for (const [key, value] of ready) keyPath === null ? store.put(value, key) : store.put(value);
        writing.oncomplete = () => done();
        writing.onerror = writing.onabort = () => failed(writing.error);
      });
    }
    database.close();
  }
  return true;
}
