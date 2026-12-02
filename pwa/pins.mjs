// Verify outside the readwrite transaction, then compare the exact stored bytes.
export async function openPins() {
  if (!globalThis.indexedDB) return null;
  return new Promise(resolve => {
    const request = indexedDB.open('introducer-membership', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('pins');
    request.onerror = request.onblocked = () => resolve(null);
    request.onsuccess = () => resolve(request.result);
  });
}
export function readPin(db, key) {
  if (!db) return Promise.resolve(null);
  return new Promise((resolve, reject) => {
    const request = db.transaction('pins').objectStore('pins').get(key);
    request.onsuccess = () => resolve(request.result ?? null);
    request.onerror = () => reject(request.error);
  });
}
export function savePin(db, key, previous, value) {
  if (!db) return Promise.resolve('unavailable');
  return new Promise(resolve => {
    let tx;
    try {
      tx = db.transaction('pins', 'readwrite', { durability: 'strict' });
    } catch {
      resolve('unavailable');
      return;
    }
    if (tx.durability !== 'strict') {
      tx.abort();
      resolve('unavailable');
      return;
    }
    const store = tx.objectStore('pins');
    const request = store.get(key);
    let result = 'saved';
    request.onsuccess = () => {
      if ((request.result ?? null) !== previous) result = 'retry';
      else if (value !== previous) store.put(value, key);
    };
    tx.oncomplete = () => resolve(result);
    tx.onabort = () => resolve('unavailable');
  });
}
