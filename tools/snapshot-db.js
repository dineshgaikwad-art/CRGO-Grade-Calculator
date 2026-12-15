// Usage: node snapshot-db.js <source.db> <target.db>
// Makes a consistent copy of the SQLite DB (includes WAL changes; safe while the server runs).
const { DatabaseSync } = require('node:sqlite');
const [src, dst] = process.argv.slice(2);
if (!src || !dst) { console.error('usage: node snapshot-db.js <source.db> <target.db>'); process.exit(1); }
const db = new DatabaseSync(src);
db.exec(`VACUUM INTO '${dst.replace(/'/g, "''")}'`);
db.close();
const out = new DatabaseSync(dst, { readOnly: true });
const users = out.prepare('SELECT COUNT(*) c FROM users').get().c;
const calcs = out.prepare('SELECT COUNT(*) c FROM calculations').get().c;
out.close();
console.log(`    DB snapshot: ${users} users, ${calcs} calculations`);
