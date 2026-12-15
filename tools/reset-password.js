// Reset a user's password (e.g. a forgotten admin password).
// Run from the app folder (the one that contains data\kryfs.db):
//     node tools\reset-password.js <email>              -> sets a random temporary password and prints it
//     node tools\reset-password.js <email> <newPassword>
// Works in any install of the app. Uses the same hashing as server.js.
const crypto = require('crypto');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const [email, given] = process.argv.slice(2);
if (!email) {
  console.error('usage: node tools\\reset-password.js <email> [newPassword]');
  process.exit(1);
}
if (given !== undefined && given.length < 6) {
  console.error('Password must be at least 6 characters.');
  process.exit(1);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

// Temporary password: 12 chars, no look-alike characters (0/O, 1/l/I)
function tempPassword() {
  const chars = 'ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
  const bytes = crypto.randomBytes(12);
  let s = '';
  for (const b of bytes) s += chars[b % chars.length];
  return s;
}

const dbPath = path.join(process.cwd(), 'data', 'kryfs.db');
const db = new DatabaseSync(dbPath);
const user = db.prepare('SELECT id, name, email, role, is_active FROM users WHERE LOWER(email) = ?')
  .get(String(email).trim().toLowerCase());
if (!user) {
  console.error(`No user with email ${email} in ${dbPath}`);
  console.error('Users: ' + db.prepare('SELECT email FROM users ORDER BY id').all().map(r => r.email).join(', '));
  process.exit(1);
}

const password = given || tempPassword();
db.prepare('UPDATE users SET password_hash = ?, is_active = 1 WHERE id = ?').run(hashPassword(password), user.id);
db.close();

console.log(`Password reset for ${user.name} <${user.email}> (${user.role})`);
console.log(`Database: ${dbPath}`);
if (!given) console.log(`Temporary password: ${password}`);
console.log('Log in, then change it in Users -> Edit.');
