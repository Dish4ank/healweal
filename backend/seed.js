// Load the HealWeal sample data (3 fictional hospitals, 9 doctors, 2 sample patients).
// Usage: npm run seed            -> only if the database is empty
//        npm run seed -- --force -> add/overwrite the sample documents anyway
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });
const db = require('./store');

(async () => {
  const name = await db.init();
  const has = ['hosp', 'docs', 'patients'].some(c => db.all(c).length);
  if (has && !process.argv.includes('--force')) {
    console.log(`The database (${name}) already has data. Nothing changed. Use "npm run seed -- --force" to add the samples anyway.`);
  } else {
    const items = require('./seed-data.json');
    for (const { path: p, data } of items) { const [c, id] = p.split('/'); await db.put(c, id, data); }
    console.log(`Loaded ${items.length} sample documents into ${name}.`);
  }
  await db.close();
})().catch(e => { console.error(e.message); process.exit(1); });
