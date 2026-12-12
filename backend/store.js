// HealWeal data store: documents grouped in collections, kept in memory and saved
// to PostgreSQL (when DATABASE_URL is set) or to a local JSON file (for testing).
// Run ONE server instance: the in-memory copy is the source of truth while running.

const fs = require('fs');
const path = require('path');

const mem = new Map(); // col -> Map(id -> data)
let rev = Date.now();  // changes on every write; clients poll with it
let driver = null;

const col = c => { if (!mem.has(c)) mem.set(c, new Map()); return mem.get(c); };

const fileDriver = file => {
  let timer = null, writing = Promise.resolve();
  const flush = () => {
    const out = {};
    for (const [c, m] of mem) out[c] = Object.fromEntries(m);
    const tmp = file + '.tmp';
    writing = writing.then(() => fs.promises.writeFile(tmp, JSON.stringify(out)))
      .then(() => fs.promises.rename(tmp, file))
      .catch(e => console.error('Saving data file failed:', e.message));
  };
  return {
    name: 'file ' + file,
    async load() {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      if (!fs.existsSync(file)) return;
      const j = JSON.parse(fs.readFileSync(file, 'utf8'));
      for (const [c, docs] of Object.entries(j)) for (const [id, d] of Object.entries(docs)) col(c).set(id, d);
    },
    async put() { clearTimeout(timer); timer = setTimeout(flush, 150); },
    async del() { clearTimeout(timer); timer = setTimeout(flush, 150); },
    async close() { clearTimeout(timer); flush(); await writing; },
  };
};

const pgDriver = url => {
  const { Pool } = require('pg');
  const ssl = /localhost|127\.0\.0\.1/.test(url) || /sslmode=disable/.test(url) ? false : { rejectUnauthorized: false };
  const pool = new Pool({ connectionString: url, ssl, max: 5 });
  return {
    name: 'PostgreSQL',
    async load() {
      await pool.query(`CREATE TABLE IF NOT EXISTS healweal_docs (
        col text NOT NULL, id text NOT NULL, data jsonb NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (col, id))`);
      const r = await pool.query('SELECT col, id, data FROM healweal_docs');
      for (const row of r.rows) col(row.col).set(row.id, row.data);
    },
    put: (c, id, d) => pool.query(
      `INSERT INTO healweal_docs (col, id, data, updated_at) VALUES ($1, $2, $3, now())
       ON CONFLICT (col, id) DO UPDATE SET data = EXCLUDED.data, updated_at = now()`, [c, id, d]),
    del: (c, id) => pool.query('DELETE FROM healweal_docs WHERE col = $1 AND id = $2', [c, id]),
    close: () => pool.end(),
  };
};

module.exports = {
  async init(opts = {}) {
    driver = process.env.DATABASE_URL ? pgDriver(process.env.DATABASE_URL)
      : fileDriver(opts.file || path.join(__dirname, 'data', 'healweal.json'));
    await driver.load();
    rev = Date.now();
    return driver.name;
  },
  rev: () => rev,
  get: (c, id) => col(c).get(id),
  all: c => [...col(c)].map(([id, data]) => ({ id, data })),
  count: () => [...mem.values()].reduce((s, m) => s + m.size, 0),
  async put(c, id, data) {
    await driver.put(c, id, data);
    col(c).set(id, data);
    rev++;
  },
  async del(c, id) {
    if (!col(c).has(id)) return;
    await driver.del(c, id);
    col(c).delete(id);
    rev++;
  },
  close: () => driver && driver.close(),
};
