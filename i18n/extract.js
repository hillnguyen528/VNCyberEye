// Trích i18n id + defaultMessage từ các bundle JS của OpenSearch Dashboards
const fs = require('fs'), path = require('path');
const roots = process.argv.slice(2), out = {};
function walk(d) { let es; try { es = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
  for (const e of es) { const p = path.join(d, e.name);
    if (e.isDirectory()) { if (e.name !== 'node_modules') walk(p); }
    else if (/\.js$/.test(e.name) && /target\/public|target\\public/.test(p)) scan(p); } }
const re = /["']([A-Za-z][\w-]*(?:\.[\w-]+){2,})["']\s*,\s*\{\s*(?:values:\s*\{[^}]*\}\s*,\s*)?defaultMessage\s*:\s*(["'`])((?:\\.|(?!\2).)*)\2|id\s*:\s*["']([A-Za-z][\w-]*(?:\.[\w-]+){2,})["']\s*,\s*(?:values:\s*\{[^}]*\}\s*,\s*)?defaultMessage\s*:\s*(["'`])((?:\\.|(?!\5).)*)\5/g;
function unesc(s) { try { return JSON.parse('"' + s.replace(/\\'/g, "'").replace(/\\`/g, '`').replace(/"/g, '\\"').replace(/\\\\"/g, '\\"') + '"'); } catch (e) { return s; } }
function scan(f) { const t = fs.readFileSync(f, 'utf8'); let m; re.lastIndex = 0;
  while ((m = re.exec(t))) { const id = m[1] || m[4], msg = m[3] !== undefined ? m[3] : m[6]; if (id && msg && !out[id]) out[id] = unesc(msg); } }
roots.forEach(walk);
process.stdout.write(JSON.stringify(out));
