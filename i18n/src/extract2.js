// Trích TOÀN BỘ i18n id + defaultMessage (public + server) của OpenSearch Dashboards và plugin.
const fs = require('fs'), path = require('path');
const out = {}, roots = process.argv.slice(2);
function readStr(t, i) { // t[i] là dấu nháy; trả về [chuỗi, vị trí sau]
  const q = t[i]; let s = '', j = i + 1;
  while (j < t.length && t[j] !== q) {
    if (t[j] === '\\') { const c = t[j + 1];
      if (c === 'n') s += '\n'; else if (c === 't') s += '\t'; else if (c === 'u') { s += String.fromCharCode(parseInt(t.substr(j + 2, 4), 16)); j += 4; }
      else if (c === 'x') { s += String.fromCharCode(parseInt(t.substr(j + 2, 2), 16)); j += 2; } else s += c;
      j += 2; continue; }
    if (q === '`' && t[j] === '$' && t[j + 1] === '{') return [null, j];
    s += t[j++]; }
  return [s, j + 1];
}
const DM = /defaultMessage\s*[:=]\s*\{?\s*(["'`])/g;
const IDB = /(?:translate\(\s*|\bid\s*[:=]\s*\{?\s*|\btoken\s*:\s*)(["'])([A-Za-z][\w.\-]*[\w])\1/g;
function scan(f) {
  const t = fs.readFileSync(f, 'utf8'); if (!t.includes('defaultMessage')) return;
  let m; DM.lastIndex = 0;
  while ((m = DM.exec(t))) {
    const qi = m.index + m[0].length - 1, [msg] = readStr(t, qi); if (msg == null) continue;
    const back = t.slice(Math.max(0, m.index - 1500), m.index); let id = null, mm; IDB.lastIndex = 0;
    while ((mm = IDB.exec(back))) id = mm[2];
    const fwd = t.slice(qi, qi + 400).match(/\bid\s*:\s*(["'])([A-Za-z][\w.\-]*[\w])\1/);
    // ưu tiên id đứng ngay trong cùng object
    const lastBrace = back.lastIndexOf('{'); const localBack = back.slice(lastBrace); const lb = localBack.match(/(?:translate\(\s*|\bid\s*[:=]\s*\{?\s*)(["'])([A-Za-z][\w.\-]*[\w])\1/);
    const nearT = back.slice(-300).match(/translate\(\s*(["'])([A-Za-z][\w.\-]*[\w])\1\s*,\s*\{[^]*$/);
    id = (lb && lb[2]) || (nearT && nearT[2]) || (fwd && fwd[2]) || id;
    if (id && !(id in out)) out[id] = msg;
  }
}
function walk(d) { let es; try { es = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
  for (const e of es) { const p = path.join(d, e.name);
    if (e.isDirectory()) { if (e.name !== 'node_modules' && e.name !== 'test' && e.name !== '__tests__') walk(p); }
    else if (/\.js$/.test(e.name) && !/\.(test|stories)\.js$/.test(e.name)) { try { scan(p); } catch (x) {} } } }
roots.forEach(walk);
process.stdout.write(JSON.stringify(out));
