import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { decoyRoutes } from './protocol.mjs';

export const origin = 'https://app.flarefitness.site';
const bundled = new URL('./demo-rules.ndjson', import.meta.url);
let manifest;
try {
  manifest = readFileSync(bundled);
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
  manifest = readFileSync(new URL('../../../backend/src/main/resources/soc/demo-rules.ndjson', import.meta.url));
}
export const catalogHash = createHash('sha256').update(manifest).digest('hex');
const rules = manifest.toString('utf8').trim().split('\n').map(line => JSON.parse(line));
if (rules.length !== 13 || rules.some(rule => !rule.rule_id || !rule.name)) throw Error('CATALOG_INVALID');

const decoys = Object.keys(decoyRoutes);
export const baseline = { id: 'BASE', name: 'Kiểm tra truy cập', budget: 12 };
const fixtures = [
  '', 'Số request và đường dẫn 403/404', 'LOGIN FAILURE cùng IP và fingerprint',
  'Failure và số target, loại RATE_LIMITED', 'Một target, nhiều IP trong fixture',
  'CRS SQLI và đối chứng dấu nháy đơn', 'CRS XSS, điểm và provenance',
  'CRS traversal và evidence không hợp lệ', 'Số đường dẫn và cửa sổ log',
  '403 từ backend với danh tính xác thực', '5xx theo service',
  'Enrichment Logstash và UA đối chứng'
];
const ruleCases = rules.slice(0, 12).map((rule, index) => ({
  id: 'R' + String(index + 1).padStart(2, '0'),
  name: rule.name, rule, fixture: index !== 0, detail: fixtures[index],
  budget: index === 0 ? 96 : 0, accounts: index === 0 ? ['A'] : []
}));
export const cases = [
  ...ruleCases.slice(1),
  ...decoys.map((decoy, index) => ({
    id: 'R13.' + (index + 1), name: 'Guest · ' + decoy, decoy, rule: rules[12], budget: 8
  })),
  ruleCases[0],
  ...decoys.map((decoy, index) => ({
    id: 'V01.' + (index + 1), name: 'Thu hồi phiên A1 · ' + decoy,
    decoy, budget: 72, accounts: ['A', 'B'], workflow: 'one'
  })),
  { id: 'V02', name: 'Thu hồi mọi phiên của A', budget: 72, accounts: ['A', 'B'], workflow: 'all' },
  { id: 'V03', name: 'Khóa và mở tài khoản A', budget: 72, accounts: ['A', 'B'], workflow: 'lock' },
  { id: 'V04-T', name: 'Chặn IP và chờ hết TTL', budget: 96, accounts: ['A', 'B'], workflow: 'ttl' },
  { id: 'V04-R', name: 'Chặn IP rồi gỡ thủ công', budget: 96, accounts: ['A', 'B'], workflow: 'release' }
];

export function selectCases(input) {
  if (input.trim().toLowerCase() === 'all') return cases;
  const selected = new Set();
  for (const term of input.toUpperCase().split(',').map(part => part.trim())) {
    const range = /^(\d{1,2})(?:-(\d{1,2}))?$/.exec(term);
    if (range) {
      const from = Number(range[1]);
      const to = Number(range[2] ?? range[1]);
      if (from < 1 || to < from || to > cases.length) throw Error('SELECTION_INVALID');
      for (let i = from; i <= to; i++) selected.add(cases[i - 1].id);
    } else if (['R13', 'V01'].includes(term)) {
      for (const item of cases.filter(entry => entry.id.startsWith(term + '.'))) selected.add(item.id);
    } else {
      if (!cases.some(item => item.id === term)) throw Error('SELECTION_INVALID');
      selected.add(term);
    }
  }
  return cases.filter(item => selected.has(item.id));
}
