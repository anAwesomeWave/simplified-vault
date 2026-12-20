// Нагрузочное тестирование simple-vault (k6). Запуск: make loadtest.
//
// Трафик идёт по полному пути: k6 --HTTPS--> WAF --> HAProxy --> gateway x3
// --> HAProxy --> auth x2 / secrets x2. k6 работает в сети loadtest, для которой
// в WAF отключён только лимит частоты (остальные правила WAF действуют).
//
// Пользователи создаются и входят один раз в setup(): вход ограничен 5 попытками
// в минуту с IP, а токен живёт 15 минут — дольше теста.
//
// Параметры (через -e): BASE_URL, USERS (число тестовых аккаунтов, по умолчанию 3),
// PROFILE=smoke|load|stress (по умолчанию load).
import http from 'k6/http';
import { check, fail, group, sleep } from 'k6';
import { Counter, Trend } from 'k6/metrics';

const BASE = (__ENV.BASE_URL || 'https://waf:8443').replace(/\/$/, '');
const USERS = Number(__ENV.USERS || 3);
const PASSWORD = 'load-test-password-1234';

const profiles = {
  // Короткая проверка сценария: 2 VU, 30 с.
  smoke: [{ duration: '30s', target: 2 }],
  // Основной профиль: разгон до 20 VU, полка 2 мин, пик 50 VU 1 мин, спад.
  load: [
    { duration: '30s', target: 20 },
    { duration: '2m', target: 20 },
    { duration: '30s', target: 50 },
    { duration: '1m', target: 50 },
    { duration: '30s', target: 0 },
  ],
  // Поиск предела: ступени до 150 VU.
  stress: [
    { duration: '1m', target: 50 },
    { duration: '1m', target: 100 },
    { duration: '1m', target: 150 },
    { duration: '1m', target: 0 },
  ],
};

export const options = {
  scenarios: {
    vault: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: profiles[__ENV.PROFILE || 'load'],
      gracefulRampDown: '20s',
    },
  },
  // Критерии успешности теста (SLO под нагрузкой).
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<500', 'p(99)<1500'],
    'http_req_duration{name:create_secret}': ['p(95)<800'],
    checks: ['rate>0.99'],
  },
  // Без лишних меток с UUID в URL: группируем по имени операции.
  systemTags: ['status', 'method', 'name', 'scenario', 'check', 'error_code'],
};

const secretsCreated = new Counter('vault_secrets_created');
const openLatency = new Trend('vault_open_secret_duration', true);

function json(body) {
  return { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function auth(token, extra = {}) {
  return { headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, ...extra };
}

export function setup() {
  const run = `${Date.now()}`;
  const tokens = [];
  for (let i = 0; i < USERS; i++) {
    const email = `load-${run}-${i}@example.test`;
    const reg = http.post(`${BASE}/auth/register`, JSON.stringify({ email, password: PASSWORD }), {
      headers: { 'Content-Type': 'application/json' }, tags: { name: 'register' },
    });
    if (reg.status !== 201) fail(`registration failed: ${reg.status} ${reg.body}`);
    const login = http.post(`${BASE}/auth/login`, JSON.stringify({ email, password: PASSWORD }), {
      headers: { 'Content-Type': 'application/json' }, tags: { name: 'login' },
    });
    if (login.status !== 200) fail(`login failed: ${login.status} ${login.body}`);
    tokens.push(login.json('access_token'));
  }
  return { tokens };
}

export default function (data) {
  const token = data.tokens[(__VU - 1) % data.tokens.length];

  group('интерфейс', () => {
    const page = http.get(`${BASE}/`, { tags: { name: 'ui_page' } });
    check(page, { 'страница 200': (r) => r.status === 200 });
  });

  group('секреты', () => {
    const list = http.get(`${BASE}/secrets`, auth(token, { tags: { name: 'list_owned' } }));
    check(list, { 'список своих 200': (r) => r.status === 200 });

    const created = http.post(`${BASE}/secrets`, JSON.stringify({
      title: `load ${__VU}-${__ITER}`,
      text: `value-${__VU}-${__ITER}-${Math.random().toString(36).slice(2)}`,
      ttl_seconds: 600,
    }), auth(token, { tags: { name: 'create_secret' } }));
    if (!check(created, { 'секрет создан 201': (r) => r.status === 201 })) return;
    secretsCreated.add(1);
    const id = created.json('id');

    const opened = http.get(`${BASE}/secrets/${id}`, auth(token, { tags: { name: 'open_secret' } }));
    openLatency.add(opened.timings.duration);
    check(opened, { 'секрет прочитан 200': (r) => r.status === 200 && r.json('id') === id });

    const shared = http.get(`${BASE}/secrets/shared`, auth(token, { tags: { name: 'list_shared' } }));
    check(shared, { 'доступные мне 200': (r) => r.status === 200 });

    const history = http.get(`${BASE}/secrets/${id}/requests`, auth(token, { tags: { name: 'history' } }));
    check(history, { 'история 200': (r) => r.status === 200 });

    // Убираем за собой, чтобы тест не раздувал базу.
    const removed = http.del(`${BASE}/secrets/${id}`, null, auth(token, { tags: { name: 'delete_secret' } }));
    check(removed, { 'секрет удалён 204': (r) => r.status === 204 });
  });

  sleep(0.5 + Math.random());
}
