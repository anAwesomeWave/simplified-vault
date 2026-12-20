// Display helpers for roles and permissions. The gateway enforces access;
// the UI only uses these values to hide actions the user cannot perform.

export const ROLE_LABELS = {
  admin: 'Администратор',
  user: 'Пользователь',
  reader: 'Читатель',
  auditor: 'Аудитор',
};

export const PERMISSION_LABELS = {
  'secrets:create': 'создание секретов',
  'secrets:read': 'чтение по ссылке',
  'secrets:manage': 'управление своими секретами',
  'users:read': 'просмотр пользователей',
  'users:manage': 'управление пользователями',
};

// Tokens issued before RBAC carry no permissions claim: keep the old behaviour.
export const LEGACY_PERMISSIONS = ['secrets:create', 'secrets:read', 'secrets:manage'];

export function roleLabel(role) {
  return ROLE_LABELS[role] || role || '—';
}

// Reads the JWT payload without verifying it: only a display hint.
export function decodeClaims(token) {
  try {
    const payload = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    const claims = JSON.parse(atob(payload.padEnd(Math.ceil(payload.length / 4) * 4, '=')));
    return claims && typeof claims === 'object' ? claims : {};
  } catch {
    return {};
  }
}

export function date(value) {
  return new Date(value).toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' });
}
