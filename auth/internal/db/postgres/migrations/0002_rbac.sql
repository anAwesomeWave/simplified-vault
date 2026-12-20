-- RBAC: роль и блокировка пользователя.
-- Все миграции выполняются при каждом старте, поэтому файл идемпотентен.
-- Существующие пользователи получают роль user.
ALTER TABLE users ADD COLUMN IF NOT EXISTS role text NOT NULL DEFAULT 'user';
ALTER TABLE users ADD COLUMN IF NOT EXISTS disabled boolean NOT NULL DEFAULT false;

-- список ролей должен совпадать с models.Roles() (проверяет тест в db/postgres)
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'users_role_valid' AND conrelid = 'users'::regclass
    ) THEN
        ALTER TABLE users ADD CONSTRAINT users_role_valid
            CHECK (role IN ('admin', 'user', 'reader', 'auditor'));
    END IF;
END
$$;

-- GET /auth/admin/users сортирует по created_at
CREATE INDEX IF NOT EXISTS users_created_at_idx ON users (created_at);
