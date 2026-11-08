ALTER TABLE gateway.application_users
    ADD COLUMN IF NOT EXISTS name text CHECK (name IS NULL OR length(name) BETWEEN 1 AND 1024),
    ADD COLUMN IF NOT EXISTS email text CHECK (email IS NULL OR length(email) BETWEEN 1 AND 320);
