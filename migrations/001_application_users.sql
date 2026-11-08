CREATE SCHEMA IF NOT EXISTS gateway;

CREATE TABLE IF NOT EXISTS gateway.application_users (
    cognito_issuer text NOT NULL CHECK (length(cognito_issuer) BETWEEN 1 AND 512),
    cognito_subject text NOT NULL CHECK (length(cognito_subject) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (cognito_issuer, cognito_subject)
);
