use std::{io, path::Path, str::FromStr, time::Duration};

use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};

use crate::config::optional_env;

pub struct UserStoreState(pub Option<UserStore>);

pub struct UserStore {
    pub(crate) pool: PgPool,
}

#[derive(serde::Deserialize)]
pub struct UserProfile {
    pub sub: String,
    pub name: Option<String>,
    pub email: String,
}

impl UserProfile {
    pub fn validate(&self, subject: &str) -> Result<(), ()> {
        if self.sub != subject || self.email.is_empty() || self.email.len() > 320
            || !self.email.contains('@') || self.email.chars().any(char::is_control)
            || self.name.as_ref().is_some_and(|name| name.trim().is_empty()
                || name.len() > 1024 || name.chars().any(char::is_control))
        { return Err(()); }
        Ok(())
    }
}

fn connection_options(url: &str, ca_file: &str) -> io::Result<Option<PgConnectOptions>> {
    if url.is_empty() && ca_file.is_empty() {
        return Ok(None);
    }
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput,
        "Configure GATEWAY_USERS_DATABASE_URL and GATEWAY_USERS_CA_FILE with verified PostgreSQL TLS");
    let parsed = reqwest::Url::parse(url).map_err(|_| invalid())?;
    if !matches!(parsed.scheme(), "postgres" | "postgresql")
        || parsed.host_str().is_none()
        || parsed.username().is_empty()
        || parsed.password().is_none_or(str::is_empty)
        || parsed.path().len() <= 1
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !Path::new(ca_file).is_file()
    {
        return Err(invalid());
    }
    Ok(Some(PgConnectOptions::from_str(url).map_err(|_| invalid())?
        .ssl_mode(PgSslMode::VerifyFull)
        .ssl_root_cert(ca_file)
        .disable_statement_logging()))
}

impl UserStore {
    pub fn from_env() -> io::Result<Option<Self>> {
        Ok(connection_options(
            &optional_env("GATEWAY_USERS_DATABASE_URL")?,
            &optional_env("GATEWAY_USERS_CA_FILE")?,
        )?.map(|options| Self {
            pool: PgPoolOptions::new()
                .max_connections(5)
                .acquire_timeout(Duration::from_secs(3))
                .connect_lazy_with(options),
        }))
    }

    pub async fn record(&self, issuer: &str, subject: &str, profile: &UserProfile) -> Result<(), ()> {
        profile.validate(subject)?;
        let query = sqlx::query(
            "INSERT INTO gateway.application_users (cognito_issuer, cognito_subject, name, email) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (cognito_issuer, cognito_subject) DO UPDATE SET name = EXCLUDED.name, email = EXCLUDED.email, \
             last_seen_at = GREATEST(gateway.application_users.last_seen_at, CURRENT_TIMESTAMP)")
            .bind(issuer)
            .bind(subject)
            .bind(&profile.name)
            .bind(&profile.email)
            .execute(&self.pool);
        match tokio::time::timeout(Duration::from_secs(3), query).await {
            Ok(Ok(_)) => Ok(()),
            _ => {
                log::error!("Application user persistence unavailable");
                Err(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_optional_but_partial_or_unsafe_configuration_fails() {
        assert!(connection_options("", "").unwrap().is_none());
        for (url, ca) in [
            ("postgresql://user:password@localhost/users", ""),
            ("", "/missing.crt"),
            ("http://user:password@localhost/users", "/etc/ssl/certs/ca-certificates.crt"),
            ("postgresql://user:password@localhost/users?sslmode=disable", "/etc/ssl/certs/ca-certificates.crt"),
            ("postgresql://localhost/users", "/etc/ssl/certs/ca-certificates.crt"),
        ] {
            assert!(connection_options(url, ca).is_err());
        }
    }
}

#[cfg(test)]
mod database_tests {
    use super::*;

    #[actix_web::test]
    #[ignore = "requires disposable PostgreSQL with TLS and scoped gateway_app role"]
    async fn postgres_registry_is_idempotent_scoped_and_requires_valid_tls() {
        let url = std::env::var("GATEWAY_USERS_TEST_URL").unwrap();
        let ca = std::env::var("GATEWAY_USERS_TEST_CA").unwrap();
        let options = connection_options(&url, &ca).unwrap().unwrap();
        let pool = PgPoolOptions::new().max_connections(5)
            .acquire_timeout(Duration::from_secs(3)).connect_with(options).await.unwrap();
        let store = UserStore { pool: pool.clone() };
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let store = UserStore { pool: pool.clone() };
            tasks.push(tokio::spawn(async move { store.record("verified-issuer", "verified-user", &UserProfile { sub: "verified-user".into(), name: Some("Test User".into()), email: "test@example.invalid".into() }).await }));
        }
        for task in tasks { task.await.unwrap().unwrap(); }
        store.record("second-verified-issuer", "verified-user", &UserProfile { sub: "verified-user".into(), name: Some("Test User".into()), email: "test@example.invalid".into() }).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM gateway.application_users WHERE cognito_issuer = 'verified-issuer' AND cognito_subject = 'verified-user'")
            .fetch_one(&pool).await.unwrap();
        assert_eq!(count, 1);
        let profile: (Option<String>, Option<String>) = sqlx::query_as("SELECT name, email FROM gateway.application_users WHERE cognito_issuer = 'verified-issuer' AND cognito_subject = 'verified-user'")
            .fetch_one(&pool).await.unwrap();
        assert_eq!(profile, (Some("Test User".into()), Some("test@example.invalid".into())));
        store.record("verified-issuer", "verified-user", &UserProfile { sub: "verified-user".into(), name: Some("Updated User".into()), email: "updated@example.invalid".into() }).await.unwrap();
        let name: Option<String> = sqlx::query_scalar("SELECT name FROM gateway.application_users WHERE cognito_issuer = 'verified-issuer' AND cognito_subject = 'verified-user'").fetch_one(&pool).await.unwrap();
        assert_eq!(name.as_deref(), Some("Updated User"));
        assert!(sqlx::query("DELETE FROM gateway.application_users").execute(&pool).await.is_err());
        assert!(sqlx::query("UPDATE gateway.application_users SET cognito_subject = 'forged'").execute(&pool).await.is_err());
        assert!(sqlx::query("CREATE TABLE gateway.unexpected (id int)").execute(&pool).await.is_err());
        let valid: bool = sqlx::query_scalar("SELECT bool_and(last_seen_at >= created_at) FROM gateway.application_users")
            .fetch_one(&pool).await.unwrap();
        assert!(valid);
        let bad = PgConnectOptions::from_str(&url).unwrap()
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert("/etc/ssl/certs/ca-certificates.crt");
        assert!(PgPoolOptions::new().acquire_timeout(Duration::from_secs(3))
            .connect_with(bad).await.is_err());
        let mismatch = PgConnectOptions::from_str(&url).unwrap()
            .host(&std::env::var("GATEWAY_USERS_TEST_BAD_HOST").unwrap())
            .ssl_mode(PgSslMode::VerifyFull).ssl_root_cert(&ca);
        assert!(PgPoolOptions::new().acquire_timeout(Duration::from_secs(3))
            .connect_with(mismatch).await.is_err());
        pool.close().await;
    }
}
