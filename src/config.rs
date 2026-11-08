use std::{env, io, net::SocketAddr};

pub struct AuthConfig {
    pub issuer: String,
    pub client_id: String,
}

pub fn auth_config() -> io::Result<Option<AuthConfig>> {
    parse_auth(
        &optional_env("COGNITO_ISSUER")?,
        &optional_env("COGNITO_APP_CLIENT_ID")?,
    )
}

pub fn optional_env(name: &str) -> io::Result<String> {
    match env::var(name) {
        Ok(value) => Ok(value),
        Err(env::VarError::NotPresent) => Ok(String::new()),
        Err(env::VarError::NotUnicode(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} must be valid Unicode"),
        )),
    }
}

fn parse_auth(issuer: &str, client_id: &str) -> io::Result<Option<AuthConfig>> {
    if issuer.is_empty() && client_id.is_empty() {
        return Ok(None);
    }
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "COGNITO_ISSUER must be a Cognito HTTPS pool issuer and COGNITO_APP_CLIENT_ID must be set",
        )
    };
    let url = reqwest::Url::parse(issuer).map_err(|_| invalid())?;
    let region = url
        .host_str()
        .and_then(|host| host.strip_prefix("cognito-idp."))
        .and_then(|host| host.strip_suffix(".amazonaws.com"))
        .ok_or_else(invalid)?;
    let pool = url.path().trim_start_matches('/').trim_end_matches('/');
    let valid_pool = pool
        .strip_prefix(&format!("{region}_"))
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_alphanumeric()));
    if url.scheme() != "https"
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || region.is_empty()
        || !region
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        || !valid_pool
        || client_id.len() > 128
        || client_id.is_empty()
        || !client_id.bytes().all(|c| c.is_ascii_alphanumeric())
        || issuer.trim() != issuer
    {
        return Err(invalid());
    }
    Ok(Some(AuthConfig {
        issuer: issuer.trim_end_matches('/').to_owned(),
        client_id: client_id.to_owned(),
    }))
}

pub fn userinfo_url(origin: &str, issuer: &str) -> io::Result<String> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "COGNITO_LOGIN_URL must be the trusted Cognito HTTPS login origin");
    let url = reqwest::Url::parse(origin).map_err(|_| invalid())?;
    let issuer = reqwest::Url::parse(issuer).map_err(|_| invalid())?;
    let region = issuer.host_str().and_then(|host| host.strip_prefix("cognito-idp."))
        .and_then(|host| host.strip_suffix(".amazonaws.com")).ok_or_else(invalid)?;
    let suffix = format!(".auth.{region}.amazoncognito.com");
    let prefix = url.host_str().and_then(|host| host.strip_suffix(&suffix)).ok_or_else(invalid)?;
    if url.scheme() != "https" || url.port().is_some() || !url.username().is_empty()
        || url.password().is_some() || url.query().is_some() || url.fragment().is_some()
        || url.path() != "/" || prefix.is_empty() || prefix.contains('.')
    { return Err(invalid()); }
    Ok(url.join("oauth2/userInfo").map_err(|_| invalid())?.to_string())
}

pub fn bind_address() -> io::Result<SocketAddr> {
    let value = match env::var("GATEWAY_BIND_ADDR") {
        Ok(value) => value,
        Err(env::VarError::NotPresent) => "127.0.0.1:8080".to_owned(),
        Err(env::VarError::NotUnicode(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "GATEWAY_BIND_ADDR must be valid Unicode",
            ));
        }
    };
    parse_address(&value)
}

fn parse_address(value: &str) -> io::Result<SocketAddr> {
    value.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "GATEWAY_BIND_ADDR must be an IP address and port, such as 127.0.0.1:8080",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ipv4_and_ipv6_socket_addresses() {
        assert_eq!(parse_address("127.0.0.1:8080").unwrap().port(), 8080);
        let ipv6 = parse_address("[::1]:9090").unwrap();
        assert!(ipv6.is_ipv6());
        assert_eq!(ipv6.port(), 9090);
    }

    #[test]
    fn rejects_invalid_addresses() {
        for value in [
            "",
            "localhost",
            "localhost:8080",
            "127.0.0.1:65536",
            "127.0.0.1:no",
        ] {
            assert_eq!(
                parse_address(value).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "accepted invalid address: {value}",
            );
        }
    }

    #[test]
    fn authentication_requires_a_complete_cognito_configuration() {
        let issuer = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_test";
        assert!(parse_auth("", "").unwrap().is_none());
        assert_eq!(
            parse_auth(issuer, "client123").unwrap().unwrap().issuer,
            issuer
        );
        for (issuer, client) in [
            (issuer, ""),
            ("", "client123"),
            ("http://localhost/pool", "client123"),
            ("https://example.invalid/pool", "client123"),
            (issuer, " client"),
            (
                "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_test?x=1",
                "client123",
            ),
            (
                "https://cognito-idp.us-east-1.amazonaws.com/other_test",
                "client123",
            ),
        ] {
            assert!(parse_auth(issuer, client).is_err());
        }
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;
    #[test]
    fn accepts_only_trusted_cognito_profile_origins_in_the_pool_region() {
        let issuer = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_test";
        assert_eq!(userinfo_url("https://project.auth.us-east-1.amazoncognito.com", issuer).unwrap(),
            "https://project.auth.us-east-1.amazoncognito.com/oauth2/userInfo");
        for origin in ["http://project.auth.us-east-1.amazoncognito.com", "https://example.invalid",
            "https://project.auth.eu-west-1.amazoncognito.com", "https://project.auth.us-east-1.amazoncognito.com/other",
            "https://project.auth.us-east-1.amazoncognito.com?redirect=other", "https://user@project.auth.us-east-1.amazoncognito.com"] {
            assert!(userinfo_url(origin, issuer).is_err());
        }
    }
}
