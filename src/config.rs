use std::{env, io, net::SocketAddr};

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
        for value in ["", "localhost", "localhost:8080", "127.0.0.1:65536", "127.0.0.1:no"] {
            assert_eq!(
                parse_address(value).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "accepted invalid address: {value}",
            );
        }
    }
}
