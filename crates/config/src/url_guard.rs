use domain::{AppError, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

const LOOPBACK_HOSTS: &[&str] = &["localhost", "127.0.0.1", "::1", "[::1]"];

#[must_use]
pub fn is_valid_https_url(raw: &str) -> bool {
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return false;
    };
    parsed.scheme() == "https" && parsed.host_str().is_some_and(|h| !h.is_empty())
}

#[must_use]
pub fn extract_hostname(raw: &str) -> String {
    Url::parse(raw.trim())
        .ok()
        .and_then(|u| u.host_str().map(str::to_lowercase))
        .unwrap_or_default()
}

#[must_use]
pub fn is_allowed_stmik_url(raw: &str, allowed_domains: &[String]) -> bool {
    if !is_valid_https_url(raw) {
        return false;
    }
    let host = extract_hostname(raw);
    allowed_domains.iter().any(|domain| {
        let d = domain.trim().trim_start_matches('.').to_lowercase();
        !d.is_empty() && (host == d || host.ends_with(&format!(".{d}")))
    })
}

#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (ip.segments()[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
        || (ip.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
}

pub fn validate_public_https_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed)
        .map_err(|e| AppError::Config(format!("Invalid public URL '{trimmed}': {e}")))?;

    let host = parsed
        .host_str()
        .map(str::to_lowercase)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| AppError::Config(format!("Public URL '{trimmed}' must include a host.")))?;

    let is_loopback = LOOPBACK_HOSTS.contains(&host.as_str());
    if parsed.scheme() == "http" {
        if !is_loopback {
            return Err(AppError::Config(format!(
                "Public URL '{trimmed}' must use HTTPS for non-loopback hosts."
            )));
        }
        return Ok(trimmed.to_owned());
    }

    if parsed.scheme() != "https" {
        return Err(AppError::Config(format!(
            "Public URL '{trimmed}' must use https:// (or http:// for localhost)."
        )));
    }

    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(AppError::Config(format!(
                "Public URL host '{host}' resolves to a blocked private/internal IP."
            )));
        }
    }

    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_stmik_domain_checks() {
        let domains = vec!["stmik-mi.ac.id".to_owned()];
        assert!(is_allowed_stmik_url(
            "https://lms.stmik-mi.ac.id/dashboard",
            &domains
        ));
        assert!(is_allowed_stmik_url(
            "https://siakadmi.stmik-mi.ac.id",
            &domains
        ));
        assert!(!is_allowed_stmik_url("http://lms.stmik-mi.ac.id", &domains));
        assert!(!is_allowed_stmik_url("https://evil.com", &domains));
    }

    #[test]
    fn public_https_url_validation() {
        assert_eq!(
            validate_public_https_url("https://mcp.example.com/").expect("valid"),
            "https://mcp.example.com"
        );
        assert_eq!(
            validate_public_https_url("http://127.0.0.1:8000").expect("loopback ok"),
            "http://127.0.0.1:8000"
        );
        assert!(validate_public_https_url("http://mcp.example.com").is_err());
        assert!(validate_public_https_url("https://10.0.0.5").is_err());
    }
}
