//! Parser SNI onering — port dari oneringHosts() di singbox-ws-client.go.

/// Parse format "onering:realhost:bughost" (atau "dsni:realhost:bughost").
/// Return (real_host, bug_host) kalau valid.
pub fn parse_onering(server_name: &str) -> Option<(String, String)> {
    let sn = server_name.trim();
    let lower = sn.to_lowercase();
    if !(lower.starts_with("onering:") || lower.starts_with("dsni:")) {
        return None;
    }
    let parts: Vec<&str> = sn.splitn(3, ':').collect();
    if parts.len() < 3 {
        return None;
    }
    let real = parts[1].trim();
    let bug = parts[2].trim();
    if real.is_empty() || bug.is_empty() {
        return None;
    }
    Some((real.to_string(), bug.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_onering() {
        let (r, b) = parse_onering("onering:real.example.com:bug.example.com").unwrap();
        assert_eq!(r, "real.example.com");
        assert_eq!(b, "bug.example.com");
    }

    #[test]
    fn parses_dsni_case_insensitive() {
        let (r, b) = parse_onering("DsNi:real.example.com:bug.example.com").unwrap();
        assert_eq!(r, "real.example.com");
        assert_eq!(b, "bug.example.com");
    }

    #[test]
    fn rejects_plain_host() {
        assert!(parse_onering("example.com").is_none());
    }

    #[test]
    fn rejects_missing_parts() {
        assert!(parse_onering("onering:onlyreal").is_none());
        assert!(parse_onering("onering::bug.com").is_none());
        assert!(parse_onering("onering:real.com:").is_none());
    }
}
