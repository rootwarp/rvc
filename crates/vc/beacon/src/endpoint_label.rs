//! Metric and log labels for beacon node endpoints.

use url::Url;

/// `scheme://host:port` with userinfo, path and query stripped — dashboards key on
/// host, not credentials or request path (issue 8.3 label hygiene).
///
/// Nodes behind one host have their own label when their URLs have a name:
/// `http://proxy:5052/bn-a#geth` gives `http://proxy:5052#geth`. No part or hash of
/// the path is in the label, because a path can hold a token. The label ignores a
/// name that [`has_valid_node_name`] rejects.
///
/// ```
/// let label = beacon::endpoint_label("http://proxy:5052/s3cret#geth");
/// assert_eq!(label, "http://proxy:5052#geth");
/// ```
pub fn endpoint_label(endpoint: &str) -> String {
    match Url::parse(endpoint) {
        Ok(mut url) if url.scheme() == "http" || url.scheme() == "https" => {
            let name = match endpoint.split_once('#') {
                Some((_, name)) if is_node_name(name) => format!("#{name}"),
                _ => String::new(),
            };
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_path("");
            url.set_query(None);
            url.set_fragment(None);
            format!("{}{name}", url.as_str().trim_end_matches('/'))
        }
        // Unparseable (or non-http) input must not become a label — userinfo
        // can sit in a raw string that `Url::parse` rejects.
        _ => "unknown".to_string(),
    }
}

/// False if `endpoint` has a `#name` that is not 1 to 32 characters of `A-Z`, `a-z`,
/// `0-9`, `-` and `_`.
pub fn has_valid_node_name(endpoint: &str) -> bool {
    endpoint.split_once('#').is_none_or(|(_, name)| is_node_name(name))
}

fn is_node_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `endpoint` without the node name of [`endpoint_label`] and without a final `/`.
pub fn request_base(endpoint: &str) -> &str {
    endpoint.split('#').next().unwrap_or_default().trim_end_matches('/')
}

#[cfg(test)]
mod tests {
    use super::{endpoint_label, has_valid_node_name};

    #[test]
    fn only_a_short_plain_name_is_a_part_of_the_label() {
        let host = "http://proxy:5052";
        let longest = "a".repeat(32);
        for name in ["geth", "Node_1-b", longest.as_str()] {
            let endpoint = format!("{host}/bn-a#{name}");
            assert_eq!(endpoint_label(&endpoint), format!("{host}#{name}"));
            assert!(has_valid_node_name(&endpoint), "{name}");
        }
        let too_long = "a".repeat(33);
        for name in ["", "token=s3cret", "a,b", "a b", "a%20b", "é", "geth/", too_long.as_str()] {
            let endpoint = format!("{host}/bn-a#{name}");
            assert_eq!(endpoint_label(&endpoint), host);
            assert!(!has_valid_node_name(&endpoint), "{name}");
        }
        assert!(has_valid_node_name(host));
    }
}
