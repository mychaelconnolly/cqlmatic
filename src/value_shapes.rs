//! Structural hints for sampled field values: one tag per nonempty value, never the value.
//!
//! Tags describe the written form of a value (an address with or without a port, a qualified
//! account, a path), not its meaning. A field's hints are a sorted set of at most
//! [`MAX_VALUE_SHAPES`] tags; any union keeps the lexically first tags, so the same set survives
//! every order, partition or replay of the same values.
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};

/// The most hints one field keeps.
pub const MAX_VALUE_SHAPES: usize = 8;

/// Every tag, in bytewise ascending order.
pub const VALUE_SHAPES: [&str; 21] = [
    "array",
    "bare_ip",
    "boolean",
    "cidr",
    "decimal",
    "domain_user",
    "email",
    "epoch_ms",
    "epoch_s",
    "hex_hash",
    "hostname",
    "integer",
    "ip_with_port",
    "iso8601",
    "mac_address",
    "object",
    "posix_path",
    "text",
    "url",
    "uuid",
    "windows_path",
];

const EPOCH_SECONDS: std::ops::RangeInclusive<u64> = 1_000_000_000..=4_102_444_799;
const EPOCH_MILLISECONDS: std::ops::RangeInclusive<u64> = 1_000_000_000_000..=4_102_444_799_999;
/// Final labels that make a dotted name read as a file rather than a host.
pub(crate) const FILE_SUFFIXES: [&str; 21] = [
    "exe", "dll", "sys", "bat", "cmd", "ps1", "sh", "py", "js", "json", "xml", "yaml", "yml",
    "log", "txt", "csv", "zip", "msi", "dmg", "bin", "so",
];
/// Final labels that mark a host. User names (`rosa.ruiz`) and event names (`user.signin`) have
/// the same written form, so any other dotted name is text.
const HOST_ENDINGS: [&str; 10] = [
    "com", "net", "org", "edu", "gov", "mil", "arpa", "local", "lan", "example",
];
/// Final labels that mark a host only after two more labels, because names of people and events
/// can end in them too. Country codes that are common words, such as `in`, are left out.
const LONG_HOST_ENDINGS: [&str; 39] = [
    "internal", "corp", "intranet", "io", "co", "au", "br", "ca", "ch", "cn", "cz", "de", "dk",
    "es", "eu", "fi", "fr", "gr", "hu", "ie", "il", "jp", "kr", "mx", "nl", "nz", "pl", "pt", "ro",
    "ru", "se", "sg", "tr", "tw", "ua", "uk", "za", "ai", "cloud",
];

/// The tag of one value, or `None` for null and empty values.
pub fn classify(value: &Value) -> Option<&'static str> {
    match value {
        Value::Null => None,
        Value::Bool(_) => Some("boolean"),
        Value::Array(items) => (!items.is_empty()).then_some("array"),
        Value::Object(members) => (!members.is_empty()).then_some("object"),
        Value::Number(number) => Some(if let Some(n) = number.as_u64() {
            integer(n)
        } else if number.is_i64() {
            "integer"
        } else {
            "decimal"
        }),
        Value::String(text) => {
            let text = text.trim();
            (!text.is_empty()).then(|| classify_text(text))
        }
    }
}

/// The tag that releases through 0.1.20 gave: they took every dotted name for a host.
pub(crate) fn classify_through_0_1_20(value: &Value) -> Option<&'static str> {
    match (classify(value), value) {
        (Some("text"), Value::String(text)) if dns_name(text.trim(), true) => Some("hostname"),
        (tag, _) => tag,
    }
}

/// Whether `shapes` is a sorted, duplicate-free list of at most eight known tags.
pub fn valid(shapes: &[String]) -> bool {
    shapes.len() <= MAX_VALUE_SHAPES
        && shapes.iter().all(|tag| index(tag).is_some())
        && shapes.windows(2).all(|pair| pair[0] < pair[1])
}

/// Add one known tag, keeping the lexically first eight.
pub fn insert(shapes: &mut Vec<String>, tag: &str) {
    debug_assert!(index(tag).is_some(), "only known tags are inserted");
    let Err(position) = shapes.binary_search_by(|known| known.as_str().cmp(tag)) else {
        return;
    };
    if position < MAX_VALUE_SHAPES {
        shapes.insert(position, tag.to_string());
        shapes.truncate(MAX_VALUE_SHAPES);
    }
}

/// Add every tag of a valid list.
pub fn union(shapes: &mut Vec<String>, other: &[String]) {
    for tag in other {
        insert(shapes, tag);
    }
}

/// Membership of a valid list in the full vocabulary, one bit per tag.
pub fn mask(shapes: &[String]) -> u32 {
    shapes
        .iter()
        .filter_map(|tag| index(tag))
        .fold(0, |mask, bit| mask | (1 << bit))
}

fn index(tag: &str) -> Option<usize> {
    VALUE_SHAPES.binary_search(&tag).ok()
}

#[cfg(test)]
pub(crate) fn schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array",
        "items": {"type": "string", "enum": VALUE_SHAPES},
        "maxItems": MAX_VALUE_SHAPES,
        "uniqueItems": true
    })
}

fn integer(n: u64) -> &'static str {
    if EPOCH_SECONDS.contains(&n) {
        "epoch_s"
    } else if EPOCH_MILLISECONDS.contains(&n) {
        "epoch_ms"
    } else {
        "integer"
    }
}

fn classify_text(text: &str) -> &'static str {
    if text.eq_ignore_ascii_case("true") || text.eq_ignore_ascii_case("false") {
        "boolean"
    } else if crate::environment::parse_time(text).is_ok() {
        "iso8601"
    } else if url(text) {
        "url"
    } else if cidr(text) {
        "cidr"
    } else if !text.contains('%') && text.parse::<SocketAddr>().is_ok() {
        "ip_with_port"
    } else if !text.contains('%') && text.parse::<IpAddr>().is_ok() {
        "bare_ip"
    } else if windows_path(text) {
        "windows_path"
    } else if ["/", "./", "../", "~/"]
        .iter()
        .any(|prefix| text.starts_with(prefix))
    {
        "posix_path"
    } else if domain_user(text) {
        "domain_user"
    } else if uuid(text) {
        "uuid"
    } else if mac_address(text) {
        "mac_address"
    } else if hex_hash(text) {
        "hex_hash"
    } else if email(text) {
        "email"
    } else if let Some(tag) = numeric(text) {
        tag
    } else if host_name(text) {
        "hostname"
    } else {
        "text"
    }
}

fn url(text: &str) -> bool {
    let Some((scheme, after_colon)) = text.split_once(':') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let Some(rest) = after_colon
        .strip_prefix('/')
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    !rest.starts_with(['/', '?', '#'])
        && !rest.is_empty()
        && !text
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'\\')
        && reqwest::Url::parse(text).is_ok_and(|url| url.host().is_some())
}

fn cidr(text: &str) -> bool {
    let Some((address, prefix)) = text.split_once('/') else {
        return false;
    };
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    let limit = if address.is_ipv4() { 32 } else { 128 };
    !prefix.is_empty()
        && prefix.len() <= 3
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && prefix.parse::<u32>().is_ok_and(|bits| bits <= limit)
}

fn windows_path(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
    {
        return true;
    }
    if text.starts_with(".\\") || text.starts_with("..\\") {
        return true;
    }
    if let Some(unc) = text.strip_prefix("\\\\") {
        let mut parts = unc.split('\\');
        return parts.next().is_some_and(|server| !server.is_empty())
            && parts.next().is_some_and(|share| !share.is_empty());
    }
    // A root-relative path on the current drive.
    text.strip_prefix('\\')
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('\\'))
}

fn domain_user(text: &str) -> bool {
    let Some((domain, user)) = text.split_once('\\') else {
        return false;
    };
    let domain_ok = domain
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric())
        && domain
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    let user_ok = user.bytes().any(|b| b.is_ascii_alphanumeric())
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'$' | b'-'));
    domain_ok && user_ok
}

fn uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

fn mac_address(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 17
        && matches!(bytes[2], b':' | b'-')
        && bytes.iter().enumerate().all(|(i, &b)| {
            if i % 3 == 2 {
                b == bytes[2]
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn hex_hash(text: &str) -> bool {
    matches!(text.len(), 32 | 40 | 64 | 96 | 128)
        && text.bytes().all(|b| b.is_ascii_hexdigit())
        && text.bytes().any(|b| b.is_ascii_alphabetic())
}

fn email(text: &str) -> bool {
    let Some((local, domain)) = text.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
        && dns_name(domain, false)
}

fn numeric(text: &str) -> Option<&'static str> {
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (mantissa, exponent) = match unsigned.find(['e', 'E']) {
        Some(at) => (&unsigned[..at], Some(&unsigned[at + 1..])),
        None => (unsigned, None),
    };
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (mantissa, None),
    };
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole)
        || fraction.is_some_and(|fraction| !digits(fraction))
        || exponent
            .is_some_and(|exponent| !digits(exponent.strip_prefix(['+', '-']).unwrap_or(exponent)))
    {
        return None;
    }
    if fraction.is_some() || exponent.is_some() {
        return Some("decimal");
    }
    if unsigned.len() == text.len() && !whole.starts_with('0') && matches!(whole.len(), 10 | 13) {
        return Some(whole.parse().map_or("integer", integer));
    }
    Some("integer")
}

fn host_name(text: &str) -> bool {
    let name = text.strip_suffix('.').unwrap_or(text);
    let ends = |endings: &[&str]| {
        name.rsplit('.')
            .next()
            .is_some_and(|last| endings.iter().any(|end| last.eq_ignore_ascii_case(end)))
    };
    dns_name(text, true)
        && (ends(&HOST_ENDINGS) || name.split('.').count() > 2 && ends(&LONG_HOST_ENDINGS))
}

/// Two or more DNS labels ending in an alphabetic label. A standalone name ending in a common
/// file suffix reads as a file.
fn dns_name(text: &str, standalone: bool) -> bool {
    let name = text.strip_suffix('.').unwrap_or(text);
    if name.len() > 253 {
        return false;
    }
    let labels = name.split('.').collect::<Vec<_>>();
    let Some(last) = labels.last() else {
        return false;
    };
    labels.len() >= 2
        && labels.iter().all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                && label
                    .bytes()
                    .last()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && (2..=63).contains(&last.len())
        && last.bytes().all(|b| b.is_ascii_alphabetic())
        && !(standalone
            && FILE_SUFFIXES
                .iter()
                .any(|suffix| last.eq_ignore_ascii_case(suffix)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tag(value: Value) -> Option<&'static str> {
        classify(&value)
    }

    #[test]
    fn vocabulary_is_sorted_and_complete() {
        assert!(VALUE_SHAPES.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(VALUE_SHAPES.len(), 21);
    }

    #[test]
    fn every_tag_has_an_example() {
        let examples = [
            (json!(["x"]), "array"),
            (json!("192.0.2.10"), "bare_ip"),
            (json!("2001:db8::1"), "bare_ip"),
            (json!("2001:db8::1:443"), "bare_ip"),
            (json!(false), "boolean"),
            (json!("TRUE"), "boolean"),
            (json!("192.0.2.0/24"), "cidr"),
            (json!("2001:db8::/32"), "cidr"),
            (json!("192.0.2.7/32"), "cidr"),
            (json!(1.0), "decimal"),
            (json!("-3.25"), "decimal"),
            (json!("6e3"), "decimal"),
            (json!("SYNTH\\analyst"), "domain_user"),
            (json!("lab-01.synth\\svc_backup$"), "domain_user"),
            (json!("analyst@corp.example"), "email"),
            (json!(1_700_000_000_123u64), "epoch_ms"),
            (json!("1700000000123"), "epoch_ms"),
            (json!(1_700_000_000u64), "epoch_s"),
            (json!("1700000000"), "epoch_s"),
            (json!("0123456789abcdef".repeat(2)), "hex_hash"),
            (json!("auth.example.com"), "hostname"),
            (json!("Host-1.Example.COM."), "hostname"),
            (json!("shop.example.com"), "hostname"),
            (json!(0), "integer"),
            (json!(-12), "integer"),
            (json!("0042"), "integer"),
            (json!("+1700000000"), "integer"),
            (json!("192.0.2.10:53"), "ip_with_port"),
            (json!("[2001:db8::1]:443"), "ip_with_port"),
            (json!("2026-01-01T00:00:00Z"), "iso8601"),
            (json!("2026-01-01T00:00:00.123+05:30"), "iso8601"),
            (json!("00:1A:2b:3C:4d:5E"), "mac_address"),
            (json!("00-1a-2b-3c-4d-5e"), "mac_address"),
            (json!({"k":"v"}), "object"),
            (json!("/"), "posix_path"),
            (json!("/var/log/app.log"), "posix_path"),
            (json!("./run.sh"), "posix_path"),
            (json!("~/notes"), "posix_path"),
            (json!("plain words here"), "text"),
            (json!("analyst"), "text"),
            (json!("https://www.example.com/a?b=c"), "url"),
            (json!("HTTP://192.0.2.1:8080/"), "url"),
            (json!("Http://example.com:8080/a:b"), "url"),
            (json!("Https://example.com/path"), "url"),
            (
                json!(["0123abcd", "ef01", "2345", "6789", "abcdef012345"].join("-")),
                "uuid",
            ),
            (json!("C:\\Windows\\cmd.exe"), "windows_path"),
            (json!("c:/temp"), "windows_path"),
            (json!("\\\\files\\share\\doc.txt"), "windows_path"),
            (json!("\\server\\share"), "windows_path"),
            (json!(".\\run.bat"), "windows_path"),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (value, expected) in examples {
            assert_eq!(tag(value.clone()), Some(expected), "{value}");
            seen.insert(expected);
        }
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), VALUE_SHAPES);
    }

    #[test]
    fn empty_and_negative_cases() {
        for value in [json!(null), json!(""), json!("  \t"), json!([]), json!({})] {
            assert_eq!(tag(value.clone()), None, "{value}");
        }
        let text = [
            "cmd.exe",
            "svchost.exe",
            "1.2.3",
            "localhost",
            "file.txt",
            "report.JSON",
            "192.0.2.0/33",
            "2001:db8::/129",
            "192.0.2.10:65536",
            "192.0.2.256",
            "2001:db8::1%eth0",
            "[2001:db8::1%1]:443",
            "2026-01-01",
            "2026-02-30T00:00:00Z",
            "2026-01-01T00:00Z",
            "https://",
            "https:///path",
            "http:/only-one-slash",
            "a:http://example.com",
            "https://exa mple.com",
            "https://example.com\\x",
            "ftp://example.com",
            "www.example.com/path",
            "\\\\server",
            "alice\\",
            "CORP\\al ice",
            "CORP\\a\\b",
            "-corp\\alice",
            "corp\\...",
            "123e4567-e89b-12d3-a456-42661417400",
            "00:1A:2b-3C:4d:5E",
            ".a@example.com",
            "a..b@example.com",
            "a@b@example.com",
            "a@localhost",
            "1.2.3e",
            "1.",
            ".5",
            "--5",
            "host.-example.com",
            "host.example.c0m",
            "a.b",
        ];
        for value in text {
            assert_eq!(tag(json!(value)), Some("text"), "{value}");
        }
        // Numbers outside the epoch window, all-digit hashes and padded epoch strings.
        for value in [
            json!(999_999_999),
            json!(4_102_444_800u64),
            json!("4102444800"),
            json!("0170000000"),
            json!(format!("{}12", "1234567890".repeat(3))),
            json!(u64::MAX),
        ] {
            assert_eq!(tag(value.clone()), Some("integer"), "{value}");
        }
        // Outer whitespace is ignored and a string holding JSON stays text.
        assert_eq!(tag(json!("  192.0.2.10 ")), Some("bare_ip"));
        assert_eq!(tag(json!("{\"a\":1}")), Some("text"));
        assert_eq!(tag(json!("[1,2]")), Some("text"));
    }

    #[test]
    fn only_a_name_with_a_domain_ending_reads_as_a_host() {
        for value in [
            "example.com",
            "mail.example.org",
            "db-01.corp.local",
            "printer.lan",
            "1.2.0.192.in-addr.arpa",
            "ip-192-0-2-7.ec2.internal",
            "dc01.ad.corp",
            "www.example.co.uk",
            "www.example.de",
            "API.EXAMPLE.IO",
        ] {
            assert_eq!(tag(json!(value)), Some("hostname"), "{value}");
        }
        for value in [
            // People
            "rosa.ruiz",
            "carol.clark",
            "anna.de",
            "jan.van.dijk",
            // Event names
            "user.signin",
            "vpn.connect",
            "user.session.start",
            "device.check.in",
            "auth.info",
            "server.internal",
            // Programs, packages and field names
            "com.example.agent",
            "java.lang.String",
            "source.user.id",
        ] {
            assert_eq!(tag(json!(value)), Some("text"), "{value}");
        }
    }

    #[test]
    fn union_keeps_the_lexically_first_eight_in_any_order() {
        let all = VALUE_SHAPES.map(String::from);
        let expected = all[..MAX_VALUE_SHAPES].to_vec();
        let mut orders = vec![all.to_vec()];
        orders.push(all.iter().rev().cloned().collect());
        orders.push(
            all.iter()
                .skip(5)
                .chain(all.iter().take(5))
                .cloned()
                .collect(),
        );
        for order in orders {
            let mut shapes = vec![];
            for tag in &order {
                insert(&mut shapes, tag);
                insert(&mut shapes, tag);
                assert!(valid(&shapes));
            }
            assert_eq!(shapes, expected);
        }
        // Union is associative over partitions and idempotent.
        let (a, b) = all.split_at(11);
        let (mut left, mut right) = (vec![], vec![]);
        for tag in a {
            insert(&mut left, tag);
        }
        for tag in b {
            insert(&mut right, tag);
        }
        let mut merged = right.clone();
        union(&mut merged, &left);
        assert_eq!(merged, expected);
        union(&mut merged, &left);
        assert_eq!(merged, expected);
    }

    #[test]
    fn validation_rejects_unknown_unsorted_duplicate_and_oversized_lists() {
        let list = |tags: &[&str]| tags.iter().map(|tag| tag.to_string()).collect::<Vec<_>>();
        assert!(valid(&[]));
        assert!(valid(&list(&["bare_ip", "ip_with_port"])));
        assert!(!valid(&list(&["ip_with_port", "bare_ip"])));
        assert!(!valid(&list(&["bare_ip", "bare_ip"])));
        assert!(!valid(&list(&["Bare_IP"])));
        assert!(!valid(&list(&["ipv4"])));
        assert!(!valid(
            &VALUE_SHAPES[..9]
                .iter()
                .map(|t| t.to_string())
                .collect::<Vec<_>>()
        ));
        assert_eq!(mask(&list(&["array", "windows_path"])), 1 | (1 << 20));
    }
}
