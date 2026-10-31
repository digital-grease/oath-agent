//! The one request the egress gateway reads from a process: an HTTP/1.1
//! proxy request's head ("The protocol").
//!
//! Hostile input, since it comes from inside a sandbox, so the parse is
//! strict and bounded: [`MAX_HEAD_BYTES`] at most, [`MAX_HEADERS`] header
//! lines, every line ended by CRLF, no line folded, no control character in
//! a value, a request line of exactly three parts. Anything else is refused,
//! never repaired. Two forms are served:
//!
//! - `CONNECT host:port HTTP/1.1`, for TLS, which the gateway tunnels;
//! - an absolute-form request, `GET http://host[:port]/path HTTP/1.1`, for
//!   plain HTTP, whose head the gateway forwards in origin form with its
//!   `Host` taken from the URI and `Connection: close`, one request a
//!   connection, so a client reusing its connection to the proxy for another
//!   host opens a new one.
//!
//! Neither SOCKS nor any other protocol is spoken.

use std::net::IpAddr;

/// The most a request's head may hold, its request line, headers and the
/// blank line. **Provisional**: room for any ordinary client's head; a
/// longer one is refused, not read further.
pub const MAX_HEAD_BYTES: usize = 8 * 1024;

/// The most header lines a head may hold. **Provisional.**
pub const MAX_HEADERS: usize = 64;

/// The longest method a request may name.
const MAX_METHOD_BYTES: usize = 16;

/// Where a request asks to go, as it asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A name, lowercased.
    Name(String),
    /// A literal address.
    Address(IpAddr),
}

impl Target {
    /// As written in a record: the name, or the address.
    #[must_use]
    pub fn display(&self) -> String {
        match self {
            Self::Name(name) => name.clone(),
            Self::Address(address) => address.to_string(),
        }
    }
}

/// What a request asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `CONNECT`: a tunnel to `target:port`.
    Connect {
        /// Where.
        target: Target,
        /// Which port.
        port: u16,
    },
    /// An absolute-form request for plain HTTP to `target:port`, with the
    /// head to forward in origin form.
    Forward {
        /// Where.
        target: Target,
        /// Which port.
        port: u16,
        /// The head to send the server, ending in its blank line.
        head: Vec<u8>,
    },
}

impl Request {
    /// Where it asks to go.
    #[must_use]
    pub fn destination(&self) -> (&Target, u16) {
        match self {
            Self::Connect { target, port } | Self::Forward { target, port, .. } => (target, *port),
        }
    }
}

/// Why a head was refused. Said to the process; never recorded but as
/// `PROTOCOL_REFUSED`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Malformed(pub &'static str);

/// Where the head ends in `buffer`: the index past its blank line, if it is
/// whole yet.
#[must_use]
pub fn head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|at| at + 4)
}

/// Read a whole head, `head` ending in its blank line.
///
/// # Errors
///
/// Returns [`Malformed`] for anything this module does not serve.
pub fn parse(head: &[u8]) -> Result<Request, Malformed> {
    if head.len() > MAX_HEAD_BYTES {
        return Err(Malformed("the request's head is too long"));
    }
    let body = head
        .strip_suffix(b"\r\n\r\n")
        .ok_or(Malformed("the request's head does not end in a blank line"))?;
    let mut lines = split_crlf(body)?;
    let request_line = lines.remove(0);
    if lines.len() > MAX_HEADERS {
        return Err(Malformed("the request has too many headers"));
    }
    let headers = lines
        .iter()
        .map(|line| header(line))
        .collect::<Result<Vec<_>, _>>()?;
    let (method, target, version) = request_line_parts(request_line)?;
    if method == "CONNECT" {
        let (host, port) = authority(target, false)?;
        return Ok(Request::Connect { target: host, port });
    }
    let (host, port, authority_text, path) = absolute_form(target)?;
    let head = forwarded_head(method, path, version, &authority_text, &headers)?;
    Ok(Request::Forward {
        target: host,
        port,
        head,
    })
}

/// The head's lines, without their CRLF. A bare CR or LF anywhere refuses
/// it: a line a server would split elsewhere is a way to smuggle one.
fn split_crlf(body: &[u8]) -> Result<Vec<&[u8]>, Malformed> {
    let mut lines = Vec::new();
    let mut rest = body;
    loop {
        let (line, next) = match rest.windows(2).position(|w| w == b"\r\n") {
            Some(at) => (&rest[..at], Some(&rest[at + 2..])),
            None => (rest, None),
        };
        if line.contains(&b'\r') || line.contains(&b'\n') {
            return Err(Malformed("a line is not ended by CRLF"));
        }
        lines.push(line);
        match next {
            Some(next) => rest = next,
            None => break,
        }
    }
    Ok(lines)
}

/// A token character (RFC 9110).
fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn header(line: &[u8]) -> Result<(String, Vec<u8>), Malformed> {
    if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
        return Err(Malformed("a folded header line"));
    }
    let colon = line
        .iter()
        .position(|b| *b == b':')
        .ok_or(Malformed("a header line has no colon"))?;
    let name = &line[..colon];
    if name.is_empty() || !name.iter().all(|b| tchar(*b)) {
        return Err(Malformed("a header's name is not a token"));
    }
    let value = trim_ows(&line[colon + 1..]);
    if !value
        .iter()
        .all(|b| *b == b'\t' || (b' '..=b'~').contains(b) || *b >= 0x80)
    {
        return Err(Malformed("a header's value holds a control character"));
    }
    Ok((
        String::from_utf8_lossy(name).to_ascii_lowercase(),
        value.to_vec(),
    ))
}

fn trim_ows(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|b| *b != b' ' && *b != b'\t')
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|b| *b != b' ' && *b != b'\t')
        .map_or(start, |at| at + 1);
    &value[start..end]
}

fn request_line_parts(line: &[u8]) -> Result<(&str, &str, &str), Malformed> {
    let line = std::str::from_utf8(line).map_err(|_| Malformed("the request line is not text"))?;
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Malformed(
            "the request line is not a method, a target and a version",
        ));
    };
    if method.is_empty()
        || method.len() > MAX_METHOD_BYTES
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return Err(Malformed("the method is not one this gateway reads"));
    }
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(Malformed("only HTTP/1.1 and HTTP/1.0 are served"));
    }
    if target.is_empty() || !target.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Malformed("the target holds a character a target cannot"));
    }
    Ok((method, target, version))
}

/// `host:port`, `[v6]:port`, or without the port when `default_port` allows
/// it, for an absolute-form URI's authority.
fn authority(text: &str, default_port: bool) -> Result<(Target, u16), Malformed> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (inner, after) = rest
            .split_once(']')
            .ok_or(Malformed("an IPv6 address is not closed"))?;
        let address: std::net::Ipv6Addr = inner
            .parse()
            .map_err(|_| Malformed("a bracketed host is not an IPv6 address"))?;
        let port = match after.strip_prefix(':') {
            Some(port) => Some(port),
            None if after.is_empty() => None,
            None => return Err(Malformed("text follows an IPv6 address")),
        };
        (Target::Address(IpAddr::V6(address)), port)
    } else {
        let (host, port) = match text.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
        {
            return Err(Malformed("the host is not a name or an address"));
        }
        let target = match host.parse::<std::net::Ipv4Addr>() {
            Ok(address) => Target::Address(IpAddr::V4(address)),
            Err(_) => Target::Name(host.to_ascii_lowercase()),
        };
        (target, port)
    };
    let port = match port {
        Some(port) => {
            if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Malformed("the port is not a number"));
            }
            port.parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or(Malformed("the port is not 1 to 65535"))?
        }
        None if default_port => 80,
        None => return Err(Malformed("CONNECT names no port")),
    };
    Ok((host, port))
}

/// An absolute-form `http://` URI's host, port, authority as written, and
/// path with its query.
fn absolute_form(target: &str) -> Result<(Target, u16, String, String), Malformed> {
    let scheme_end = target
        .find("://")
        .ok_or(Malformed("the target is not an absolute http:// URI"))?;
    if !target[..scheme_end].eq_ignore_ascii_case("http") {
        return Err(Malformed(
            "only http:// is forwarded; https goes through CONNECT",
        ));
    }
    let rest = &target[scheme_end + 3..];
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority_text, path) = rest.split_at(split);
    if authority_text.contains('@') {
        return Err(Malformed("a URI's credentials are not forwarded"));
    }
    if path.contains('#') {
        return Err(Malformed("a URI's fragment is not sent"));
    }
    let (host, port) = authority(authority_text, true)?;
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    Ok((host, port, authority_text.to_ascii_lowercase(), path))
}

/// Hop-by-hop headers, the proxy's own, and `Host`, which is taken from the
/// URI: none is sent on.
const NOT_FORWARDED: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
    "host",
];

fn forwarded_head(
    method: &str,
    path: String,
    version: &str,
    authority_text: &str,
    headers: &[(String, Vec<u8>)],
) -> Result<Vec<u8>, Malformed> {
    let count = |name: &str| headers.iter().filter(|(n, _)| n == name).count();
    if count("host") > 1 {
        return Err(Malformed("the request names its host twice"));
    }
    let lengths: Vec<&Vec<u8>> = headers
        .iter()
        .filter(|(n, _)| n == "content-length")
        .map(|(_, v)| v)
        .collect();
    if lengths.windows(2).any(|w| w[0] != w[1]) {
        return Err(Malformed("the request names two lengths"));
    }
    if !lengths.is_empty() && count("transfer-encoding") > 0 {
        return Err(Malformed(
            "the request names both a length and a transfer encoding",
        ));
    }
    // Headers the client's `Connection` names are its hop's too.
    let named: Vec<String> = headers
        .iter()
        .filter(|(n, _)| n == "connection")
        .flat_map(|(_, v)| {
            String::from_utf8_lossy(v)
                .split(',')
                .map(|token| token.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .collect();
    let mut out = Vec::with_capacity(MAX_HEAD_BYTES);
    out.extend_from_slice(
        format!("{method} {path} {version}\r\nHost: {authority_text}\r\n").as_bytes(),
    );
    for (name, value) in headers {
        if NOT_FORWARDED.contains(&name.as_str()) || named.iter().any(|n| n == name) {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(head: &str) -> Result<Request, Malformed> {
        parse(head.as_bytes())
    }

    #[test]
    fn connect_names_a_host_or_an_address_and_a_port() {
        assert_eq!(
            parsed("CONNECT Crates.IO:443 HTTP/1.1\r\nHost: crates.io:443\r\n\r\n").unwrap(),
            Request::Connect {
                target: Target::Name("crates.io".into()),
                port: 443
            }
        );
        assert_eq!(
            parsed("CONNECT [2001:db8::1]:8443 HTTP/1.1\r\n\r\n").unwrap(),
            Request::Connect {
                target: Target::Address("2001:db8::1".parse().unwrap()),
                port: 8443
            }
        );
        assert_eq!(
            parsed("CONNECT 203.0.113.7:443 HTTP/1.0\r\n\r\n").unwrap(),
            Request::Connect {
                target: Target::Address("203.0.113.7".parse().unwrap()),
                port: 443
            }
        );
    }

    #[test]
    fn an_absolute_form_request_is_forwarded_in_origin_form_to_the_uris_host() {
        // Plain HTTP to a granted port. The Host is the URI's, whatever the
        // client said, and the connection closes after it.
        let request = parsed(
            "GET http://example.com:8080/a/b?c=d HTTP/1.1\r\nHost: elsewhere.test\r\n\
             Connection: keep-alive, X-Hop\r\nX-Hop: 1\r\nProxy-Authorization: x\r\n\
             Accept: */*\r\n\r\n",
        )
        .unwrap();
        let Request::Forward { target, port, head } = request else {
            panic!("forward");
        };
        assert_eq!(target, Target::Name("example.com".into()));
        assert_eq!(port, 8080);
        assert_eq!(
            String::from_utf8(head).unwrap(),
            "GET /a/b?c=d HTTP/1.1\r\nHost: example.com:8080\r\naccept: */*\r\n\
             Connection: close\r\n\r\n"
        );
        let Request::Forward { port, head, .. } =
            parsed("HEAD http://example.com HTTP/1.1\r\n\r\n").unwrap()
        else {
            panic!("forward");
        };
        assert_eq!(port, 80);
        assert!(head.starts_with(b"HEAD / HTTP/1.1\r\nHost: example.com\r\n"));
    }

    #[test]
    fn hostile_or_unserved_heads_are_refused_never_repaired() {
        // (adversarial): a proxy parses hostile input from the sandbox. Each is
        // refused whole.
        for head in [
            "",
            "\r\n\r\n",
            "GET / HTTP/1.1\r\n\r\n",
            "GET https://example.com/ HTTP/1.1\r\n\r\n",
            "GET ftp://example.com/ HTTP/1.1\r\n\r\n",
            "GET http://user:pw@example.com/ HTTP/1.1\r\n\r\n",
            "GET http://example.com/#frag HTTP/1.1\r\n\r\n",
            "CONNECT example.com HTTP/1.1\r\n\r\n",
            "CONNECT example.com:0 HTTP/1.1\r\n\r\n",
            "CONNECT example.com:65536 HTTP/1.1\r\n\r\n",
            "CONNECT example.com:+443 HTTP/1.1\r\n\r\n",
            "CONNECT [::1 HTTP/1.1\r\n\r\n",
            "CONNECT [example]:443 HTTP/1.1\r\n\r\n",
            "CONNECT exa mple.com:443 HTTP/1.1\r\n\r\n",
            "CONNECT example.com:443 HTTP/2.0\r\n\r\n",
            "CONNECT example.com:443  HTTP/1.1\r\n\r\n",
            "connect example.com:443 HTTP/1.1\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\n\n",
            "CONNECT example.com:443 HTTP/1.1\r\nX: a\nY: b\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nX: a\rY: b\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\n folded: x\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nNoColon\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nBad Name: x\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nX: a\0b\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nX: a\x07b\r\n\r\n",
            "GET http://a.example/ HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            "GET http://a.example/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "GET http://a.example/ HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "AVERYLONGMETHODNAMEX http://a.example/ HTTP/1.1\r\n\r\n",
        ] {
            assert!(parse(head.as_bytes()).is_err(), "{head:?}");
        }
        let mut long = b"CONNECT example.com:443 HTTP/1.1\r\n".to_vec();
        long.extend(std::iter::repeat_n(b'a', MAX_HEAD_BYTES));
        long.extend_from_slice(b"\r\n\r\n");
        assert!(parse(&long).is_err());
        let mut many = b"CONNECT example.com:443 HTTP/1.1\r\n".to_vec();
        for n in 0..=MAX_HEADERS {
            many.extend_from_slice(format!("X{n}: y\r\n").as_bytes());
        }
        many.extend_from_slice(b"\r\n");
        assert!(parse(&many).is_err());
    }

    #[test]
    fn a_heads_end_is_its_first_blank_line() {
        assert_eq!(head_end(b"CONNECT a:1 HTTP/1.1\r\n\r\nrest"), Some(24));
        assert_eq!(head_end(b"CONNECT a:1 HTTP/1.1\r\n"), None);
    }
}
