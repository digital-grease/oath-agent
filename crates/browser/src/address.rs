//! The addresses a browser may be sent to, as a person writes them.

/// Where one leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leads {
    /// To what the agent serves itself, on the loopback its processes share.
    Own,
    /// Anywhere else.
    Web,
}

/// An address made whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    /// The whole of it.
    pub text: String,
    /// The host in it, without a port, an IPv6 one without its brackets.
    pub host: String,
    /// The port, said or not.
    pub port: u16,
    /// Where it leads.
    pub leads: Leads,
    /// The name and the password it is opened with, at the agent's own servers alone.
    pub sign_in: Option<(String, String)>,
}

impl Address {
    /// What a page there shares what it keeps with: its scheme, host and port.
    #[must_use]
    pub fn origin(&self) -> String {
        let after = self.text.find("://").map_or(0, |at| at + 3);
        let end = self.text[after..]
            .find('/')
            .map_or(self.text.len(), |at| after + at);
        self.text[..end].to_owned()
    }
}

/// Read `written`: whole, or without its scheme, which is then `http` for this computer and an
/// address by numbers, and `https` for a name.
///
/// # Errors
///
/// Why it is no address a page is opened at.
pub fn read(written: &str) -> Result<Address, String> {
    let written = written.trim();
    let none = || {
        format!(
            "{written:?} is no address of a page, as localhost:3000 or https://example.com/docs"
        )
    };
    if written.is_empty() || written.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(none());
    }
    let (scheme, rest) = match written.split_once("://") {
        Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
        None => {
            // `javascript:`, `data:`, `file:`: a scheme, and not a host with its port.
            if let Some((word, after)) = written.split_once(':')
                && !after.starts_with(|c: char| c.is_ascii_digit())
                && word
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-')
            {
                return Err(format!(
                    "{word}: is not opened; a page is at http or https, and a file of the project \
                     is opened with open_file"
                ));
            }
            (None, written)
        }
    };
    // A page of an extension the agent loaded, which the browser has or has not.
    if scheme.as_deref() == Some("chrome-extension") {
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if host.len() != 32 || !host.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err(none());
        }
        return Ok(Address {
            text: format!("chrome-extension://{rest}"),
            host: host.to_owned(),
            port: 0,
            leads: Leads::Own,
            sign_in: None,
        });
    }
    if let Some(scheme) = scheme.as_deref()
        && !matches!(scheme, "http" | "https")
    {
        return Err(format!(
            "{scheme}: is not opened; a page is at http or https, and a file of the project is \
             opened with open_file"
        ));
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let (who, authority) = match authority.rsplit_once('@') {
        Some((who, authority)) => (Some(who), authority),
        None => (None, authority),
    };
    // A browser takes a backslash for a slash, so that what is read here and what it goes to
    // would not be one host.
    if authority.contains('\\') {
        return Err(none());
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(none)?;
        host.parse::<std::net::Ipv6Addr>().map_err(|_| none())?;
        (host.to_owned(), after.strip_prefix(':'))
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host.to_ascii_lowercase(), Some(port)),
            None => (authority.to_ascii_lowercase(), None),
        }
    };
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
    {
        return Err(none());
    }
    let said: Option<u16> = match port {
        Some(port) => Some(
            port.parse()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(none)?,
        ),
        None => None,
    };
    let leads = if is_this_computer(&host) {
        Leads::Own
    } else {
        Leads::Web
    };
    let sign_in = match who {
        None => None,
        // Anybody reads an address, and a page is told whom it was opened by.
        Some(_) if leads == Leads::Web => {
            return Err("an address that names who asks is not opened: give it without".to_owned());
        }
        Some(who) => {
            let (name, password) = who.split_once(':').unwrap_or((who, ""));
            Some((name.to_owned(), password.to_owned()))
        }
    };
    let by_numbers = host.parse::<std::net::IpAddr>().is_ok();
    let scheme = scheme.unwrap_or_else(|| {
        if leads == Leads::Own || by_numbers || !host.contains('.') {
            "http".to_owned()
        } else {
            "https".to_owned()
        }
    });
    let usual = if scheme == "http" { 80 } else { 443 };
    let bracketed = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let port_said = said
        .filter(|port| *port != usual)
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    let path = if path.is_empty() { "/" } else { path };
    let slash = if path.starts_with('/') { "" } else { "/" };
    Ok(Address {
        text: format!("{scheme}://{bracketed}{port_said}{slash}{path}"),
        host,
        port: said.unwrap_or(usual),
        leads,
        sign_in,
    })
}

/// The host an agent's own browser finds the files of its project at. Nothing listens there: what
/// is asked of it is answered before it is sent.
pub const PROJECT: &str = "project.localhost";

/// The address of the file `path` of an agent's project.
///
/// # Errors
///
/// Why it is none of the project's.
pub fn of_a_file(path: &str) -> Result<Address, String> {
    let written = path.trim();
    let written = written.strip_prefix("./").unwrap_or(written);
    if written.is_empty() || written.starts_with('/') || written.split('/').any(|part| part == "..")
    {
        return Err(format!(
            "{path:?} is no file of the project; name it from the project's folder, as \
             docs/index.html"
        ));
    }
    let mut text = format!("http://{PROJECT}/");
    for byte in written.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-_.~!$&'()*+,;=:@".contains(&byte) {
            text.push(char::from(byte));
        } else {
            text.push_str(&format!("%{byte:02X}"));
        }
    }
    Ok(Address {
        text,
        host: PROJECT.to_owned(),
        port: 80,
        leads: Leads::Own,
        sign_in: None,
    })
}

/// The file of the project `address` asks for, where it asks for one.
#[must_use]
pub fn file_of(address: &str) -> Option<String> {
    let path = address
        .strip_prefix("http://")?
        .strip_prefix(PROJECT)?
        .strip_prefix('/')?;
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let mut bytes = Vec::with_capacity(path.len());
    let mut rest = path.bytes();
    while let Some(byte) = rest.next() {
        if byte != b'%' {
            bytes.push(byte);
            continue;
        }
        let digit = |byte: Option<u8>| char::from(byte?).to_digit(16);
        let (high, low) = (digit(rest.next())?, digit(rest.next())?);
        bytes.push(u8::try_from(high * 16 + low).ok()?);
    }
    String::from_utf8(bytes).ok()
}

/// Whether `host` is the computer a browser runs on, as the browser itself takes it.
#[must_use]
pub fn is_this_computer(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host == "localhost"
        || host.ends_with(".localhost")
        || match host.parse::<std::net::IpAddr>() {
            Ok(address) => {
                let address = oath_core::address::canonical(address);
                address.is_loopback() || address.is_unspecified()
            }
            Err(_) => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_of_the_project_has_an_address_and_is_told_from_it() {
        for path in ["docs/index.html", "a b/ü%.html", "./x/y.svg"] {
            let address = of_a_file(path).unwrap();
            assert!(address.text.starts_with("http://project.localhost/"));
            assert_eq!(address.leads, Leads::Own);
            assert_eq!(
                file_of(&format!("{}?v=1#top", address.text)).unwrap(),
                path.trim_start_matches("./")
            );
        }
        for path in ["", "/etc/passwd", "../other", "a/../../b"] {
            assert!(of_a_file(path).is_err(), "{path}");
        }
        assert_eq!(file_of("http://project.localhost.evil.example/x"), None);
        assert_eq!(file_of("https://project.localhost/x"), None);
        assert!(read("chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html").is_ok());
        assert!(read("chrome-extension://settings/").is_err());
    }

    #[test]
    fn an_address_is_read_as_a_person_writes_it() {
        for (written, whole, leads) in [
            ("localhost:3000", "http://localhost:3000/", Leads::Own),
            (
                "127.0.0.1:8080/a?b#c",
                "http://127.0.0.1:8080/a?b#c",
                Leads::Own,
            ),
            ("app.localhost", "http://app.localhost/", Leads::Own),
            ("[::1]:3000", "http://[::1]:3000/", Leads::Own),
            ("example.com", "https://example.com/", Leads::Web),
            ("Example.com/Docs", "https://example.com/Docs", Leads::Web),
            (
                "http://example.com:80/x",
                "http://example.com/x",
                Leads::Web,
            ),
            ("example.com?q=1", "https://example.com/?q=1", Leads::Web),
            ("nas:5000", "http://nas:5000/", Leads::Web),
            ("192.168.1.13:5000", "http://192.168.1.13:5000/", Leads::Web),
        ] {
            let read = read(written).unwrap();
            assert_eq!(
                (read.text.as_str(), read.leads),
                (whole, leads),
                "{written}"
            );
        }
    }

    // The agent's own server may be opened with a name and a password, which are no part of the
    // address that is gone to.
    #[test]
    fn its_own_server_is_opened_by_a_name_and_a_password() {
        let read = read("https://ada:pa:ss@localhost:8443/x").unwrap();
        assert_eq!(read.text, "https://localhost:8443/x");
        assert_eq!(read.origin(), "https://localhost:8443");
        assert_eq!(read.sign_in, Some(("ada".to_owned(), "pa:ss".to_owned())));
    }

    // What is no page on a server is never opened, however it is written, nor one whose host
    // a browser would read as another.
    #[test]
    fn what_is_no_page_of_a_servers_is_refused() {
        for written in [
            "javascript:alert(1)",
            "data:text/html,x",
            "file:///etc/passwd",
            "chrome://settings",
            "about:blank",
            "view-source:https://a.example",
            "https://me:secret@example.com",
            "https://example.com\\@evil.example/",
            "https://exa mple.com",
            "https://",
            "example.com:0",
            "example.com:99999",
            "",
        ] {
            assert!(read(written).is_err(), "{written}");
        }
    }
}
