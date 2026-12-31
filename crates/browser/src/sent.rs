//! What a page would send, for whoever is asked whether it may: the names of what it holds and
//! what each says, but for what looks like a secret.

use base64::Engine as _;
use serde_json::Value;

use crate::seen::{cut, tidy};

/// The most of what is sent that is told of, and the longest of each. **Provisional**: a form's.
const MOST: usize = 20;
const LONGEST: usize = 200;

/// The largest that is read for what is in it, in bytes.
const LARGEST: usize = 1 << 20;

/// One thing a page would send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// Its name.
    pub name: String,
    /// What it says; none where it looks like a secret, or is no words.
    pub says: Option<String>,
}

/// What `request` holds, as the browser tells of one, and how large that is in bytes where it can
/// be told.
pub(crate) fn of(request: &Value) -> (Vec<Field>, Option<usize>) {
    let mut held = request["postData"].as_str().unwrap_or_default().to_owned();
    let parts = request["postDataEntries"].as_array();
    let decoded = |part: &Value| {
        base64::engine::general_purpose::STANDARD
            .decode(part["bytes"].as_str().unwrap_or_default())
            .unwrap_or_default()
    };
    let bytes = match parts {
        _ if !held.is_empty() => Some(held.len()),
        Some(parts) if !parts.is_empty() => {
            let whole: Vec<u8> = parts.iter().flat_map(decoded).collect();
            let long = whole.len();
            if long <= LARGEST {
                held = String::from_utf8_lossy(&whole).into_owned();
            }
            Some(long)
        }
        _ => (request["hasPostData"].as_bool() != Some(true)).then_some(0),
    };
    if held.len() > LARGEST {
        return (Vec::new(), bytes);
    }
    let mut fields = Vec::new();
    let mut add = |name: &str, says: Option<&str>| {
        let name = cut(&tidy(name), 60);
        if fields.len() < MOST && !name.is_empty() {
            let says = says.filter(|says| !is_a_secret(&name, says));
            fields.push(Field {
                says: says.map(shown),
                name,
            });
        }
    };
    if let Ok(whole @ (Value::Object(_) | Value::Array(_))) = serde_json::from_str(&held) {
        within("", &whole, 0, &mut add);
    } else if held.contains("Content-Disposition: form-data") {
        for part in held.split("form-data; name=\"").skip(1) {
            let Some((name, rest)) = part.split_once('"') else {
                continue;
            };
            let (head, body) = rest.split_once("\r\n\r\n").unwrap_or((rest, ""));
            let body = body.split("\r\n--").next().unwrap_or_default();
            match head.split_once("filename=\"") {
                Some((_, file)) => {
                    let file = file.split('"').next().unwrap_or_default();
                    add(name, Some(&format!("the file {file}")));
                }
                None => add(name, Some(body)),
            }
        }
    } else {
        for (name, says) in held.split('&').filter_map(|pair| pair.split_once('=')) {
            add(&plain(name), Some(&plain(says)));
        }
    }
    (fields, bytes)
}

/// What follows the path in `address`, each as a field of what is sent.
pub(crate) fn of_an_address(address: &str) -> Vec<Field> {
    let query = address
        .split('#')
        .next()
        .and_then(|address| address.split_once('?'))
        .map_or("", |(_, query)| query);
    (query.split('&').filter(|pair| !pair.is_empty()).take(MOST))
        .map(|pair| {
            let (name, says) = pair.split_once('=').unwrap_or((pair, ""));
            let name = cut(&tidy(&plain(name)), 60);
            let says = plain(says);
            Field {
                says: (!is_a_secret(&name, &says)).then(|| shown(&says)),
                name,
            }
        })
        .collect()
}

/// `address` with nothing in it that looks like a secret: what an address says after its path is
/// how some sites hand a sign-in on.
pub(crate) fn plainly(address: &str) -> String {
    let (before, fragment) = match address.split_once('#') {
        Some((before, fragment)) => (before, Some(fragment)),
        None => (address, None),
    };
    let mut out = match before.split_once('?') {
        None => before.to_owned(),
        Some((path, query)) => {
            let kept: Vec<String> = query
                .split('&')
                .map(|pair| match pair.split_once('=') {
                    Some((name, says)) if is_a_secret(&plain(name), &plain(says)) => {
                        format!("{name}=(not shown)")
                    }
                    _ => pair.to_owned(),
                })
                .collect();
            format!("{path}?{}", kept.join("&"))
        }
    };
    match fragment {
        // A place on the page, or a page of an application's own.
        Some(place) if !place.contains('=') => {
            out.push('#');
            out.push_str(place);
        }
        Some(_) => out.push_str("#(not shown)"),
        None => {}
    }
    out
}

/// Each of what is in `value`, by where in it that is.
fn within(at: &str, value: &Value, deep: usize, add: &mut impl FnMut(&str, Option<&str>)) {
    let inner = |name: &str| match at {
        "" => name.to_owned(),
        _ => format!("{at}.{name}"),
    };
    match value {
        Value::Object(object) if deep < 6 => {
            for (name, value) in object {
                within(&inner(name), value, deep + 1, add);
            }
        }
        Value::Array(all) if deep < 6 => {
            for (at, value) in all.iter().enumerate().take(MOST) {
                within(&inner(&at.to_string()), value, deep + 1, add);
            }
        }
        Value::Object(_) | Value::Array(_) => add(at, None),
        Value::Null => {}
        Value::String(says) => add(at, Some(says)),
        other => add(at, Some(&other.to_string())),
    }
}

/// What a form's words are, sent as they are in an address.
fn plain(sent: &str) -> String {
    let sent = sent.replace('+', " ");
    let mut bytes = Vec::with_capacity(sent.len());
    let mut rest = sent.as_bytes();
    while let Some((first, more)) = rest.split_first() {
        let number = (*first == b'%')
            .then(|| more.get(..2))
            .flatten()
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        match number {
            Some(byte) => {
                bytes.push(byte);
                rest = &more[2..];
            }
            None => {
                bytes.push(*first);
                rest = more;
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn shown(says: &str) -> String {
    let tidy = tidy(says);
    let long = tidy.chars().count();
    if long > LONGEST {
        format!("{} ({long} letters)", cut(&tidy, LONGEST))
    } else {
        tidy
    }
}

/// Whether `says`, called `name`, is to be shown to nobody: a password, a card's number, or what a
/// site knows its visitor by.
pub(crate) fn is_a_secret(name: &str, says: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if [
        "pass",
        "pwd",
        "secret",
        "token",
        "csrf",
        "xsrf",
        "nonce",
        "auth",
        "session",
        "cookie",
        "signature",
        "credential",
        "card",
        "cvc",
        "cvv",
        "ccnum",
        "iban",
        "ssn",
        "otp",
        "apikey",
        "api_key",
        "private",
    ]
    .iter()
    .any(|word| name.contains(word))
    {
        return true;
    }
    let says = says.trim();
    let digits = says.chars().filter(char::is_ascii_digit).count();
    let is_a_cards = (13..=19).contains(&digits)
        && says
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, ' ' | '-'));
    // One long word of letters and numbers mixed is made by a machine, for a machine.
    let made = says.len() >= 24
        && digits >= 4
        && says
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=_-.~|:".contains(&b));
    is_a_cards || made
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn read(held: &str) -> Vec<(String, Option<String>)> {
        let mut all: Vec<_> = (of(&json!({ "postData": held })).0.into_iter())
            .map(|field| (field.name, field.says))
            .collect();
        all.sort();
        all
    }

    fn some(name: &str, says: &str) -> (String, Option<String>) {
        (name.to_owned(), Some(says.to_owned()))
    }

    // What is asked about a change says what would be sent, however it is written, and never a
    // password, a card's number or what a site knows somebody by.
    #[test]
    fn what_would_be_sent_is_told_and_what_is_secret_is_not() {
        let none = |name: &str| (name.to_owned(), None);
        assert_eq!(
            read(
                "words=hello+there%21&authenticity_token=abc&card_number=4111&n=4111-1111-1111-1111"
            ),
            [
                none("authenticity_token"),
                none("card_number"),
                none("n"),
                some("words", "hello there!"),
            ]
        );
        assert_eq!(
            read(r#"{"variables":{"input":{"body":"खोज","password":"x"}},"list":[1,true]}"#),
            [
                some("list.0", "1"),
                some("list.1", "true"),
                some("variables.input.body", "खोज"),
                none("variables.input.password"),
            ]
        );
        let form = "--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nA day\r\n--b\r\n\
                    Content-Disposition: form-data; name=\"photo\"; filename=\"a.png\"\r\n\
                    Content-Type: image/png\r\n\r\n\u{1}\u{2}\r\n--b--";
        assert_eq!(
            read(form),
            [some("photo", "the file a.png"), some("title", "A day")]
        );
        assert_eq!(read("id=9f8a7b6c5d4e3f2a1b0c9d8e7f"), [none("id")]);
        let long = format!("text={}", "a ".repeat(400));
        assert!(
            read(&long)[0]
                .1
                .as_ref()
                .unwrap()
                .ends_with("(799 letters)")
        );

        let query = of_an_address("https://a.example/index.php?action=delete&title=A+b&token=x#y");
        let query: Vec<_> = query.into_iter().map(|f| (f.name, f.says)).collect();
        assert_eq!(
            query,
            [
                some("action", "delete"),
                some("title", "A b"),
                none("token")
            ]
        );

        assert_eq!(
            plainly("https://a.example/in?page=2&access_token=x#id_token=y&state=z"),
            "https://a.example/in?page=2&access_token=(not shown)#(not shown)"
        );
        assert_eq!(
            plainly("https://a.example/a#part-2"),
            "https://a.example/a#part-2"
        );

        // Told in parts, as a page's own request may be, and with nothing that can be read.
        let part = base64::engine::general_purpose::STANDARD.encode("a=1");
        let (fields, bytes) = of(&json!({ "postDataEntries": [{ "bytes": part }] }));
        assert_eq!((fields.len(), bytes), (1, Some(3)));
        assert_eq!(of(&json!({ "hasPostData": true })), (Vec::new(), None));
        assert_eq!(of(&json!({})), (Vec::new(), Some(0)));
    }
}
