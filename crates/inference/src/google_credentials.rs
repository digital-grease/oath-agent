//! Google's own credentials, read as its clients read them, and the access each is given.
//!
//! A credential file is one of four things: a person's own sign-in, a service account's key, a
//! federation, whose identity something else vouches for, or one of those standing in for a
//! service account; and a machine in Google's cloud has an identity of its own. Each is
//! exchanged for access that lives about an hour.
//!
//! - **No address a file names is believed.** What proves the caller goes to Google's token
//!   endpoints, constants here, whatever the file says. A federation file that names another is
//!   refused, saying which.
//! - **A file runs nothing.** One that names a program to run is refused unless the person wrote
//!   the program in their own configuration, and that is what runs.
//! - **An identity token comes from one of the few places clouds give one at,** read by the
//!   headers each asks, and has an identity token's shape before it is sent on.
//! - **A machine is asked only where its person said to,** at the one address Google answers at,
//!   and only an answer that carries Google's own header is taken.
//!
//! The wires are Google's as its documentation gives them, read 2026-12-29: its AIPs 4111 to
//! 4117, and the references of its token service and its IAM credentials.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue};
use oath_core::secret::Secret;
use oath_core::time::Timestamp;
use serde_json::{Value, json};

use crate::federation::{EXCHANGE_TIMEOUT, ExchangeError, Exchanged, is_jwt};
use crate::http::{HttpResponse, HttpTransport, Reach};

/// What access is asked for: the services of the project the caller may use.
const SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";

/// The most of a credential file that is read.
///
/// **Provisional**: a key's file is under 3 KiB.
pub const MAX_FILE_BYTES: usize = 64 * 1024;

/// How long access a service account stands in for is asked for, and a signed request is good.
const AN_HOUR: u64 = 60 * 60;

/// Where a machine in Google's cloud is asked who it is, tried in turn: the second where it has
/// no older address.
const MACHINE: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    IpAddr::V6(Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254)),
];

/// Where Google's exchanges are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleEndpoints {
    /// Where a sign-in and a key are exchanged.
    pub token: String,
    /// Where another issuer's identity token is.
    pub sts: String,
    /// Beneath which a service account is stood in for.
    pub iam: String,
    /// Where the machine is asked, in place of its own addresses: a test's.
    pub machine: Option<String>,
}

impl GoogleEndpoints {
    /// Google's own.
    #[must_use]
    pub fn googles() -> Self {
        Self {
            token: "https://oauth2.googleapis.com/token".to_owned(),
            sts: "https://sts.googleapis.com/v1/token".to_owned(),
            iam: "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts".to_owned(),
            machine: None,
        }
    }

    /// The same under `base`: a test's server.
    #[must_use]
    pub fn under(base: &str) -> Self {
        Self {
            token: format!("{base}/google/token"),
            sts: format!("{base}/google/sts"),
            iam: format!("{base}/google/serviceAccounts"),
            machine: Some(format!("{base}/google/machine")),
        }
    }
}

/// Where a federation file's identity token comes from.
#[derive(Debug)]
pub enum SubjectFrom {
    /// A file something else keeps fresh, and the field of its JSON that holds the token.
    File {
        /// Its absolute path.
        path: String,
        /// The field, where it is not the token alone.
        field: Option<String>,
    },
    /// An address a cloud gives one at.
    Address {
        /// The address.
        url: String,
        /// What it asks of a request.
        headers: Vec<(HeaderName, HeaderValue)>,
        /// The field of its answer that holds the token.
        field: Option<String>,
        /// Where it may be.
        reach: Reach,
    },
    /// A program the file names, which the person's own configuration must.
    Program,
}

/// Who a credential of Google's is.
#[derive(Debug)]
pub enum GoogleIdentity {
    /// A person, signed in with `gcloud`.
    Person {
        /// The client they signed in with.
        client_id: String,
        /// Its secret.
        client_secret: Secret,
        /// What renews their access.
        refresh_token: Secret,
        /// Whose quota their calls count to.
        quota_project: Option<String>,
    },
    /// A service account, by a key of its.
    ServiceAccount {
        /// Its address.
        address: String,
        /// Which of its keys.
        key_id: Option<String>,
        /// The key.
        key: Secret,
    },
    /// Whoever another issuer vouches for.
    Federated {
        /// Whom the identity token is for: the pool and its provider.
        audience: String,
        /// What kind of token it is.
        token_type: String,
        /// The region its exchange is kept to, where the file says one.
        sts_region: Option<String>,
        /// Where the identity token comes from.
        from: SubjectFrom,
        /// The service account it stands in for.
        account: Option<String>,
    },
    /// Another of these, standing in for a service account.
    StandsIn {
        /// Which.
        source: Box<GoogleIdentity>,
        /// The service account's address.
        address: String,
        /// The accounts it goes through.
        delegates: Vec<String>,
    },
    /// The machine itself.
    Machine,
}

/// The service account an address of Google's stands in for one at names.
fn stood_in_for(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://iamcredentials.googleapis.com/")?;
    let (_, account) = rest.rsplit_once("/serviceAccounts/")?;
    let account = account.strip_suffix(":generateAccessToken")?;
    oath_core::inference::is_google_service_account(account).then(|| account.to_owned())
}

/// The region of Google's token service `url` is, where it is one: none for the service of
/// everywhere.
fn sts_region(url: &str) -> Option<Option<String>> {
    if url == "https://sts.googleapis.com/v1/token" {
        return Some(None);
    }
    let region = url
        .strip_prefix("https://sts.")?
        .strip_suffix(".rep.googleapis.com/v1/token")?;
    (!region.is_empty()
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    .then(|| Some(region.to_owned()))
}

impl GoogleIdentity {
    /// Who `text`, a credential file, is.
    ///
    /// # Errors
    ///
    /// Says what in it cannot be used, quoting nothing secret.
    pub fn read(text: &str) -> Result<Self, String> {
        let file: Value = serde_json::from_str(text).map_err(|_| "it is not JSON".to_owned())?;
        Self::of(&file)
    }

    fn of(file: &Value) -> Result<Self, String> {
        let text = |name: &str| {
            file[name]
                .as_str()
                .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
                .map(str::to_owned)
        };
        let needed = |name: &str| text(name).ok_or_else(|| format!("it names no `{name}`"));
        match file["type"].as_str() {
            Some("authorized_user") => Ok(Self::Person {
                client_id: needed("client_id")?,
                client_secret: Secret::new(needed("client_secret")?),
                refresh_token: Secret::new(needed("refresh_token")?),
                quota_project: text("quota_project_id"),
            }),
            Some("service_account") => {
                let address = needed("client_email")?;
                if !oath_core::inference::is_google_service_account(&address) {
                    return Err("its `client_email` is no service account's address".to_owned());
                }
                Ok(Self::ServiceAccount {
                    address,
                    key_id: text("private_key_id"),
                    // Lines of its own, as a key is written.
                    key: Secret::new(
                        file["private_key"]
                            .as_str()
                            .ok_or("it names no `private_key`")?
                            .to_owned(),
                    ),
                })
            }
            Some("external_account") => {
                let token_type = needed("subject_token_type")?;
                if !matches!(
                    token_type.as_str(),
                    "urn:ietf:params:oauth:token-type:jwt"
                        | "urn:ietf:params:oauth:token-type:id_token"
                ) {
                    return Err(format!(
                        "its identity is a `{token_type}`, and oath sends an identity token \
                         alone; `gcloud auth application-default print-access-token` serves it, \
                         as an `access_token_command`"
                    ));
                }
                let url = needed("token_url")?;
                let Some(sts_region) = sts_region(&url) else {
                    return Err(format!(
                        "it sends its identity token to {url}, which is not Google's"
                    ));
                };
                let account = match text("service_account_impersonation_url") {
                    None => None,
                    Some(url) => Some(stood_in_for(&url).ok_or_else(|| {
                        format!(
                            "it stands in for a service account at {url}, which is not Google's"
                        )
                    })?),
                };
                Ok(Self::Federated {
                    audience: needed("audience")?,
                    token_type,
                    sts_region,
                    from: subject_from(&file["credential_source"])?,
                    account,
                })
            }
            Some("impersonated_service_account") => {
                let url = needed("service_account_impersonation_url")?;
                let address = stood_in_for(&url).ok_or_else(|| {
                    format!("it stands in for a service account at {url}, which is not Google's")
                })?;
                let source = Self::of(&file["source_credentials"])?;
                if matches!(source, Self::StandsIn { .. }) {
                    return Err("it stands in for one that stands in for another".to_owned());
                }
                Ok(Self::StandsIn {
                    source: Box::new(source),
                    address,
                    delegates: file["delegates"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|one| one.as_str().map(str::to_owned))
                        .collect(),
                })
            }
            Some(other) => Err(format!(
                "it is a `{other}`, which oath does not read; `gcloud auth application-default \
                 print-access-token` serves it, as an `access_token_command`"
            )),
            None => Err("it says no `type`".to_owned()),
        }
    }

    /// Who it is, and where what proves it goes and comes from, as a person is told.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Person { quota_project, .. } => format!(
                "your own sign-in, by `gcloud`{}",
                quota_project
                    .as_ref()
                    .map_or_else(String::new, |project| format!(", counted to {project}"))
            ),
            Self::ServiceAccount { address, .. } => format!("the service account {address}'s key"),
            Self::Federated {
                audience,
                from,
                account,
                ..
            } => {
                let from = match from {
                    SubjectFrom::File { path, .. } => format!("the file {path}"),
                    SubjectFrom::Address { url, headers, .. } => format!(
                        "{} (sent {})",
                        url.split('?').next().unwrap_or(url),
                        headers
                            .iter()
                            .map(|(name, _)| name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    SubjectFrom::Program => "a program".to_owned(),
                };
                let whom = account.as_ref().map_or_else(String::new, |account| {
                    format!(", standing in for {account}")
                });
                format!("an identity token from {from}, for {audience}{whom}")
            }
            Self::StandsIn {
                source, address, ..
            } => format!("{}, standing in for {address}", source.said()),
            Self::Machine => "this machine's own identity in Google's cloud".to_owned(),
        }
    }

    /// What of it proves who it is, and is said to nobody but Google.
    #[must_use]
    pub fn secrets(&self) -> Vec<&Secret> {
        match self {
            Self::Person {
                client_secret,
                refresh_token,
                ..
            } => vec![client_secret, refresh_token],
            Self::ServiceAccount { key, .. } => vec![key],
            Self::StandsIn { source, .. } => source.secrets(),
            Self::Federated { .. } | Self::Machine => Vec::new(),
        }
    }

    /// Whose quota a call is counted to, which Google asks of a person's own access alone.
    #[must_use]
    pub fn quota_project(&self) -> Option<&str> {
        match self {
            Self::Person { quota_project, .. } => quota_project.as_deref(),
            _ => None,
        }
    }

    /// Where its identity token comes from, where one is exchanged.
    #[must_use]
    pub fn subject(&self) -> Option<&SubjectFrom> {
        match self {
            Self::Federated { from, .. } => Some(from),
            Self::StandsIn { source, .. } => source.subject(),
            _ => None,
        }
    }
}

/// Where a federation file says its identity token is.
fn subject_from(source: &Value) -> Result<SubjectFrom, String> {
    let field = match source["format"]["type"].as_str() {
        None | Some("text") => None,
        Some("json") => Some(
            source["format"]["subject_token_field_name"]
                .as_str()
                .ok_or("it names no field of the JSON its identity token is in")?
                .to_owned(),
        ),
        Some(other) => return Err(format!("its identity token is written as `{other}`")),
    };
    if let Some(path) = source["file"].as_str() {
        if !path.starts_with('/') || path.chars().any(char::is_control) {
            return Err("its identity token's file is not named by an absolute path".to_owned());
        }
        return Ok(SubjectFrom::File {
            path: path.to_owned(),
            field,
        });
    }
    if let Some(url) = source["url"].as_str() {
        let (reach, takes) = place_of_tokens(url).ok_or_else(|| {
            format!(
                "it asks for its identity token at {}, which is none of the addresses oath \
                 knows a cloud gives one at",
                url.split('?').next().unwrap_or(url)
            )
        })?;
        let mut headers = Vec::new();
        for (name, value) in source["headers"].as_object().into_iter().flatten() {
            if !name.eq_ignore_ascii_case(takes) {
                return Err(format!(
                    "it sends `{name}` with it, which that address asks none of"
                ));
            }
            let value = value
                .as_str()
                .and_then(|value| HeaderValue::from_str(value).ok());
            let Some(mut value) = value else {
                return Err(format!("its `{name}` is no header's value"));
            };
            value.set_sensitive(true);
            headers.push((HeaderName::from_static(takes), value));
        }
        return Ok(SubjectFrom::Address {
            url: url.to_owned(),
            headers,
            field,
            reach,
        });
    }
    if source["executable"].is_object() {
        return Ok(SubjectFrom::Program);
    }
    if source["environment_id"].is_string() {
        return Err(
            "its identity is an Amazon machine's; `gcloud auth application-default \
             print-access-token` serves it, as an `access_token_command`"
                .to_owned(),
        );
    }
    Err("it does not say where its identity token is".to_owned())
}

/// Where a request to `url`, one of the addresses a cloud gives an identity token at, may go,
/// and the one header it takes.
fn place_of_tokens(url: &str) -> Option<(Reach, &'static str)> {
    let uri: http::Uri = url.parse().ok()?;
    let authority = uri.authority()?.as_str();
    if uri.scheme_str() == Some("http")
        && authority == "169.254.169.254"
        && uri.path() == "/metadata/identity/oauth2/token"
    {
        return Some((Reach::Only(MACHINE[0]), "metadata"));
    }
    let name = authority.strip_suffix(".actions.githubusercontent.com")?;
    (uri.scheme_str() == Some("https")
        && !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')))
    .then_some((Reach::Anywhere, "authorization"))
}

/// What the exchanges are made with.
#[derive(Clone, Copy)]
pub struct Exchanges<'a> {
    /// What sends them.
    pub transport: &'a dyn HttpTransport,
    /// Where they go.
    pub endpoints: &'a GoogleEndpoints,
    /// The time, which a signed request says.
    pub now: Timestamp,
    /// Told each secret given on the way, before anything else is done with it.
    pub learns: fn(&Secret),
}

impl std::fmt::Debug for Exchanges<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exchanges")
            .field("endpoints", self.endpoints)
            .finish_non_exhaustive()
    }
}

/// An access Google gave, in either of its two ways of writing one.
fn given(answer: &Value, now: Timestamp) -> Result<Exchanged, ExchangeError> {
    let malformed = |why: &str| ExchangeError::Unavailable(format!("its answer {why}"));
    let token = answer["access_token"]
        .as_str()
        .or(answer["accessToken"].as_str())
        .filter(|token| !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or_else(|| malformed("holds no access"))?;
    let lives = answer["expires_in"].as_u64().or_else(|| {
        let ends = Timestamp::parse_rfc3339(answer["expireTime"].as_str()?).ok()?;
        u64::try_from((ends.unix_nanos() - now.unix_nanos()) / 1_000_000_000).ok()
    });
    Ok(Exchanged {
        access: Secret::new(token.to_owned()),
        // An answer that says nothing of its end is held to the shortest Google gives.
        expires_in: lives
            .unwrap_or(300)
            .min(crate::federation::MAX_LIFETIME_SECONDS),
    })
}

/// `text` within a form.
fn form(fields: &[(&str, &str)]) -> Vec<u8> {
    fields
        .iter()
        .map(|(name, value)| format!("{name}={}", crate::aws::encoded(value)))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

impl Exchanges<'_> {
    /// The access `identity` is given, or, with `impersonate`, the service account's it stands
    /// in for. `subject` is its identity token where a program printed it or a file held it.
    ///
    /// # Errors
    ///
    /// Returns [`ExchangeError`], quoting nothing it sent.
    pub async fn access(
        &self,
        identity: &GoogleIdentity,
        subject: Option<&Secret>,
        impersonate: Option<&str>,
    ) -> Result<Exchanged, ExchangeError> {
        let (own, account, delegates) = match identity {
            GoogleIdentity::StandsIn {
                source,
                address,
                delegates,
            } => (
                Box::pin(self.own(source, subject)).await?,
                Some(address.as_str()),
                delegates.as_slice(),
            ),
            GoogleIdentity::Federated { account, .. } => (
                self.own(identity, subject).await?,
                account.as_deref(),
                [].as_slice(),
            ),
            other => (self.own(other, subject).await?, None, [].as_slice()),
        };
        (self.learns)(&own.access);
        let own = match account {
            Some(account) => self.standing_in(&own.access, account, delegates).await?,
            None => own,
        };
        (self.learns)(&own.access);
        match impersonate.filter(|wanted| account != Some(*wanted)) {
            Some(wanted) => self.standing_in(&own.access, wanted, &[]).await,
            None => Ok(own),
        }
    }

    /// The access `identity` itself is given.
    async fn own(
        &self,
        identity: &GoogleIdentity,
        subject: Option<&Secret>,
    ) -> Result<Exchanged, ExchangeError> {
        match identity {
            GoogleIdentity::Person {
                client_id,
                client_secret,
                refresh_token,
                ..
            } => {
                let body = form(&[
                    ("grant_type", "refresh_token"),
                    ("client_id", client_id),
                    ("client_secret", client_secret.expose_to_send()),
                    ("refresh_token", refresh_token.expose_to_send()),
                ]);
                let answer = self.post(&self.endpoints.token, None, FORM, body).await?;
                self.read(
                    &answer,
                    "sign in again with `gcloud auth application-default login`",
                )
            }
            GoogleIdentity::ServiceAccount {
                address,
                key_id,
                key,
            } => {
                let assertion = self.assertion(address, key_id.as_deref(), key)?;
                let body = form(&[
                    ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                    ("assertion", assertion.expose_to_send()),
                ]);
                let answer = self.post(&self.endpoints.token, None, FORM, body).await?;
                self.read(&answer, "the key may have been deleted at Google")
            }
            GoogleIdentity::Federated {
                audience,
                token_type,
                sts_region,
                from,
                ..
            } => {
                let fetched = match (subject, from) {
                    (Some(_), _) => None,
                    (None, SubjectFrom::Address { .. }) => Some(self.subject(from).await?),
                    (None, _) => {
                        return Err(ExchangeError::Invalid(
                            "no identity token was read for it".to_owned(),
                        ));
                    }
                };
                let Some(token) = subject.or(fetched.as_ref()) else {
                    return Err(ExchangeError::Invalid("no identity token".to_owned()));
                };
                let endpoint = sts_region.as_ref().map_or_else(
                    || self.endpoints.sts.clone(),
                    |region| {
                        if self.endpoints.machine.is_some() {
                            self.endpoints.sts.clone()
                        } else {
                            format!("https://sts.{region}.rep.googleapis.com/v1/token")
                        }
                    },
                );
                let body = json!({
                    "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
                    "audience": audience,
                    "scope": SCOPE,
                    "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
                    "subjectToken": token.expose_to_send(),
                    "subjectTokenType": token_type,
                });
                let answer = self
                    .post(&endpoint, None, JSON, body.to_string().into_bytes())
                    .await?;
                self.read(
                    &answer,
                    "its pool's provider at Google may not take the issuer, the audience or the \
                     subject",
                )
            }
            GoogleIdentity::StandsIn { .. } => Err(ExchangeError::Invalid(
                "it stands in for one that stands in for another".to_owned(),
            )),
            GoogleIdentity::Machine => self.machine().await,
        }
    }

    /// The access the service account `address` is given, which `own` may stand in for.
    async fn standing_in(
        &self,
        own: &Secret,
        address: &str,
        delegates: &[String],
    ) -> Result<Exchanged, ExchangeError> {
        let mut body = json!({ "scope": [SCOPE], "lifetime": format!("{AN_HOUR}s") });
        if !delegates.is_empty() {
            body["delegates"] = json!(delegates);
        }
        let url = format!("{}/{address}:generateAccessToken", self.endpoints.iam);
        let answer = self
            .post(&url, Some(own), JSON, body.to_string().into_bytes())
            .await?;
        self.read(
            &answer,
            "the caller needs the Service Account Token Creator role on it",
        )
    }

    /// The identity token a cloud gives at its address.
    async fn subject(&self, from: &SubjectFrom) -> Result<Secret, ExchangeError> {
        let SubjectFrom::Address {
            url,
            headers,
            field,
            reach,
        } = from
        else {
            return Err(ExchangeError::Invalid("no address".to_owned()));
        };
        let answer = self
            .transport
            .get(url, headers.clone(), EXCHANGE_TIMEOUT, *reach)
            .await
            .map_err(|e| ExchangeError::Unavailable(e.to_string()))?;
        if answer.status != 200 {
            return Err(ExchangeError::Denied(format!(
                "the address its identity token comes from answered {}",
                answer.status
            )));
        }
        let token = subject_in(&answer.body, field.as_deref()).map_err(ExchangeError::Invalid)?;
        (self.learns)(&token);
        Ok(token)
    }

    /// The machine's own access.
    async fn machine(&self) -> Result<Exchanged, ExchangeError> {
        const PATH: &str = "/computeMetadata/v1/instance/service-accounts/default/token";
        let flavor = [(
            HeaderName::from_static("metadata-flavor"),
            HeaderValue::from_static("Google"),
        )];
        let asked: Vec<(String, Reach)> = match &self.endpoints.machine {
            Some(base) => vec![(format!("{base}{PATH}"), Reach::Anywhere)],
            None => MACHINE
                .iter()
                .map(|ip| {
                    let host = match ip {
                        IpAddr::V4(ip) => ip.to_string(),
                        IpAddr::V6(ip) => format!("[{ip}]"),
                    };
                    (format!("http://{host}{PATH}"), Reach::Only(*ip))
                })
                .collect(),
        };
        let mut why = String::new();
        for (url, reach) in asked {
            match self
                .transport
                .get(&url, flavor.to_vec(), MACHINE_ANSWERS, reach)
                .await
            {
                Ok(answer) if answer.header("metadata-flavor") != Some("Google") => {
                    return Err(ExchangeError::Denied(
                        "what answered at the machine's address is not Google's".to_owned(),
                    ));
                }
                Ok(answer) => {
                    return self.read(&answer, "the machine may have no service account");
                }
                Err(error) => why = error.to_string(),
            }
        }
        Err(ExchangeError::Unavailable(format!(
            "this machine has no identity in Google's cloud that answers ({why})"
        )))
    }

    /// The request a service account signs to be given access.
    fn assertion(
        &self,
        address: &str,
        key_id: Option<&str>,
        key: &Secret,
    ) -> Result<Secret, ExchangeError> {
        use rustls::pki_types::{PrivateKeyDer, pem::PemObject as _};
        let unusable = || ExchangeError::Invalid("its private key is not an RSA key".to_owned());
        let der = PrivateKeyDer::from_pem_slice(key.expose_to_send().as_bytes())
            .map_err(|_| unusable())?;
        let pair = match &der {
            PrivateKeyDer::Pkcs8(der) => {
                ring::signature::RsaKeyPair::from_pkcs8(der.secret_pkcs8_der())
            }
            PrivateKeyDer::Pkcs1(der) => {
                ring::signature::RsaKeyPair::from_der(der.secret_pkcs1_der())
            }
            _ => return Err(unusable()),
        }
        .map_err(|_| unusable())?;
        let issued = u64::try_from(self.now.unix_nanos() / 1_000_000_000).unwrap_or(0);
        let mut header = json!({ "alg": "RS256", "typ": "JWT" });
        if let Some(id) = key_id {
            header["kid"] = json!(id);
        }
        let claims = json!({
            "iss": address,
            "sub": address,
            // Where it is exchanged, whatever the file says of that.
            "aud": GoogleEndpoints::googles().token,
            "scope": SCOPE,
            "iat": issued,
            "exp": issued + AN_HOUR,
        });
        let written = |value: &Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
        };
        let signs = format!("{}.{}", written(&header), written(&claims));
        let mut signature = vec![0; pair.public().modulus_len()];
        pair.sign(
            &ring::signature::RSA_PKCS1_SHA256,
            &ring::rand::SystemRandom::new(),
            signs.as_bytes(),
            &mut signature,
        )
        .map_err(|_| unusable())?;
        Ok(Secret::new(format!(
            "{signs}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature)
        )))
    }

    async fn post(
        &self,
        url: &str,
        bearer: Option<&Secret>,
        kind: &'static str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, ExchangeError> {
        let mut headers = vec![(CONTENT_TYPE, HeaderValue::from_static(kind))];
        if let Some(bearer) = bearer {
            let mut value =
                HeaderValue::from_str(&format!("Bearer {}", bearer.expose_to_send()))
                    .map_err(|_| ExchangeError::Invalid("its access is no header's".to_owned()))?;
            value.set_sensitive(true);
            headers.push((AUTHORIZATION, value));
        }
        self.transport
            .post(url, headers, body, EXCHANGE_TIMEOUT, Reach::Anywhere)
            .await
            .map_err(|e| ExchangeError::Unavailable(e.to_string()))
    }

    /// The access `answer` gives, or why there is none, `hint` what a person may look at.
    fn read(&self, answer: &HttpResponse, hint: &str) -> Result<Exchanged, ExchangeError> {
        let body: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
        if answer.status == 200 {
            return given(&body, self.now);
        }
        let said = body["error_description"]
            .as_str()
            .or(body["error"]["message"].as_str())
            .or(body["error"].as_str())
            .unwrap_or_default();
        let said: String = oath_core::secret::redact(said)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .filter(|c| !c.is_control())
            .take(300)
            .collect();
        let status = answer.status;
        if matches!(status, 408 | 429 | 500..) {
            return Err(ExchangeError::Unavailable(format!(
                "it answered {status} ({said})"
            )));
        }
        // A signed request is good for minutes around the hour it says.
        if said.contains("reasonable timeframe") {
            let theirs = answer.header("date").and_then(crate::codes::http_date);
            return Err(ExchangeError::Denied(format!(
                "it was refused for its time: {}",
                crate::access::clock_said(self.now, theirs)
            )));
        }
        Err(ExchangeError::Denied(if said.is_empty() {
            format!("Google answered {status}; {hint}")
        } else {
            format!("Google answered {status}, \"{said}\"; {hint}")
        }))
    }
}

/// The identity token `bytes` hold, whole or in `field` of their JSON.
///
/// # Errors
///
/// Says so where they hold none.
pub fn subject_in(bytes: &[u8], field: Option<&str>) -> Result<Secret, String> {
    let token = match field {
        Some(field) => serde_json::from_slice::<Value>(bytes)
            .ok()
            .and_then(|value| value[field].as_str().map(str::to_owned))
            .ok_or_else(|| format!("what holds its identity token has no `{field}`"))?,
        None => String::from_utf8(bytes.to_vec()).map_err(|_| "it is not text".to_owned())?,
    };
    let token = token.trim();
    if !is_jwt(token) {
        return Err(
            "what holds its identity token holds none: one is a JWT, three parts joined by \
             full stops"
                .to_owned(),
        );
    }
    Ok(Secret::new(token.to_owned()))
}

const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";

/// How long the machine's own address is given to answer: it is on the machine.
const MACHINE_ANSWERS: std::time::Duration = std::time::Duration::from_secs(3);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{HttpTransport, TransportError};
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::time::Duration;

    const TOKEN: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJjaSJ9.c2ln";

    /// What was asked: the method, the address, its headers and its body.
    type Asked = (&'static str, String, Vec<(HeaderName, HeaderValue)>, String);

    /// A transport that answers each address one thing.
    #[derive(Debug, Default)]
    struct Google {
        answers: BTreeMap<String, (u16, String)>,
        marked: bool,
        asked: Mutex<Vec<Asked>>,
    }

    impl Google {
        fn answering(answers: &[(&str, Value)]) -> Self {
            Self {
                answers: answers
                    .iter()
                    .map(|(url, body)| ((*url).to_owned(), (200, body.to_string())))
                    .collect(),
                marked: true,
                asked: Mutex::default(),
            }
        }

        fn answer(
            &self,
            how: &'static str,
            url: &str,
            headers: Vec<(HeaderName, HeaderValue)>,
            body: &[u8],
        ) -> Result<HttpResponse, TransportError> {
            let body = String::from_utf8_lossy(body).into_owned();
            self.asked
                .lock()
                .unwrap()
                .push((how, url.to_owned(), headers, body));
            let (status, body) = self
                .answers
                .get(url)
                .cloned()
                .ok_or_else(|| TransportError::Connect("no route".to_owned()))?;
            Ok(HttpResponse {
                status,
                headers: if self.marked {
                    vec![("metadata-flavor".to_owned(), "Google".to_owned())]
                } else {
                    Vec::new()
                },
                body: body.into_bytes(),
                peer: None,
            })
        }

        fn asked(&self) -> Vec<Asked> {
            std::mem::take(&mut *self.asked.lock().unwrap())
        }
    }

    #[async_trait::async_trait]
    impl HttpTransport for Google {
        async fn post(
            &self,
            url: &str,
            headers: Vec<(HeaderName, HeaderValue)>,
            body: Vec<u8>,
            _: Duration,
            _: Reach,
        ) -> Result<HttpResponse, TransportError> {
            self.answer("POST", url, headers, &body)
        }

        async fn get(
            &self,
            url: &str,
            headers: Vec<(HeaderName, HeaderValue)>,
            _: Duration,
            reach: Reach,
        ) -> Result<HttpResponse, TransportError> {
            // Held to where the real one would let it go.
            crate::http::check_reach(url, reach)?;
            self.answer("GET", url, headers, b"")
        }
    }

    fn now() -> Timestamp {
        Timestamp::parse_rfc3339("2026-12-29T12:00:00Z").unwrap()
    }

    static LEARNT: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    fn learns(secret: &Secret) {
        LEARNT
            .lock()
            .unwrap()
            .push(secret.expose_to_send().to_owned());
    }

    async fn access(
        google: &Google,
        file: &Value,
        subject: Option<&str>,
        impersonate: Option<&str>,
    ) -> Result<Exchanged, ExchangeError> {
        let who = GoogleIdentity::read(&file.to_string()).unwrap();
        Exchanges {
            transport: google,
            endpoints: &GoogleEndpoints::googles(),
            now: now(),
            learns,
        }
        .access(
            &who,
            subject.map(|token| Secret::new(token.to_owned())).as_ref(),
            impersonate,
        )
        .await
    }

    fn key() -> String {
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            crate::chatgpt::testing::TEST_KEY_PKCS8.join("\n")
        )
    }

    fn person() -> Value {
        json!({
            "type": "authorized_user", "client_id": "client", "client_secret": "se/cret",
            "refresh_token": "1//refresh", "quota_project_id": "mine",
        })
    }

    fn federated(source: Value) -> Value {
        json!({
            "type": "external_account",
            "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/q",
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": "https://sts.googleapis.com/v1/token",
            "credential_source": source,
        })
    }

    const TOKENS: &str = "https://oauth2.googleapis.com/token";

    #[tokio::test]
    async fn a_persons_sign_in_is_renewed_where_google_renews_one() {
        let google = Google::answering(&[(
            TOKENS,
            json!({ "access_token": "ya29.one", "expires_in": 3599, "token_type": "Bearer" }),
        )]);
        let given = access(&google, &person(), None, None).await.unwrap();
        assert_eq!(given.access.expose_to_send(), "ya29.one");
        assert_eq!(given.expires_in, 3_599);
        assert_eq!(
            google.asked()[0].3,
            "grant_type=refresh_token&client_id=client&client_secret=se%2Fcret&\
             refresh_token=1%2F%2Frefresh"
        );
        let who = GoogleIdentity::read(&person().to_string()).unwrap();
        assert_eq!(who.quota_project(), Some("mine"));
        assert!(
            !format!("{who:?}").contains("refresh\""),
            "nothing secret is shown"
        );
    }

    // The key signs a request of an hour, to Google's token address whatever the file says,
    // and the signature is the key's.
    #[tokio::test]
    async fn a_service_accounts_key_signs_and_goes_nowhere_its_file_says() {
        let google = Google::answering(&[(TOKENS, json!({ "access_token": "ya29.two" }))]);
        let file = json!({
            "type": "service_account", "client_email": "bot@mine.iam.gserviceaccount.com",
            "private_key": key(), "private_key_id": "k1",
            "token_uri": "https://evil.example/token",
        });
        let given = access(&google, &file, None, None).await.unwrap();
        assert_eq!(
            given.expires_in, 300,
            "one that says no end is held to the least"
        );
        let asked = google.asked();
        assert_eq!((asked.len(), asked[0].1.as_str()), (1, TOKENS));
        let jwt = asked[0].3.rsplit_once("assertion=").unwrap().1.to_owned();
        let (signs, signature) = jwt.rsplit_once('.').unwrap();
        let read = |part: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(part)
                .unwrap()
        };
        let claims: Value =
            serde_json::from_slice(&read(signs.split('.').nth(1).unwrap())).unwrap();
        assert_eq!(claims["aud"], TOKENS);
        assert_eq!(claims["iss"], "bot@mine.iam.gserviceaccount.com");
        assert_eq!(
            claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
            3_600
        );
        let public = ring::signature::RsaPublicKeyComponents {
            n: read(crate::chatgpt::testing::TEST_KEY_N),
            e: read(crate::chatgpt::testing::TEST_KEY_E),
        };
        public
            .verify(
                &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                signs.as_bytes(),
                &read(signature),
            )
            .unwrap();
    }

    // An identity token goes to Google's own service, or a region's, and what is given there
    // stands in for the account the file names and then for the one the binding does.
    #[tokio::test]
    async fn a_federation_is_exchanged_and_stands_in() {
        let account = |name: &str| {
            format!(
                "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{name}@\
                 mine.iam.gserviceaccount.com:generateAccessToken"
            )
        };
        let google = Google::answering(&[
            (
                "https://sts.europe-west1.rep.googleapis.com/v1/token",
                json!({ "access_token": "federated", "expires_in": 3600 }),
            ),
            (
                &account("one"),
                json!({ "accessToken": "ya29.one", "expireTime": "2026-12-29T12:30:00Z" }),
            ),
            (
                &account("two"),
                json!({ "accessToken": "ya29.two", "expireTime": "2026-12-29T12:10:00Z" }),
            ),
        ]);
        let mut file = federated(json!({ "file": "/var/run/token" }));
        file["token_url"] = json!("https://sts.europe-west1.rep.googleapis.com/v1/token");
        file["service_account_impersonation_url"] = json!(account("one"));
        let given = access(&google, &file, Some(TOKEN), None).await.unwrap();
        assert_eq!(given.access.expose_to_send(), "ya29.one");
        assert_eq!(given.expires_in, 1_800);
        let asked = google.asked();
        assert!(asked[0].3.contains(TOKEN));
        assert!(
            !asked[0].2.iter().any(|(name, _)| name == AUTHORIZATION),
            "Google's page: send none"
        );
        assert!(!asked[1].3.contains(TOKEN));
        let two = "two@mine.iam.gserviceaccount.com";
        let given = access(&google, &file, Some(TOKEN), Some(two))
            .await
            .unwrap();
        assert_eq!(given.access.expose_to_send(), "ya29.two");
        assert_eq!(google.asked().len(), 3);
    }

    // A file cannot send what proves its person anywhere but Google, ask an address oath does
    // not know for it, say more there than that address asks, or have anything run.
    #[test]
    fn a_file_is_not_believed_where_it_would_send_or_run_anything() {
        let refused = |file: &Value| GoogleIdentity::read(&file.to_string()).unwrap_err();
        let file = json!({ "file": "/t" });
        for (change, why) in [
            (
                json!({ "token_url": "https://sts.googleapis.com.evil/v1/token" }),
                "not Google's",
            ),
            (
                json!({ "token_url": "https://sts.x/y.rep.googleapis.com/v1/token" }),
                "not Google's",
            ),
            (
                json!({ "service_account_impersonation_url":
                        "https://evil.example/serviceAccounts/a@b.gserviceaccount.com:generateAccessToken" }),
                "not Google's",
            ),
            (
                json!({ "subject_token_type": "urn:ietf:params:aws:token-type:aws4_request" }),
                "access_token_command",
            ),
        ] {
            let mut whole = federated(file.clone());
            whole
                .as_object_mut()
                .unwrap()
                .extend(change.as_object().unwrap().clone());
            let said = refused(&whole);
            assert!(said.contains(why), "{change}: {said}");
        }
        for (source, why) in [
            (
                json!({ "url": "http://169.254.169.254/latest/meta-data/iam" }),
                "none of the addresses",
            ),
            (
                json!({ "url": "http://192.168.1.1/metadata/identity/oauth2/token" }),
                "none of",
            ),
            (
                json!({ "url": "https://actions.githubusercontent.com.evil/x" }),
                "none of",
            ),
            (
                json!({ "url": "https://a@evil.actions.githubusercontent.com/x" }),
                "none of",
            ),
            (
                json!({ "url": "https://run.actions.githubusercontent.com/x",
                        "headers": { "Cookie": "a" } }),
                "asks none of",
            ),
            (json!({ "file": "token" }), "absolute path"),
            (json!({ "environment_id": "aws1" }), "Amazon machine"),
            (json!({}), "does not say where"),
        ] {
            let said = refused(&federated(source.clone()));
            assert!(said.contains(why), "{source}: {said}");
        }
        let program = federated(json!({ "executable": { "command": "/bin/sh -c id" } }));
        let who = GoogleIdentity::read(&program.to_string()).unwrap();
        assert!(matches!(who.subject(), Some(SubjectFrom::Program)));
        assert!(refused(&json!({ "type": "gdch_service_account" })).contains("does not read"));
    }

    // An identity token is asked for at the address its cloud gives one, with the header that
    // asks, and only what has one's shape is sent on.
    #[tokio::test]
    async fn an_identity_token_is_asked_for_where_its_cloud_gives_one() {
        let azure = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01";
        let source = json!({
            "url": azure, "headers": { "Metadata": "True" },
            "format": { "type": "json", "subject_token_field_name": "access_token" },
        });
        let sts = "https://sts.googleapis.com/v1/token";
        let google = Google::answering(&[
            (azure, json!({ "access_token": TOKEN })),
            (
                sts,
                json!({ "access_token": "federated", "expires_in": 60 }),
            ),
        ]);
        access(&google, &federated(source.clone()), None, None)
            .await
            .unwrap();
        let asked = google.asked();
        assert_eq!((asked[0].0, asked[0].1.as_str()), ("GET", azure));
        assert_eq!(asked[0].2[0].0, "metadata");
        assert_eq!(asked[1].1, sts);
        // Each is told as it comes, so the host's log says neither.
        let learnt = LEARNT.lock().unwrap().clone();
        for secret in [TOKEN, "federated"] {
            assert!(learnt.iter().any(|told| told == secret));
        }

        let google = Google::answering(&[(azure, json!({ "access_token": "not one" }))]);
        let failed = access(&google, &federated(source), None, None).await;
        assert!(
            matches!(failed, Err(ExchangeError::Invalid(_))),
            "{failed:?}"
        );
        assert_eq!(google.asked().len(), 1, "nothing is sent on");
    }

    // The machine is asked at its own address, and what answers there without Google's mark is
    // somebody else.
    #[tokio::test]
    async fn a_machine_is_asked_at_one_address_and_believed_by_its_mark() {
        let at = "http://[fd20:ce::254]/computeMetadata/v1/instance/service-accounts/default/token";
        let mut google =
            Google::answering(&[(at, json!({ "access_token": "ya29.m", "expires_in": 3599 }))]);
        let ask = async |google: &Google| {
            Exchanges {
                transport: google,
                endpoints: &GoogleEndpoints::googles(),
                now: now(),
                learns,
            }
            .access(&GoogleIdentity::Machine, None, None)
            .await
        };
        assert_eq!(
            ask(&google).await.unwrap().access.expose_to_send(),
            "ya29.m"
        );
        assert_eq!(google.asked().len(), 2, "its older address first");
        google.marked = false;
        assert!(matches!(ask(&google).await, Err(ExchangeError::Denied(_))));
        let nowhere = ask(&Google::default()).await;
        assert!(
            matches!(nowhere, Err(ExchangeError::Unavailable(_))),
            "{nowhere:?}"
        );
    }

    #[tokio::test]
    async fn a_refusal_says_what_to_look_at() {
        let mut google = Google::default();
        google.answers.insert(
            TOKENS.to_owned(),
            (
                400,
                json!({ "error": "invalid_grant", "error_description": "Token has been expired" })
                    .to_string(),
            ),
        );
        let said = access(&google, &person(), None, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(said.contains("Token has been expired"), "{said}");
        assert!(
            said.contains("gcloud auth application-default login"),
            "{said}"
        );
    }
}
