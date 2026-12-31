//! A session of Amazon's, printed by a program of the person's, as each request is signed with
//! it.
//!
//! Amazon's own tools print a session in one form, `credential_process`, whichever way it was
//! come by: a profile's keys, a sign-in, a role, a machine's own. oath runs that and none of
//! those itself. What is printed is kept in memory alone, until it nears its end or Amazon says
//! it is good no more; the key and the token are scrubbed from the host's log by value.

use std::sync::Arc;

use oath_core::inference::{CredentialSource, TokenCommand};
use oath_core::secret::Secret;
use oath_core::time::Timestamp;
use oath_execution::credential::remember_handed_out;
use oath_inference::aws::{Session, SessionSource};
use oath_inference::credential::TokenError;

use super::{CloudIdentities, CloudIdentity, From, Way};
use crate::sign_in::{self, unix_seconds};

/// The most of a session's last time that is not used, in seconds.
///
/// **Provisional**: what Amazon's own clients leave.
const LEFT_SECONDS: i64 = 5 * 60;

/// How long a session that says no end is used before the program is asked again, in seconds.
///
/// **Provisional**: a key that does not end may still be changed or taken away.
const NO_END_SECONDS: i64 = 60 * 60;

/// What is kept: a session, and until when it is used, in Unix seconds.
type Kept = Arc<tokio::sync::Mutex<Option<(i64, Arc<Session>)>>>;

/// One binding's session, as its deployment's adapter asks for it.
#[derive(Debug, Clone)]
pub struct AmazonSessions {
    identity: CloudIdentity,
    command: TokenCommand,
    kept: Kept,
}

impl CloudIdentities {
    /// The sessions the binding `binding` names by `source`.
    ///
    /// # Errors
    ///
    /// Says why, for a source that signs nothing.
    pub fn sessions(
        &self,
        binding: &str,
        source: &CredentialSource,
    ) -> Result<AmazonSessions, String> {
        let CredentialSource::AwsCommand(command) = source else {
            return Err("the binding signs no request".to_owned());
        };
        Ok(AmazonSessions {
            identity: CloudIdentity {
                host: self.clone(),
                binding: binding.to_owned(),
                way: Way::Kept {
                    from: From::Program(command.clone()),
                    kept: Arc::default(),
                },
            },
            command: command.clone(),
            kept: Kept::default(),
        })
    }
}

/// The session `printed` holds, and when it ends where it says.
///
/// # Errors
///
/// Says what it is instead, quoting nothing of it.
fn session_in(printed: &Secret) -> Result<(Session, Option<i64>), String> {
    const FORM: &str =
        "a session as `aws configure export-credentials --format process` prints one";
    let said: serde_json::Value = serde_json::from_str(printed.expose_to_send())
        .map_err(|_| format!("what is not JSON: it prints {FORM}"))?;
    if said["Version"] != 1 {
        return Err(format!("JSON whose `Version` is not 1: it prints {FORM}"));
    }
    let text = |name: &str| {
        said[name]
            .as_str()
            .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic()))
            .map(str::to_owned)
    };
    let needed = |name: &str| text(name).ok_or_else(|| format!("JSON with no `{name}`"));
    let ends = match said["Expiration"].as_str() {
        None => None,
        Some(at) => Some(unix_seconds(
            Timestamp::parse_rfc3339(at).map_err(|_| "an `Expiration` that is no time")?,
        )),
    };
    Ok((
        Session {
            access_key_id: needed("AccessKeyId")?,
            secret_access_key: Secret::new(needed("SecretAccessKey")?),
            session_token: text("SessionToken").map(Secret::new),
        },
        ends,
    ))
}

impl AmazonSessions {
    /// The session held, or the one its program prints now.
    async fn current(&self) -> Result<Arc<Session>, TokenError> {
        let mut kept = self.kept.lock().await;
        let now = self.identity.now();
        if let Some((until, session)) = kept.as_ref()
            && now < *until
        {
            return Ok(Arc::clone(session));
        }
        *kept = None;
        let printed = self.identity.printed_text(&self.command).await?;
        let (session, ends) = session_in(&printed).map_err(|why| {
            self.identity.wrong(format!(
                "`{}` printed {why}",
                self.command.command.first().map_or("", String::as_str)
            ))
        })?;
        remember_handed_out(&session.secret_access_key);
        if let Some(token) = &session.session_token {
            remember_handed_out(token);
        }
        let now = self.identity.now();
        if ends.is_some_and(|ends| ends <= now) {
            return Err(self.identity.wrong(
                "the session its program prints has ended; sign in again, as with `aws sso login`",
            ));
        }
        let until = ends.map_or(now.saturating_add(NO_END_SECONDS), |ends| {
            ends.saturating_sub(((ends - now) / 4).min(LEFT_SECONDS))
        });
        let session = Arc::new(session);
        *kept = Some((until, Arc::clone(&session)));
        Ok(session)
    }
}

#[async_trait::async_trait]
impl SessionSource for AmazonSessions {
    /// Its program runs to its end though the call that asked is stopped: one that renews a
    /// sign-in part way through would leave it spent and not saved.
    async fn session(&self) -> Result<Arc<Session>, TokenError> {
        let this = self.clone();
        sign_in::to_its_end(async move { this.current().await })
            .await
            .map_err(|why| self.identity.later(why))?
    }

    async fn refused(&self, session: &Session) {
        let mut kept = self.kept.lock().await;
        if kept
            .as_ref()
            .is_some_and(|(_, held)| held.access_key_id == session.access_key_id)
        {
            *kept = None;
        }
    }

    fn now(&self) -> Timestamp {
        self.identity.host.clock.now()
    }
}
