//! A test's resolver and connector, compiled only into a test build
//! (`cfg(test)`, or the `egress-test-seam` feature this crate's own tests
//! turn on), never into one that serves a person.
//!
//! The address policy is not here and cannot be replaced: a test reaches a
//! loopback server by having its resolver answer a public address and its
//! connector map that one checked address to the server. The gateway's
//! checks run unchanged on what the resolver answers; the connector refuses
//! every address it was not given, so no test dials anything else, the
//! internet included.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::TcpStream;

use super::resolve::{Connector, Resolver};

/// A resolver answering from a script: each name's answers in turn, the
/// last repeated, so a test can make a name's second resolution differ from
/// its first. Every question is kept.
#[derive(Debug, Default)]
pub struct ScriptedResolver {
    answers: Mutex<BTreeMap<String, Vec<Vec<IpAddr>>>>,
    asked: Mutex<Vec<String>>,
}

impl ScriptedResolver {
    /// A resolver that knows no name.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `name` answers `answers`, one resolution after another.
    #[must_use]
    pub fn answering(self, name: &str, answers: Vec<Vec<IpAddr>>) -> Self {
        self.answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(name.to_owned(), answers);
        self
    }

    /// Every name it was asked, in order.
    #[must_use]
    pub fn asked(&self) -> Vec<String> {
        self.asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl Resolver for ScriptedResolver {
    async fn resolve(&self, name: &str, _port: u16) -> io::Result<Vec<IpAddr>> {
        self.asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(name.to_owned());
        let mut answers = self
            .answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(script) = answers.get_mut(name) else {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no such name"));
        };
        let answer = if script.len() > 1 {
            script.remove(0)
        } else {
            script.first().cloned().unwrap_or_default()
        };
        Ok(answer)
    }
}

/// A connector that dials, for each address it was given, the server a
/// test stands there, and refuses every other address without dialling it.
/// Every address it was asked for is kept.
#[derive(Debug, Default)]
pub struct MappedConnector {
    servers: BTreeMap<SocketAddr, SocketAddr>,
    asked: Mutex<Vec<SocketAddr>>,
}

impl MappedConnector {
    /// A connector that dials nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A connection to `address` reaches `server`.
    #[must_use]
    pub fn standing(mut self, address: SocketAddr, server: SocketAddr) -> Self {
        self.servers.insert(address, server);
        self
    }

    /// Every address it was asked to connect to, in order.
    #[must_use]
    pub fn asked(&self) -> Vec<SocketAddr> {
        self.asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl Connector for MappedConnector {
    async fn connect(&self, address: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        self.asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(address);
        let Some(server) = self.servers.get(&address) else {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "no test server stands at this address",
            ));
        };
        tokio::time::timeout(timeout, TcpStream::connect(server))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the connection timed out"))?
    }
}
