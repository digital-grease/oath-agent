//! Where the egress gateway learns a name's addresses and opens a
//! connection to an address it checked.
//!
//! Production has one of each, [`SystemResolver`] and [`DirectConnector`]:
//! the host's resolver, asked only for a name the process may connect to,
//! and a plain TCP connection to the address the gateway checked. Neither is
//! a security boundary: the destination check and the address check
//! (`super::address`) run on whatever a resolver answers, before a connector
//! is asked for anything.
//!
//! A test's own resolver and connector (`super::seam`) exist only in a test
//! build: under `cfg(test)`, or the `egress-test-seam` feature, which only
//! this crate's own tests turn on. They let a test reach a loopback server
//! through the unchanged address policy by naming a public address the
//! test's connector maps to it, so no build that serves a person can dial
//! anything but the address it checked.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::TcpStream;

/// A name's addresses.
#[async_trait]
pub trait Resolver: Send + Sync + std::fmt::Debug {
    /// Every address `name` has, for a connection on `port`.
    ///
    /// # Errors
    ///
    /// Returns the lookup's failure.
    async fn resolve(&self, name: &str, port: u16) -> io::Result<Vec<IpAddr>>;
}

/// A connection to an address the gateway checked.
#[async_trait]
pub trait Connector: Send + Sync + std::fmt::Debug {
    /// Connect to `address`, within `timeout`.
    ///
    /// # Errors
    ///
    /// Returns the connection's failure.
    async fn connect(&self, address: SocketAddr, timeout: Duration) -> io::Result<TcpStream>;
}

/// The host's resolver, through the C library's `getaddrinfo`, as every
/// other program on the host resolves.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

#[async_trait]
impl Resolver for SystemResolver {
    async fn resolve(&self, name: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        let addresses = tokio::net::lookup_host((name, port)).await?;
        let mut out: Vec<IpAddr> = Vec::new();
        for address in addresses {
            if !out.contains(&address.ip()) {
                out.push(address.ip());
            }
        }
        Ok(out)
    }
}

/// A TCP connection to the address given, and no other.
#[derive(Debug, Clone, Copy, Default)]
pub struct DirectConnector;

#[async_trait]
impl Connector for DirectConnector {
    async fn connect(&self, address: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        tokio::time::timeout(timeout, TcpStream::connect(address))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the connection timed out"))?
    }
}
