//! **What an anchor field resolves to** (ADR-032 AN-6, AN-8, AN-9): `<fingerprint>@<address>`,
//! checked as input and authenticated when the room dials it, or a host name and port, whose
//! every advertised identity is proved at its numeric endpoint. Nothing is saved and nothing is
//! searched for. The daemon resolves its anchor field this way on the account's socket, and an
//! embedded node (ADR-057 IO-21; it offers the field and no search, IO-14) on its own.

use crate::error::{Error, Result};
use crate::nat::bootstrap::{BootstrapNode, BootstrapSet};
use crate::nat::multiaddr::EndpointList;
use crate::node::network::NodeNet;

use super::{MemberDialer, NodeHandle};

/// Resolve one anchor field's `input` on `net`'s socket.
///
/// # Errors
/// Malformed input, an address that did not resolve within 3 s, or (for a host and port) no
/// anchor verified there within 20 s, each in words.
pub(crate) async fn resolve(
    net: &NodeNet,
    input: &str,
) -> std::result::Result<BootstrapSet, String> {
    let input = input.trim();
    if !input.contains('@') {
        return lookup(net, input).await.map_err(|error| error.to_string());
    }
    let checked = input.to_owned();
    let node = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::task::spawn_blocking(move || crate::node::link::parse_anchor_spec(&checked)),
    )
    .await
    .map_err(|_| "anchor address resolution did not finish within 3 seconds".to_owned())?
    .map_err(|error| error.to_string())?
    .map_err(|error| error.to_string())?;
    let mut anchors = BootstrapSet::new();
    anchors.add(node).map_err(|error| error.to_string())?;
    Ok(anchors)
}

/// A host and port: every identity it advertises, each proved at its numeric endpoint.
async fn lookup(net: &NodeNet, input: &str) -> Result<BootstrapSet> {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let resolve = input.to_owned();
        let addresses =
            tokio::task::spawn_blocking(move || crate::node::link::parse_anchor_addrs(&resolve))
                .await
                .map_err(|error| {
                    Error::Handshake(format!("anchor address lookup stopped: {error}"))
                })??;
        let mut errors = Vec::new();
        for (endpoint, address) in addresses
            .iter()
            .filter_map(|endpoint| endpoint.socket_addr().map(|address| (*endpoint, address)))
            .take(8)
        {
            match net
                .manager()
                .endpoint()
                .shared()
                .lookup_anchors(address)
                .await
            {
                Ok(ids) => {
                    let mut anchors = BootstrapSet::new();
                    for id in ids {
                        anchors.add(BootstrapNode::new(id, EndpointList::new(vec![endpoint])?)?)?;
                    }
                    return Ok(anchors);
                }
                Err(error) => errors.push(format!("{address}: {error}")),
            }
        }
        Err(Error::Handshake(format!(
            "no anchor was verified at {input}: {}",
            errors.join("; ")
        )))
    })
    .await
    .map_err(|_| {
        Error::Handshake("anchor lookup did not finish within 20 s; nothing was added".into())
    })?
}

impl NodeHandle {
    /// Resolve an anchor field's `input` on this node's own socket, as the daemon resolves its
    /// field (ADR-032 AN-6): what an embedded node's New Room and room anchors take.
    ///
    /// # Errors
    /// The node is not networked or has stopped, or the input does not resolve, in words.
    pub async fn resolve_anchor_choices(
        &self,
        input: &str,
    ) -> std::result::Result<BootstrapSet, String> {
        let MemberDialer(dialer) = self
            .member_dialer()
            .await
            .map_err(|error| error.to_string())?;
        resolve(&dialer.net, input).await
    }
}
