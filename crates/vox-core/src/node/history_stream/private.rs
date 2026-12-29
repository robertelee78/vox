//! Native private page admission contract.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::oneshot;

use super::pull::PrivateOwed;
use super::RequestId;
use crate::hash::Digest32;
use crate::node::actor::private_exchange::ReceivedPage;
use crate::node::history_budget::{BufferCharge, Job};
use crate::node::history_demand::PrivatePlan;
use crate::node::sessionstream::scoped;

/// What the native admission made of a page.
pub(crate) enum Delivered {
    /// A saved private request's actual native result and bounded receipt.
    Archive(
        crate::node::history_demand::Bounds,
        PrivatePlan,
        ReceivedPage,
    ),
}

/// One private page for native admission, with its original saved-request capability if any.
pub(crate) struct PrivatePage {
    pub(crate) room: Digest32,
    pub(crate) instance: Arc<crate::node::channel::RoomLock>,
    pub(crate) peer: Digest32,
    pub(crate) serial: u64,
    pub(crate) ask: scoped::Ask,
    pub(crate) wire: Vec<u8>,
    pub(crate) job: Job,
    pub(crate) charge: BufferCharge,
    pub(crate) archive: (RequestId, PrivateOwed),
    pub(crate) answer: oneshot::Sender<std::result::Result<Delivered, String>>,
}

/// Where a loop hands its private pages (the actor's native private admission).
pub(crate) type PrivateSink =
    Arc<dyn Fn(PrivatePage) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;
