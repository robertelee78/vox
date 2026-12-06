//! Request ownership belongs to the actual authenticated stream, never to a startup boolean.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use vox_core::error::{Error, IpcHandshake, Result};
use vox_core::node::daemonipc::{DaemonClient, DaemonFrame, DaemonRequest, NodeInfo, Refusal};
use vox_core::node::ipc::{IpcClient, NodeConnector, NodeSocket};
use vox_core::node::paths::Account;

#[cfg(target_os = "linux")]
use crate::app::AppError;

#[derive(Debug)]
pub(crate) struct AccountClient {
    daemon: DaemonClient,
    context: Arc<AccountConnector>,
    first: bool,
    broken: bool,
}

#[derive(Debug)]
struct AccountConnector {
    account: Account,
}

// Metadata is readable, but no mutable raw-client escape can bypass request admission.
impl std::ops::Deref for AccountClient {
    type Target = DaemonClient;

    fn deref(&self) -> &Self::Target {
        &self.daemon
    }
}

#[cfg(target_os = "linux")]
fn connection_error(error: AppError) -> Error {
    match error {
        AppError::Core(error) => error,
        error => Error::Ipc(IpcHandshake::Refused {
            reason: format!("local daemon authority check refused; no request sent: {error}"),
        }),
    }
}

pub(crate) fn connector(account: Account) -> Arc<dyn NodeConnector> {
    Arc::new(AccountConnector { account })
}

impl AccountClient {
    /// Authenticate a connection without starting, attaching or unlocking anything.
    pub(crate) async fn open(account: &Account, waiting: Option<fn()>) -> Result<Self> {
        Self::open_context(
            Arc::new(AccountConnector {
                account: account.clone(),
            }),
            waiting,
        )
        .await
    }

    async fn open_context(context: Arc<AccountConnector>, waiting: Option<fn()>) -> Result<Self> {
        let socket = context.account.socket();
        let greeting = DaemonClient::observe_held(&socket);
        tokio::pin!(greeting);
        let observed = if let Some(waiting) = waiting {
            match tokio::time::timeout(vox_core::node::profile::LOCK_PATIENCE, &mut greeting).await
            {
                Ok(observed) => observed,
                Err(_) => {
                    waiting();
                    greeting.await
                }
            }
        } else {
            greeting.await
        }?;
        Ok(Self {
            daemon: observed.into_client()?,
            context,
            first: true,
            broken: false,
        })
    }

    async fn admission(&self) -> Result<Option<std::fs::File>> {
        if !self.first {
            return Ok(None);
        }
        #[cfg(target_os = "linux")]
        {
            use crate::daemon_client::{
                try_startup_admission, StartupAccess, NODE_WAIT_POLL, START_WITHIN,
            };
            let deadline = std::time::Instant::now() + START_WITHIN;
            let admission = loop {
                match try_startup_admission(&self.context.account, StartupAccess::Shared)
                    .map_err(connection_error)?
                {
                    Some(admission) => break admission,
                    None if std::time::Instant::now() < deadline => {
                        tokio::time::sleep(NODE_WAIT_POLL).await
                    }
                    None => {
                        return Err(connection_error(AppError::Usage(
                            "startup admission is still owned by another operation".into(),
                        )))
                    }
                }
            };
            crate::daemon_service::admit_request(&self.context.account, &self.daemon)
                .await
                .map_err(connection_error)?;
            Ok(Some(admission))
        }
        #[cfg(not(target_os = "linux"))]
        Ok(None)
    }

    pub(crate) async fn request(&mut self, request: DaemonRequest) -> Result<DaemonFrame> {
        if self.broken {
            return Err(Error::MalformedIpc("the account connection broke"));
        }
        // Cancellation leaves the stream unusable and drops any local admission guard.
        self.broken = true;
        let _admission = self.admission().await?;
        let reply = self.daemon.request(request).await;
        self.broken = reply.is_err();
        if reply.is_ok() {
            self.first = false;
        }
        reply
    }

    pub(crate) async fn next(&mut self) -> Result<Option<DaemonFrame>> {
        if self.broken {
            return Err(Error::MalformedIpc("the account connection broke"));
        }
        let reply = self.daemon.next().await;
        self.broken = !matches!(reply.as_ref(), Ok(Some(_)));
        reply
    }

    /// End the connection and wait for the daemon to close it (`DaemonClient::finish`).
    pub(crate) async fn finish(self) -> Result<()> {
        self.daemon.finish().await
    }

    pub(crate) fn into_nodes(self) -> Vec<NodeInfo> {
        self.daemon.attached
    }

    async fn into_node(self, at: &NodeSocket) -> Result<std::result::Result<IpcClient, Refusal>> {
        if self.broken || at.path != self.context.account.socket() {
            return Err(Error::MalformedIpc("the account connection changed"));
        }
        let _admission = self.admission().await?;
        IpcClient::from_daemon(self.daemon, at, Some(self.context)).await
    }

    fn node_reply(reply: std::result::Result<IpcClient, Refusal>, pid: u32) -> Result<IpcClient> {
        match reply {
            Ok(client) => Ok(client),
            Err(Refusal::Stopping) => Err(Error::Ipc(IpcHandshake::DaemonStopping { pid })),
            Err(refusal) => Err(Error::Ipc(IpcHandshake::Refused {
                reason: refusal.to_string(),
            })),
        }
    }

    pub(crate) async fn open_at(account: &Account, at: &NodeSocket) -> Result<IpcClient> {
        if at.path != account.socket() {
            return Err(Error::MalformedIpc("the account connection changed"));
        }
        if let Some(connector) = &at.connector {
            return Arc::clone(connector).connect(at).await;
        }
        let client = Self::open(account, at.waiting).await?;
        let pid = client.pid;
        Self::node_reply(client.into_node(at).await?, pid)
    }

    pub(crate) async fn open_node(
        account: &Account,
        at: &NodeSocket,
    ) -> Result<std::result::Result<IpcClient, Refusal>> {
        Self::open(account, at.waiting).await?.into_node(at).await
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn try_existing(
        account: &Account,
    ) -> std::result::Result<Option<Self>, AppError> {
        use crate::daemon_client::{try_startup_admission, StartupAccess};
        let Some(_admission) = try_startup_admission(account, StartupAccess::Shared)? else {
            return Ok(None);
        };
        if crate::daemon_service::owned_file(account)?.is_some() {
            return Ok(None);
        }
        let client = match Self::open(account, Some(crate::client::say_daemon_waiting)).await {
            Ok(client) => client,
            Err(Error::Ipc(IpcHandshake::Unreachable { .. })) => return Ok(None),
            Err(error) => return Err(AppError::Core(error)),
        };
        crate::daemon_service::admit_request(account, &client.daemon).await?;
        // Still first: a consumer must admit this actual peer again at the first request.
        Ok(Some(client))
    }
}

impl NodeConnector for AccountConnector {
    fn connect<'a>(
        self: Arc<Self>,
        at: &'a NodeSocket,
    ) -> Pin<Box<dyn Future<Output = Result<IpcClient>> + Send + 'a>> {
        Box::pin(async move {
            let client = AccountClient::open_context(self, at.waiting).await?;
            let pid = client.pid;
            AccountClient::node_reply(client.into_node(at).await?, pid)
        })
    }
}
