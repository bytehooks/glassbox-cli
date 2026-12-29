use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::policy::{BlockedConnection, EgressError, NetworkPolicy};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "payload", rename_all = "snake_case")]
pub(crate) enum ControlRequest {
    Health,
    GetPolicy,
    UpdatePolicy(NetworkPolicy),
    Blocked,
    Shutdown,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub(crate) enum ControlResponse {
    Ok,
    Policy(NetworkPolicy),
    Blocked(Vec<BlockedConnection>),
    Error { message: String },
}

/// Client for inspecting/updating a running per-sandbox egress proxy over its Unix socket.
#[derive(Debug, Clone)]
pub struct ControlClient {
    sock_path: PathBuf,
}

impl ControlClient {
    pub fn new(sock_path: impl AsRef<Path>) -> Self {
        Self {
            sock_path: sock_path.as_ref().to_path_buf(),
        }
    }

    async fn roundtrip(&self, req: ControlRequest) -> Result<ControlResponse, EgressError> {
        let mut stream = UnixStream::connect(&self.sock_path).await?;
        let line =
            serde_json::to_string(&req).map_err(|e| EgressError::Control(e.to_string()))? + "\n";
        stream.write_all(line.as_bytes()).await?;
        stream.flush().await?;

        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).await?;
        let resp: ControlResponse = serde_json::from_str(resp_line.trim())
            .map_err(|e| EgressError::Control(e.to_string()))?;
        if let ControlResponse::Error { message } = resp {
            return Err(EgressError::Control(message));
        }
        Ok(resp)
    }

    pub async fn health(&self) -> Result<(), EgressError> {
        self.roundtrip(ControlRequest::Health).await?;
        Ok(())
    }

    pub async fn get_policy(&self) -> Result<NetworkPolicy, EgressError> {
        match self.roundtrip(ControlRequest::GetPolicy).await? {
            ControlResponse::Policy(p) => Ok(p),
            other => Err(EgressError::Control(format!(
                "unexpected response: {other:?}"
            ))),
        }
    }

    pub async fn update_policy(
        &self,
        policy: &NetworkPolicy,
    ) -> Result<NetworkPolicy, EgressError> {
        match self
            .roundtrip(ControlRequest::UpdatePolicy(policy.clone()))
            .await?
        {
            ControlResponse::Policy(p) => Ok(p),
            other => Err(EgressError::Control(format!(
                "unexpected response: {other:?}"
            ))),
        }
    }

    pub async fn blocked(&self) -> Result<Vec<BlockedConnection>, EgressError> {
        match self.roundtrip(ControlRequest::Blocked).await? {
            ControlResponse::Blocked(list) => Ok(list),
            other => Err(EgressError::Control(format!(
                "unexpected response: {other:?}"
            ))),
        }
    }

    pub async fn shutdown(&self) -> Result<(), EgressError> {
        self.roundtrip(ControlRequest::Shutdown).await?;
        Ok(())
    }
}
