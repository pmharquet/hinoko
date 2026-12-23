//! The API's answers to what an agent replies, or fails to reply.

use axum::http::StatusCode;
use hinoko_protocol::{AgentError, AgentReply};
use uuid::Uuid;

use crate::{
    agents::link::{AgentLink, RequestError},
    http::error::ApiError,
    state::AppState,
};

pub fn connected(state: &AppState, server_id: Uuid) -> Result<std::sync::Arc<AgentLink>, ApiError> {
    state
        .agent(server_id)
        .ok_or_else(|| ApiError::code(StatusCode::CONFLICT, "server_offline"))
}

/// An agent's answer, its error becoming the matching API error.
pub fn answer(result: Result<AgentReply, RequestError>) -> Result<AgentReply, ApiError> {
    match result {
        Ok(AgentReply::Error { code, message }) => Err(agent_error(code, message)),
        Ok(reply) => Ok(reply),
        Err(RequestError::Disconnected) => {
            Err(ApiError::code(StatusCode::CONFLICT, "server_offline"))
        }
        Err(RequestError::TimedOut) => Err(ApiError::code(StatusCode::GATEWAY_TIMEOUT, "timeout")),
    }
}

fn agent_error(code: AgentError, message: String) -> ApiError {
    let (status, code) = match code {
        AgentError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
        AgentError::NoScanner => (StatusCode::CONFLICT, "scanner_missing"),
        AgentError::DatabasesOff => (StatusCode::CONFLICT, "databases_off"),
        AgentError::NotADirectory => (StatusCode::BAD_REQUEST, "not_a_directory"),
        AgentError::PermissionDenied => (StatusCode::FORBIDDEN, "permission_denied"),
        AgentError::AlreadyExists => (StatusCode::CONFLICT, "path_exists"),
        AgentError::InvalidPath => (StatusCode::BAD_REQUEST, "invalid_path"),
        AgentError::InvalidUrl => (StatusCode::BAD_REQUEST, "invalid_url"),
        AgentError::NotARepository => (StatusCode::BAD_REQUEST, "not_a_repository"),
        AgentError::UnsafeRepository => (StatusCode::CONFLICT, "unsafe_repository"),
        AgentError::Dirty => (StatusCode::CONFLICT, "dirty"),
        AgentError::UnknownRef => (StatusCode::NOT_FOUND, "unknown_ref"),
        AgentError::Git => {
            return ApiError::code(StatusCode::BAD_GATEWAY, "git_failed").with_detail(message);
        }
        AgentError::NoDocker => (StatusCode::CONFLICT, "no_docker"),
        AgentError::Docker => {
            return ApiError::code(StatusCode::BAD_GATEWAY, "docker_failed").with_detail(message);
        }
        AgentError::Busy => (StatusCode::TOO_MANY_REQUESTS, "too_many_logs"),
        AgentError::ContainerRunning => (StatusCode::CONFLICT, "container_running"),
        AgentError::DeployRunning => (StatusCode::CONFLICT, "deploy_running"),
        AgentError::BackupRunning => (StatusCode::CONFLICT, "backup_running"),
        AgentError::NoWorkspace => (StatusCode::NOT_FOUND, "workspace_missing"),
        AgentError::WorkspaceStopped => (StatusCode::CONFLICT, "workspace_stopped"),
        AgentError::NothingToCommit => (StatusCode::CONFLICT, "nothing_to_commit"),
        AgentError::PushRejected => {
            return ApiError::code(StatusCode::CONFLICT, "push_rejected").with_detail(message);
        }
        AgentError::Other => {
            tracing::warn!(%message, "agent request failed");
            (StatusCode::BAD_GATEWAY, "agent_failed")
        }
    };
    ApiError::code(status, code)
}

pub fn unexpected(reply: AgentReply) -> ApiError {
    ApiError::internal(format!("unexpected agent reply: {reply:?}"))
}

#[cfg(test)]
mod tests {
    use axum::response::IntoResponse;

    use super::*;
    use crate::projects::tests::code;

    #[tokio::test]
    async fn a_repository_others_can_change_has_its_own_error() {
        let refused = |code| {
            answer(Ok(AgentReply::Error {
                code,
                message: "another user can change the repository".into(),
            }))
            .unwrap_err()
        };
        let status = refused(AgentError::UnsafeRepository)
            .into_response()
            .status();
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            code(refused(AgentError::UnsafeRepository)).await,
            "unsafe_repository"
        );
        assert_eq!(
            code(refused(AgentError::NotARepository)).await,
            "not_a_repository"
        );
    }
}
