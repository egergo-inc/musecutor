//! Detached-job operations carried inside the command object
//! (#671, split from #591).
//!
//! A job operation is command-shaped: it rides the same
//! `POST /v1/commands` route, the same dual-signed proof of
//! possession over the canonical command JSON, the same
//! coordinator verification, registry, nonce, and purpose
//! discipline, and the same executor re-verification as an
//! attached command. The `job` field therefore widens no
//! scope: the approved machine, user, and sudo flag still
//! bound every operation, and a fresh approved session for
//! the same machine and user can poll or kill a job started
//! by an earlier session, so jobs survive session expiry.

use serde::{Deserialize, Serialize};

/// One detached-job operation inside a command object. The
/// command's `argv`/`cwd`/`env` describe the work for
/// `start` and must be empty/null for the other operations;
/// `timeout_secs` bounds only the dispatch itself, never the
/// detached job.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum JobOperation {
    /// Spawn `argv` detached and return the job record.
    Start,
    /// Report the recorded state of one job.
    Status {
        /// Job identifier returned by `start`.
        id: String,
    },
    /// Read stored job output from a byte offset.
    Output {
        /// Job identifier returned by `start`.
        id: String,
        /// Byte offset to resume from.
        offset: u64,
    },
    /// Signal one job's process group.
    Kill {
        /// Job identifier returned by `start`.
        id: String,
        /// `SIGKILL` instead of `SIGTERM` when set.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        force: bool,
    },
}

impl JobOperation {
    /// Short operation name for audit rendering.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Start => "job-start",
            Self::Status { .. } => "job-status",
            Self::Output { .. } => "job-output",
            Self::Kill { .. } => "job-kill",
        }
    }

    /// The job identifier the operation names, if any.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        match self {
            Self::Start => None,
            Self::Status { id } | Self::Output { id, .. } | Self::Kill { id, .. } => Some(id),
        }
    }
}

/// Whether `id` has the job-identifier shape the registry
/// mints: 32 lowercase hex characters.
#[must_use]
pub fn valid_job_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Validate the `job` field of a command object at intake,
/// before any proof nonce is recorded. Returns the refusal
/// reason, or `None` when there is no job field or it is
/// well-formed: a known operation, a well-shaped identifier
/// where one is named, `start` carrying a non-empty string
/// argv, and the polling operations carrying no argv, cwd,
/// or env of their own.
#[must_use]
pub fn job_intake_refusal(command: &serde_json::Value) -> Option<&'static str> {
    let job = command.get("job")?;
    let Ok(operation) = serde_json::from_value::<JobOperation>(job.clone()) else {
        return Some("job_invalid");
    };
    // Serde's internally tagged enum ignores unknown fields
    // on unit variants despite deny_unknown_fields, so the
    // exact key set is checked here.
    let Some(keys) = job.as_object() else {
        return Some("job_invalid");
    };
    let allowed: &[&str] = match &operation {
        JobOperation::Start => &["op"],
        JobOperation::Status { .. } => &["op", "id"],
        JobOperation::Output { .. } => &["op", "id", "offset"],
        JobOperation::Kill { .. } => &["op", "id", "force"],
    };
    if keys.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Some("job_invalid");
    }
    if let Some(id) = operation.id()
        && !valid_job_id(id)
    {
        return Some("job_invalid");
    }
    let argv = command.get("argv").and_then(serde_json::Value::as_array);
    if matches!(operation, JobOperation::Start) {
        let argv_ok = argv
            .is_some_and(|argv| !argv.is_empty() && argv.iter().all(serde_json::Value::is_string));
        return if argv_ok { None } else { Some("job_invalid") };
    }
    let argv_empty = argv.is_some_and(Vec::is_empty);
    let cwd_null = command.get("cwd").is_some_and(serde_json::Value::is_null);
    let env_empty = command
        .get("env")
        .and_then(serde_json::Value::as_array)
        .is_some_and(Vec::is_empty);
    if argv_empty && cwd_null && env_empty {
        None
    } else {
        Some("job_invalid")
    }
}

#[cfg(test)]
mod tests {
    use super::{JobOperation, job_intake_refusal, valid_job_id};

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn operations_round_trip_with_op_tag() {
        for (operation, json) in [
            (JobOperation::Start, r#"{"op":"start"}"#),
            (
                JobOperation::Status { id: ID.to_owned() },
                r#"{"op":"status","id":"0123456789abcdef0123456789abcdef"}"#,
            ),
            (
                JobOperation::Kill {
                    id: ID.to_owned(),
                    force: true,
                },
                r#"{"op":"kill","id":"0123456789abcdef0123456789abcdef","force":true}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&operation).unwrap(), json);
            assert_eq!(
                serde_json::from_str::<JobOperation>(json).unwrap(),
                operation
            );
        }
        // Unknown operations refuse at parse; unknown fields
        // refuse at intake, where the exact key set is checked.
        assert_eq!(
            job_intake_refusal(&serde_json::json!({
                "argv": ["true"], "job": {"op": "start", "x": 1},
            })),
            Some("job_invalid")
        );
        assert!(serde_json::from_str::<JobOperation>(r#"{"op":"list"}"#).is_err());
    }

    #[test]
    fn intake_validates_job_shape() {
        let plain = serde_json::json!({"argv": ["true"], "timeout_secs": 120});
        assert_eq!(job_intake_refusal(&plain), None);
        let start = serde_json::json!({
            "argv": ["sleep", "300"], "cwd": null, "env": [],
            "timeout_secs": 120, "job": {"op": "start"},
        });
        assert_eq!(job_intake_refusal(&start), None);
        let status = serde_json::json!({
            "argv": [], "cwd": null, "env": [], "timeout_secs": 120,
            "job": {"op": "status", "id": ID},
        });
        assert_eq!(job_intake_refusal(&status), None);
        for bad in [
            serde_json::json!({"argv": [], "job": {"op": "start"}}),
            serde_json::json!({"argv": ["true"], "cwd": null, "env": [],
                "job": {"op": "status", "id": ID}}),
            serde_json::json!({"argv": [], "cwd": null, "env": [],
                "job": {"op": "kill", "id": "not-an-id"}}),
            serde_json::json!({"argv": [], "cwd": null, "env": [],
                "job": {"op": "output", "id": ID, "offset": -1}}),
        ] {
            assert_eq!(job_intake_refusal(&bad), Some("job_invalid"), "{bad}");
        }
        assert!(valid_job_id(ID));
        assert!(!valid_job_id("0123456789ABCDEF0123456789ABCDEF"));
    }
}
