//! Row structs mirroring the schema in migrations/ (0001 to 0004).

use chrono::{DateTime, Utc};
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    pub auth_hash: String,
    pub auth_salt: Vec<u8>,
    pub kdf_salt: Vec<u8>,
    pub kdf_params: Value,
    pub wrapped_umk: Vec<u8>,
    pub public_key: Vec<u8>,
    pub wrapped_privkey: Vec<u8>,
    /// X-Wing key pair (SPEC.md §2.3); both `None` until the client creates it.
    pub kem_public_key: Option<Vec<u8>>,
    pub wrapped_kem_privkey: Option<Vec<u8>>,
    pub created_at: DateTime<Utc>,
}

#[allow(dead_code)] // full row shape kept for schema fidelity; not every column is read back
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Session {
    pub id: Uuid,
    pub user_id: Uuid,
    pub refresh_token_hash: String,
    pub parent_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct App {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub slug: String,
    pub encrypted_metadata: Vec<u8>,
    pub metadata_version: i64,
    pub dek_version: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AppAccess {
    pub app_id: Uuid,
    pub user_id: Uuid,
    pub wrapped_dek: Vec<u8>,
    pub wrap_version: i16,
    pub role: String,
    pub status: String,
    pub last_edit_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// A membership row joined with its app — the shape `GET /apps` returns.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AppWithAccess {
    pub app_id: Uuid,
    pub slug: String,
    pub encrypted_metadata: Vec<u8>,
    pub metadata_version: i64,
    pub dek_version: i64,
    pub role: String,
    pub status: String,
    pub wrapped_dek: Vec<u8>,
    pub wrap_version: i16,
    pub last_edit_at: Option<DateTime<Utc>>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AppData {
    pub id: Uuid,
    pub app_id: Uuid,
    pub r#type: String,
    pub format: i16,
    pub encrypted_json: Vec<u8>,
    pub date: DateTime<Utc>,
    pub edited_at: DateTime<Utc>,
    pub version: i64,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Tombstone {
    pub id: Uuid,
    pub deleted_at: DateTime<Utc>,
}

/// A membership row joined with the member's public identity — the shape
/// `GET /apps/:id/shares` returns.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Member {
    pub user_id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub public_key: Vec<u8>,
    pub kem_public_key: Option<Vec<u8>>,
    pub wrap_version: i16,
    pub role: String,
    pub status: String,
    pub last_edit_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// How `wrapped_dek` and `invite_note` are sealed (SPEC.md §2.3).
pub mod wrap {
    /// X25519 sealed box (legacy, not post-quantum).
    pub const X25519: i16 = 1;
    /// X-Wing (ML-KEM-768 + X25519) around an X25519 sealed box.
    pub const HYBRID: i16 = 2;

    /// Default for requests from clients that predate wrap versions.
    pub fn legacy() -> i16 {
        X25519
    }
}

/// Roles, as stored in `apps_access.role`.
pub mod role {
    pub const OWNER: &str = "owner";
    pub const EDITOR: &str = "editor";
    pub const VIEWER: &str = "viewer";

    pub fn can_write(role: &str) -> bool {
        role == OWNER || role == EDITOR
    }

    /// Roles an owner may grant to someone else.
    pub fn is_grantable(role: &str) -> bool {
        role == EDITOR || role == VIEWER
    }
}
