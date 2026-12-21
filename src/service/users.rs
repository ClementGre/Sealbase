use sqlx::PgPool;
use uuid::Uuid;

use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::models::User;
use crate::repository::users;

pub async fn get_me(pool: &PgPool, user_id: Uuid) -> AppResult<User> {
    users::find_by_id(pool, user_id).await?.ok_or(AppError::NotFound)
}

/// Sets (or clears, with `None`/blank) the caller's display name.
pub async fn set_display_name(pool: &PgPool, user_id: Uuid, display_name: Option<&str>) -> AppResult<Option<String>> {
    let name = display_name.map(str::trim).filter(|n| !n.is_empty());
    if let Some(n) = name {
        if n.chars().count() > 64 {
            return Err(AppError::BadRequest("display_name must be at most 64 characters".into()));
        }
        if n.chars().any(char::is_control) {
            return Err(AppError::BadRequest("display_name must not contain control characters".into()));
        }
    }
    users::set_display_name(pool, user_id, name).await?;
    Ok(name.map(String::from))
}

pub async fn display_name(pool: &PgPool, user_id: Uuid) -> AppResult<Option<String>> {
    Ok(users::display_name(pool, user_id).await?)
}

const KEM_PUBLIC_KEY_LEN: usize = 1216; // X-Wing
const WRAPPED_KEM_PRIVKEY_LEN: usize = 24 + 32 + 16; // nonce || seed || tag

/// Shape check only: the server can't tell whether the two halves match.
pub fn check_kem_key(kem_public_key: &[u8], wrapped_kem_privkey: &[u8]) -> AppResult<()> {
    if kem_public_key.len() != KEM_PUBLIC_KEY_LEN {
        return Err(AppError::BadRequest(format!("kem_public_key must be {KEM_PUBLIC_KEY_LEN} bytes")));
    }
    if wrapped_kem_privkey.len() != WRAPPED_KEM_PRIVKEY_LEN {
        return Err(AppError::BadRequest(format!(
            "wrapped_kem_privkey must be {WRAPPED_KEM_PRIVKEY_LEN} bytes"
        )));
    }
    Ok(())
}

/// Adds the caller's X-Wing key pair (SPEC.md §2.3). Write-once.
pub async fn set_kem_key(
    pool: &PgPool,
    user_id: Uuid,
    kem_public_key: &[u8],
    wrapped_kem_privkey: &[u8],
) -> AppResult<()> {
    check_kem_key(kem_public_key, wrapped_kem_privkey)?;
    if !users::set_kem_key(pool, user_id, kem_public_key, wrapped_kem_privkey).await? {
        return Err(AppError::conflict("kem_key_exists", "this user already has an X-Wing key"));
    }
    Ok(())
}

pub async fn lookup(pool: &PgPool, caller: Uuid, ids: &[Uuid]) -> AppResult<Vec<users::UserSummary>> {
    if ids.len() > 500 {
        return Err(AppError::BadRequest("at most 500 user_ids per lookup".into()));
    }
    Ok(users::lookup_related(pool, caller, ids).await?)
}

pub async fn get_by_username(pool: &PgPool, username: &str) -> AppResult<User> {
    users::find_by_username(pool, username)
        .await?
        .ok_or(AppError::NotFound)
}

/// Verifies the current passphrase, then deletes the account. Cascades to
/// owned apps (+ their data + grantee access), the user's own access rows on
/// shared apps, and all sessions — handled entirely by DB foreign-key
/// cascades (SPEC.md §5).
pub async fn delete_me(pool: &PgPool, user_id: Uuid, current_auth_key: &[u8]) -> AppResult<()> {
    let user = users::find_by_id(pool, user_id)
        .await?
        .ok_or(AppError::Unauthorized)?;

    if !crypto::verify_auth_key(current_auth_key, &user.auth_salt, &user.auth_hash)? {
        return Err(AppError::Unauthorized);
    }

    users::delete(pool, user_id).await?;
    Ok(())
}
