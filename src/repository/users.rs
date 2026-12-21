use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::models::User;

#[allow(clippy::too_many_arguments)]
pub async fn create(
    pool: &PgPool,
    id: Uuid,
    username: &str,
    auth_hash: &str,
    auth_salt: &[u8],
    kdf_salt: &[u8],
    kdf_params: &Value,
    wrapped_umk: &[u8],
    public_key: &[u8],
    wrapped_privkey: &[u8],
    kem_public_key: Option<&[u8]>,
    wrapped_kem_privkey: Option<&[u8]>,
) -> sqlx::Result<User> {
    sqlx::query_as!(
        User,
        r#"
        INSERT INTO users
            (id, username, auth_hash, auth_salt, kdf_salt, kdf_params,
             wrapped_umk, public_key, wrapped_privkey, kem_public_key, wrapped_kem_privkey)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        RETURNING id, username, auth_hash, auth_salt, kdf_salt, kdf_params,
                  wrapped_umk, public_key, wrapped_privkey,
               kem_public_key, wrapped_kem_privkey, created_at
        "#,
        id,
        username,
        auth_hash,
        auth_salt,
        kdf_salt,
        kdf_params,
        wrapped_umk,
        public_key,
        wrapped_privkey,
        kem_public_key,
        wrapped_kem_privkey,
    )
    .fetch_one(pool)
    .await
}

pub async fn find_by_username(pool: &PgPool, username: &str) -> sqlx::Result<Option<User>> {
    sqlx::query_as!(
        User,
        r#"
        SELECT id, username, auth_hash, auth_salt, kdf_salt, kdf_params,
               wrapped_umk, public_key, wrapped_privkey,
               kem_public_key, wrapped_kem_privkey, created_at
        FROM users WHERE username = $1
        "#,
        username,
    )
    .fetch_optional(pool)
    .await
}

pub async fn find_by_id(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<User>> {
    sqlx::query_as!(
        User,
        r#"
        SELECT id, username, auth_hash, auth_salt, kdf_salt, kdf_params,
               wrapped_umk, public_key, wrapped_privkey,
               kem_public_key, wrapped_kem_privkey, created_at
        FROM users WHERE id = $1
        "#,
        id,
    )
    .fetch_optional(pool)
    .await
}

pub async fn update_passphrase(
    pool: &PgPool,
    user_id: Uuid,
    new_auth_hash: &str,
    new_auth_salt: &[u8],
    new_kdf_salt: &[u8],
    new_wrapped_umk: &[u8],
) -> sqlx::Result<()> {
    sqlx::query!(
        r#"
        UPDATE users
        SET auth_hash = $2, auth_salt = $3, kdf_salt = $4, wrapped_umk = $5
        WHERE id = $1
        "#,
        user_id,
        new_auth_hash,
        new_auth_salt,
        new_kdf_salt,
        new_wrapped_umk,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Stores the user's X-Wing key pair unless they already have one (it is
/// write-once: wraps sealed to the current key would become unreadable).
/// Returns whether it was stored.
pub async fn set_kem_key(
    pool: &PgPool,
    user_id: Uuid,
    kem_public_key: &[u8],
    wrapped_kem_privkey: &[u8],
) -> sqlx::Result<bool> {
    let result = sqlx::query!(
        r#"
        UPDATE users SET kem_public_key = $2, wrapped_kem_privkey = $3
        WHERE id = $1 AND kem_public_key IS NULL
        "#,
        user_id,
        kem_public_key,
        wrapped_kem_privkey,
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn delete(pool: &PgPool, user_id: Uuid) -> sqlx::Result<()> {
    sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn display_name(pool: &PgPool, user_id: Uuid) -> sqlx::Result<Option<String>> {
    Ok(sqlx::query_scalar!("SELECT display_name FROM users WHERE id = $1", user_id)
        .fetch_optional(pool)
        .await?
        .flatten())
}

pub async fn set_display_name(pool: &PgPool, user_id: Uuid, display_name: Option<&str>) -> sqlx::Result<()> {
    sqlx::query!("UPDATE users SET display_name = $2 WHERE id = $1", user_id, display_name)
        .execute(pool)
        .await?;
    Ok(())
}

pub struct UserSummary {
    pub id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
}

/// Usernames and display names of the given users, restricted to the caller
/// and to people who share at least one app with them (any status: an invite
/// counts, in either direction). Others are silently left out.
pub async fn lookup_related(pool: &PgPool, caller: Uuid, ids: &[Uuid]) -> sqlx::Result<Vec<UserSummary>> {
    sqlx::query_as!(
        UserSummary,
        r#"
        SELECT u.id, u.username, u.display_name
        FROM users u
        WHERE u.id = ANY($2)
          AND (u.id = $1 OR EXISTS (
                SELECT 1 FROM apps_access mine
                JOIN apps_access theirs ON theirs.app_id = mine.app_id
                WHERE mine.user_id = $1 AND theirs.user_id = u.id
          ))
        ORDER BY u.username
        "#,
        caller,
        ids,
    )
    .fetch_all(pool)
    .await
}
