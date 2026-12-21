use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::models::{AppAccess, Member};

/// One member's re-sealed DEK in a rotation commit.
pub struct Reseal {
    pub user_id: Uuid,
    pub wrapped_dek: Vec<u8>,
    pub wrap_version: i16,
    /// Replaces a pending member's invite note.
    pub invite_note: Option<Vec<u8>>,
}

#[allow(clippy::too_many_arguments)]
pub async fn create(
    tx: &mut sqlx::PgConnection,
    app_id: Uuid,
    user_id: Uuid,
    wrapped_dek: &[u8],
    wrap_version: i16,
    role: &str,
    status: &str,
    invite_note: Option<&[u8]>,
) -> sqlx::Result<AppAccess> {
    sqlx::query_as!(
        AppAccess,
        r#"
        INSERT INTO apps_access (app_id, user_id, wrapped_dek, wrap_version, role, status, invite_note)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        RETURNING app_id, user_id, wrapped_dek, wrap_version, role, status, last_edit_at, created_at
        "#,
        app_id,
        user_id,
        wrapped_dek,
        wrap_version,
        role,
        status,
        invite_note,
    )
    .fetch_one(tx)
    .await
}

pub async fn find(
    executor: impl sqlx::PgExecutor<'_>,
    app_id: Uuid,
    user_id: Uuid,
) -> sqlx::Result<Option<AppAccess>> {
    sqlx::query_as!(
        AppAccess,
        r#"
        SELECT app_id, user_id, wrapped_dek, wrap_version, role, status, last_edit_at, created_at
        FROM apps_access WHERE app_id = $1 AND user_id = $2
        "#,
        app_id,
        user_id,
    )
    .fetch_optional(executor)
    .await
}

pub async fn list_for_app(executor: impl sqlx::PgExecutor<'_>, app_id: Uuid) -> sqlx::Result<Vec<AppAccess>> {
    sqlx::query_as!(
        AppAccess,
        r#"
        SELECT app_id, user_id, wrapped_dek, wrap_version, role, status, last_edit_at, created_at
        FROM apps_access WHERE app_id = $1
        ORDER BY created_at
        "#,
        app_id,
    )
    .fetch_all(executor)
    .await
}

/// Every membership row of an app joined with the member's username and
/// public key, so the owner can show and re-seal to members without an extra
/// lookup per user.
pub async fn list_members(pool: &PgPool, app_id: Uuid) -> sqlx::Result<Vec<Member>> {
    sqlx::query_as!(
        Member,
        r#"
        SELECT aa.user_id, u.username, u.display_name, u.public_key, u.kem_public_key, aa.wrap_version,
               aa.role, aa.status, aa.last_edit_at, aa.created_at
        FROM apps_access aa
        JOIN users u ON u.id = aa.user_id
        WHERE aa.app_id = $1
        ORDER BY aa.created_at
        "#,
        app_id,
    )
    .fetch_all(pool)
    .await
}

pub async fn set_role(
    executor: impl sqlx::PgExecutor<'_>,
    app_id: Uuid,
    user_id: Uuid,
    role: &str,
) -> sqlx::Result<Option<AppAccess>> {
    sqlx::query_as!(
        AppAccess,
        r#"
        UPDATE apps_access SET role = $3
        WHERE app_id = $1 AND user_id = $2 AND role <> 'owner'
        RETURNING app_id, user_id, wrapped_dek, wrap_version, role, status, last_edit_at, created_at
        "#,
        app_id,
        user_id,
        role,
    )
    .fetch_optional(executor)
    .await
}

pub struct PendingShare {
    pub app_id: Uuid,
    pub slug: String,
    pub role: String,
    pub created_at: DateTime<Utc>,
    /// The app's owner, who sent the invite.
    pub owner_id: Uuid,
    pub owner_username: String,
    pub owner_display_name: Option<String>,
    /// Sealed to the recipient by the owner's client; opaque here.
    pub invite_note: Option<Vec<u8>>,
    pub wrap_version: i16,
}

/// Caller's incoming pending shares. `wrapped_dek` is intentionally excluded
/// (SPEC.md §3/§5) — an honest server never hands out the sealed DEK to a
/// recipient who hasn't accepted yet.
pub async fn list_pending_for_user(
    pool: &PgPool,
    user_id: Uuid,
) -> sqlx::Result<Vec<PendingShare>> {
    sqlx::query_as!(
        PendingShare,
        r#"
        SELECT aa.app_id, a.slug, aa.role, aa.created_at,
               a.owner_id, o.username AS owner_username, o.display_name AS owner_display_name,
               aa.invite_note, aa.wrap_version
        FROM apps_access aa
        JOIN apps a ON a.id = aa.app_id
        JOIN users o ON o.id = a.owner_id
        WHERE aa.user_id = $1 AND aa.status = 'pending'
        ORDER BY aa.created_at
        "#,
        user_id,
    )
    .fetch_all(pool)
    .await
}

pub async fn accept(
    executor: impl sqlx::PgExecutor<'_>,
    app_id: Uuid,
    user_id: Uuid,
) -> sqlx::Result<Option<AppAccess>> {
    sqlx::query_as!(
        AppAccess,
        r#"
        UPDATE apps_access SET status = 'active', invite_note = NULL
        WHERE app_id = $1 AND user_id = $2 AND status = 'pending'
        RETURNING app_id, user_id, wrapped_dek, wrap_version, role, status, last_edit_at, created_at
        "#,
        app_id,
        user_id,
    )
    .fetch_optional(executor)
    .await
}

pub async fn remove(executor: impl sqlx::PgExecutor<'_>, app_id: Uuid, user_id: Uuid) -> sqlx::Result<()> {
    sqlx::query!(
        "DELETE FROM apps_access WHERE app_id = $1 AND user_id = $2",
        app_id,
        user_id,
    )
    .execute(executor)
    .await?;
    Ok(())
}

pub async fn bump_last_edit(
    tx: &mut sqlx::PgConnection,
    app_id: Uuid,
    user_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query!(
        r#"
        UPDATE apps_access SET last_edit_at = now()
        WHERE app_id = $1 AND user_id = $2
        "#,
        app_id,
        user_id,
    )
    .execute(tx)
    .await?;
    Ok(())
}

/// Applies a rotation's access list (SPEC.md §3.1) in place: re-seals the new
/// DEK for every listed member and drops every member not listed. Role,
/// status (pending stays pending) and `last_edit_at` are preserved — rotation
/// changes keys, never permissions. A pending member's note is
/// replaced if a new one is given, and dropped if it was sealed with another
/// wrap version than the row now has.
pub async fn apply_rotation(
    tx: &mut sqlx::PgConnection,
    app_id: Uuid,
    access: &[Reseal],
) -> sqlx::Result<()> {
    let keep: Vec<Uuid> = access.iter().map(|a| a.user_id).collect();
    sqlx::query!(
        "DELETE FROM apps_access WHERE app_id = $1 AND NOT (user_id = ANY($2))",
        app_id,
        &keep,
    )
    .execute(&mut *tx)
    .await?;
    for a in access {
        sqlx::query!(
            r#"
            UPDATE apps_access
            SET wrapped_dek = $3,
                wrap_version = $4,
                invite_note = CASE
                    WHEN status <> 'pending' THEN NULL
                    WHEN $5::bytea IS NOT NULL THEN $5
                    WHEN wrap_version = $4 THEN invite_note
                END
            WHERE app_id = $1 AND user_id = $2
            "#,
            app_id,
            a.user_id,
            a.wrapped_dek,
            a.wrap_version,
            a.invite_note.as_deref(),
        )
        .execute(&mut *tx)
        .await?;
    }
    Ok(())
}
