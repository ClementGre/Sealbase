use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::service::apps::{check_invite_note, check_wrap};
use crate::models::{AppAccess, Member, role};
use crate::repository::apps_access::PendingShare;
use crate::repository::{apps, apps_access, audit, users};

async fn require_owner(pool: &PgPool, app_id: Uuid, owner_id: Uuid) -> AppResult<()> {
    let app = apps::find_by_id(pool, app_id).await?.ok_or(AppError::NotFound)?;
    if app.owner_id != owner_id {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

fn check_grantable(r: &str) -> AppResult<()> {
    if role::is_grantable(r) {
        Ok(())
    } else {
        Err(AppError::BadRequest("role must be 'editor' or 'viewer'".into()))
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn create_share(
    pool: &PgPool,
    app_id: Uuid,
    owner_id: Uuid,
    recipient_user_id: Uuid,
    wrapped_dek: &[u8],
    wrap_version: i16,
    share_role: &str,
    invite_note: Option<&[u8]>,
) -> AppResult<AppAccess> {
    check_wrap(wrap_version, wrapped_dek)?;
    check_invite_note(invite_note)?;
    check_grantable(share_role)?;
    require_owner(pool, app_id, owner_id).await?;
    if users::find_by_id(pool, recipient_user_id).await?.is_none() {
        return Err(AppError::BadRequest("recipient user does not exist".into()));
    }
    if apps_access::find(pool, app_id, recipient_user_id).await?.is_some() {
        return Err(AppError::conflict(
            "already_member",
            "recipient already has access or a pending invite",
        ));
    }

    let mut tx = pool.begin().await?;
    let access =
        apps_access::create(&mut tx, app_id, recipient_user_id, wrapped_dek, wrap_version, share_role, "pending", invite_note)
            .await?;
    audit::log(&mut *tx, Some(owner_id), "share", Some(app_id), Some(recipient_user_id)).await?;
    tx.commit().await?;
    Ok(access)
}

pub async fn list_members(pool: &PgPool, app_id: Uuid, owner_id: Uuid) -> AppResult<Vec<Member>> {
    require_owner(pool, app_id, owner_id).await?;
    Ok(apps_access::list_members(pool, app_id).await?)
}

/// Changes a member's role (editor <-> viewer). Takes effect on their next
/// request: read-only is a server-side permission, not a key change.
pub async fn set_role(
    pool: &PgPool,
    app_id: Uuid,
    owner_id: Uuid,
    target_user_id: Uuid,
    new_role: &str,
) -> AppResult<AppAccess> {
    check_grantable(new_role)?;
    require_owner(pool, app_id, owner_id).await?;
    if target_user_id == owner_id {
        return Err(AppError::BadRequest("the owner's role cannot be changed".into()));
    }
    let mut tx = pool.begin().await?;
    let access = apps_access::set_role(&mut *tx, app_id, target_user_id, new_role)
        .await?
        .ok_or(AppError::NotFound)?;
    audit::log(&mut *tx, Some(owner_id), "role.change", Some(app_id), Some(target_user_id)).await?;
    tx.commit().await?;
    Ok(access)
}

pub async fn list_pending_for_user(pool: &PgPool, user_id: Uuid) -> AppResult<Vec<PendingShare>> {
    Ok(apps_access::list_pending_for_user(pool, user_id).await?)
}

pub async fn accept(pool: &PgPool, app_id: Uuid, user_id: Uuid) -> AppResult<AppAccess> {
    let mut tx = pool.begin().await?;
    let access = apps_access::accept(&mut *tx, app_id, user_id)
        .await?
        .ok_or(AppError::NotFound)?;
    audit::log(&mut *tx, Some(user_id), "accept", Some(app_id), None).await?;
    tx.commit().await?;
    Ok(access)
}

pub async fn decline(pool: &PgPool, app_id: Uuid, user_id: Uuid) -> AppResult<()> {
    let access = apps_access::find(pool, app_id, user_id)
        .await?
        .ok_or(AppError::NotFound)?;
    if access.status != "pending" {
        return Err(AppError::BadRequest("no pending invite to decline".into()));
    }

    let mut tx = pool.begin().await?;
    apps_access::remove(&mut *tx, app_id, user_id).await?;
    audit::log(&mut *tx, Some(user_id), "decline", Some(app_id), None).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn remove_member(
    pool: &PgPool,
    app_id: Uuid,
    owner_id: Uuid,
    target_user_id: Uuid,
) -> AppResult<()> {
    require_owner(pool, app_id, owner_id).await?;
    if target_user_id == owner_id {
        return Err(AppError::BadRequest("the owner cannot remove their own access row".into()));
    }

    let mut tx = pool.begin().await?;
    apps_access::remove(&mut *tx, app_id, target_user_id).await?;
    audit::log(&mut *tx, Some(owner_id), "revoke", Some(app_id), Some(target_user_id)).await?;
    tx.commit().await?;
    Ok(())
}
