use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::bytes::B64;
use crate::api::extractors::AuthUser;
use crate::error::AppResult;
use crate::models::{AppAccess, Member, wrap};
use crate::repository::apps_access::PendingShare;
use crate::service::shares as shares_service;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct CreateShareRequest {
    pub recipient_user_id: Uuid,
    pub wrapped_dek: B64,
    /// 1 = X25519 sealed box, 2 = hybrid post-quantum (SPEC.md §2.3).
    #[serde(default = "wrap::legacy")]
    pub wrap_version: i16,
    /// 'editor' (read + write) or 'viewer' (read-only, enforced server-side).
    pub role: String,
    /// Optional blob sealed to the recipient (e.g. the app's name), readable
    /// before accepting. Opaque to the server, at most 8 KiB.
    #[serde(default)]
    pub invite_note: Option<B64>,
}

#[derive(Serialize)]
pub struct ShareResponse {
    pub app_id: Uuid,
    pub user_id: Uuid,
    pub role: String,
    pub status: String,
    pub wrapped_dek: B64,
    pub wrap_version: i16,
    pub last_edit_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl From<AppAccess> for ShareResponse {
    fn from(a: AppAccess) -> Self {
        ShareResponse {
            app_id: a.app_id,
            user_id: a.user_id,
            role: a.role,
            status: a.status,
            wrapped_dek: a.wrapped_dek.into(),
            wrap_version: a.wrap_version,
            last_edit_at: a.last_edit_at,
            created_at: a.created_at,
        }
    }
}

pub async fn create(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(app_id): Path<Uuid>,
    Json(body): Json<CreateShareRequest>,
) -> AppResult<(StatusCode, Json<ShareResponse>)> {
    let access = shares_service::create_share(
        state.pool(),
        app_id,
        auth.user_id,
        body.recipient_user_id,
        &body.wrapped_dek.0,
        body.wrap_version,
        &body.role,
        body.invite_note.as_ref().map(|n| n.0.as_slice()),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(access.into())))
}

#[derive(Serialize)]
pub struct MemberResponse {
    pub user_id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub public_key: B64,
    pub kem_public_key: Option<B64>,
    pub wrap_version: i16,
    pub role: String,
    pub status: String,
    pub last_edit_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl From<Member> for MemberResponse {
    fn from(m: Member) -> Self {
        MemberResponse {
            user_id: m.user_id,
            username: m.username,
            display_name: m.display_name,
            public_key: m.public_key.into(),
            kem_public_key: m.kem_public_key.map(Into::into),
            wrap_version: m.wrap_version,
            role: m.role,
            status: m.status,
            last_edit_at: m.last_edit_at,
            created_at: m.created_at,
        }
    }
}

pub async fn list(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(app_id): Path<Uuid>,
) -> AppResult<Json<Vec<MemberResponse>>> {
    let members = shares_service::list_members(state.pool(), app_id, auth.user_id).await?;
    Ok(Json(members.into_iter().map(MemberResponse::from).collect()))
}

#[derive(Deserialize)]
pub struct SetRoleRequest {
    pub role: String,
}

pub async fn set_role(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((app_id, user_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<SetRoleRequest>,
) -> AppResult<Json<ShareResponse>> {
    let access = shares_service::set_role(state.pool(), app_id, auth.user_id, user_id, &body.role).await?;
    Ok(Json(access.into()))
}

#[derive(Serialize)]
pub struct PendingShareResponse {
    pub app_id: Uuid,
    pub slug: String,
    pub role: String,
    pub created_at: DateTime<Utc>,
    /// The app's owner, who sent the invite.
    pub invited_by: UserSummary,
    pub invite_note: Option<B64>,
    /// How `invite_note` is sealed.
    pub wrap_version: i16,
}

/// Public identity of another user, as shown to people they share apps with.
#[derive(Serialize)]
pub struct UserSummary {
    pub user_id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
}

impl From<PendingShare> for PendingShareResponse {
    fn from(p: PendingShare) -> Self {
        PendingShareResponse {
            app_id: p.app_id,
            slug: p.slug,
            role: p.role,
            created_at: p.created_at,
            invited_by: UserSummary {
                user_id: p.owner_id,
                username: p.owner_username,
                display_name: p.owner_display_name,
            },
            invite_note: p.invite_note.map(Into::into),
            wrap_version: p.wrap_version,
        }
    }
}

pub async fn list_pending(
    State(state): State<AppState>,
    auth: AuthUser,
) -> AppResult<Json<Vec<PendingShareResponse>>> {
    let shares = shares_service::list_pending_for_user(state.pool(), auth.user_id).await?;
    Ok(Json(shares.into_iter().map(PendingShareResponse::from).collect()))
}

#[derive(Serialize)]
pub struct AcceptResponse {
    pub wrapped_dek: B64,
    pub wrap_version: i16,
}

pub async fn accept(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(app_id): Path<Uuid>,
) -> AppResult<Json<AcceptResponse>> {
    let access = shares_service::accept(state.pool(), app_id, auth.user_id).await?;
    Ok(Json(AcceptResponse {
        wrapped_dek: access.wrapped_dek.into(),
        wrap_version: access.wrap_version,
    }))
}

pub async fn decline(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(app_id): Path<Uuid>,
) -> AppResult<StatusCode> {
    shares_service::decline(state.pool(), app_id, auth.user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_member(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((app_id, user_id)): Path<(Uuid, Uuid)>,
) -> AppResult<StatusCode> {
    shares_service::remove_member(state.pool(), app_id, auth.user_id, user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}
