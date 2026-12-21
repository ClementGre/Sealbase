use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::api::bytes::B64;
use crate::api::extractors::AuthUser;
use crate::api::shares::UserSummary;
use crate::error::AppResult;
use crate::service::users as users_service;
use crate::state::AppState;

#[derive(Serialize)]
pub struct MeResponse {
    pub user_id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub public_key: B64,
    pub created_at: DateTime<Utc>,
}

pub async fn get_me(State(state): State<AppState>, auth: AuthUser) -> AppResult<Json<MeResponse>> {
    let user = users_service::get_me(state.pool(), auth.user_id).await?;
    let display_name = users_service::display_name(state.pool(), auth.user_id).await?;
    Ok(Json(MeResponse {
        user_id: user.id,
        username: user.username,
        display_name,
        public_key: user.public_key.into(),
        created_at: user.created_at,
    }))
}

#[derive(Deserialize)]
pub struct UpdateMeRequest {
    /// `null` or blank clears it. At most 64 characters.
    pub display_name: Option<String>,
}

#[derive(Serialize)]
pub struct UpdateMeResponse {
    pub display_name: Option<String>,
}

pub async fn update_me(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<UpdateMeRequest>,
) -> AppResult<Json<UpdateMeResponse>> {
    let display_name = users_service::set_display_name(state.pool(), auth.user_id, body.display_name.as_deref()).await?;
    Ok(Json(UpdateMeResponse { display_name }))
}

#[derive(Serialize)]
pub struct KemKeyResponse {
    pub kem_public_key: Option<B64>,
    pub wrapped_kem_privkey: Option<B64>,
}

pub async fn get_kem_key(State(state): State<AppState>, auth: AuthUser) -> AppResult<Json<KemKeyResponse>> {
    let user = users_service::get_me(state.pool(), auth.user_id).await?;
    Ok(Json(KemKeyResponse {
        kem_public_key: user.kem_public_key.map(Into::into),
        wrapped_kem_privkey: user.wrapped_kem_privkey.map(Into::into),
    }))
}

#[derive(Deserialize)]
pub struct SetKemKeyRequest {
    pub kem_public_key: B64,
    pub wrapped_kem_privkey: B64,
}

pub async fn set_kem_key(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<SetKemKeyRequest>,
) -> AppResult<StatusCode> {
    users_service::set_kem_key(state.pool(), auth.user_id, &body.kem_public_key.0, &body.wrapped_kem_privkey.0).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct LookupRequest {
    pub user_ids: Vec<Uuid>,
}

pub async fn lookup(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<LookupRequest>,
) -> AppResult<Json<Vec<UserSummary>>> {
    let users = users_service::lookup(state.pool(), auth.user_id, &body.user_ids).await?;
    Ok(Json(
        users
            .into_iter()
            .map(|u| UserSummary { user_id: u.id, username: u.username, display_name: u.display_name })
            .collect(),
    ))
}

#[derive(Serialize)]
pub struct PublicUserResponse {
    pub user_id: Uuid,
    pub public_key: B64,
    pub kem_public_key: Option<B64>,
    pub kdf_salt: B64,
    pub kdf_params: Value,
}

pub async fn get_by_username(
    State(state): State<AppState>,
    Path(username): Path<String>,
) -> AppResult<Json<PublicUserResponse>> {
    let user = users_service::get_by_username(state.pool(), &username).await?;
    Ok(Json(PublicUserResponse {
        user_id: user.id,
        public_key: user.public_key.into(),
        kem_public_key: user.kem_public_key.map(Into::into),
        kdf_salt: user.kdf_salt.into(),
        kdf_params: user.kdf_params,
    }))
}

#[derive(Deserialize)]
pub struct DeleteMeRequest {
    pub current_auth_key: B64,
}

pub async fn delete_me(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<DeleteMeRequest>,
) -> AppResult<StatusCode> {
    users_service::delete_me(state.pool(), auth.user_id, &body.current_auth_key.0).await?;
    Ok(StatusCode::NO_CONTENT)
}
