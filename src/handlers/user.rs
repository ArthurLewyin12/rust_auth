use crate::AppState;
use crate::extractors::auth_extractor::AuthenticatedUser;
use crate::models::user::{ApiResponse, UpdateUserDTO, UserResponse};
use axum::extract::{Json, Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use std::sync::Arc;
use uuid::Uuid;
use validator::Validate;

// GET /api/users - Récupérer tous les utilisateurs
pub async fn get_all_users(
    AuthenticatedUser(_user_id): AuthenticatedUser, // Vérifier l'auth mais pas forcément utiliser l'ID
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, impl IntoResponse> {
    match state.user_service.get_all_users().await {
        Ok(users) => {
            let user_responses: Vec<UserResponse> =
                users.into_iter().map(UserResponse::from).collect();

            Ok((
                StatusCode::OK,
                Json(ApiResponse::success(
                    "Users retrieved successfully",
                    user_responses,
                )),
            ))
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<()>::error(
                "Failed to retrieve users",
                &e.to_string(),
            )),
        )),
    }
}

// GET /api/users/:id - Récupérer un utilisateur spécifique
pub async fn get_user(
    AuthenticatedUser(_user_id): AuthenticatedUser,
    Path(user_id): Path<Uuid>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, impl IntoResponse> {
    match state.user_service.get_user(&user_id).await {
        Ok(Some(user)) => Ok((
            StatusCode::OK,
            Json(ApiResponse::success(
                "User retrieved successfully",
                UserResponse::from(user),
            )),
        )),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(ApiResponse::<()>::error(
                "User not found",
                "The requested user does not exist",
            )),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::error(
                "Failed to retrieve user",
                &e.to_string(),
            )),
        )),
    }
}

// GET /api/users/me - Récupérer le profil de l'utilisateur connecté
pub async fn get_current_user(
    AuthenticatedUser(user_id): AuthenticatedUser,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, impl IntoResponse> {
    match state.user_service.get_user(&user_id).await {
        Ok(Some(user)) => Ok((
            StatusCode::OK,
            Json(ApiResponse::success(
                "Profile retrieved successfully",
                UserResponse::from(user),
            )),
        )),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(ApiResponse::<()>::error(
                "User not found",
                "Your profile was not found",
            )),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::error(
                "Failed to retrieve profile",
                &e.to_string(),
            )),
        )),
    }
}

// PUT /api/users/:id - Mettre à jour un utilisateur
pub async fn update_user(
    AuthenticatedUser(current_user_id): AuthenticatedUser,
    Path(user_id): Path<Uuid>,
    State(state): State<Arc<AppState>>,
    Json(dto): Json<UpdateUserDTO>,
) -> Result<impl IntoResponse, impl IntoResponse> {
    // Validation du DTO
    if let Err(validation_errors) = dto.validate() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ApiResponse::<()>::error(
                "Validation failed",
                &format!("{:?}", validation_errors),
            )),
        ));
    }

    // Vérifier que l'utilisateur ne peut modifier que son propre profil
    // (ou implémenter une logique admin si nécessaire)
    if current_user_id != user_id {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ApiResponse::error(
                "Access denied",
                "You can only update your own profile",
            )),
        ));
    }

    // Vérifier que l'utilisateur existe
    match state.user_service.get_user(&user_id).await {
        Ok(Some(_)) => {
            // Utilisateur existe, procéder à la mise à jour
            match state.user_service.update_user(&user_id, dto).await {
                Ok(()) => Ok((
                    StatusCode::OK,
                    Json(ApiResponse::success(
                        "User updated successfully",
                        serde_json::json!({"user_id": user_id}),
                    )),
                )),
                Err(e) => Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ApiResponse::error("Failed to update user", &e.to_string())),
                )),
            }
        }
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(ApiResponse::error(
                "User not found",
                "The requested user does not exist",
            )),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::error(
                "Failed to check user existence",
                &e.to_string(),
            )),
        )),
    }
}

// PUT /api/users/me - Mettre à jour le profil de l'utilisateur connecté
pub async fn update_current_user(
    AuthenticatedUser(user_id): AuthenticatedUser,
    State(state): State<Arc<AppState>>,
    Json(dto): Json<UpdateUserDTO>,
) -> Result<impl IntoResponse, impl IntoResponse> {
    // Validation du DTO
    if let Err(validation_errors) = dto.validate() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ApiResponse::<()>::error(
                "Validation failed",
                &format!("{:?}", validation_errors),
            )),
        ));
    }

    match state.user_service.update_user(&user_id, dto).await {
        Ok(()) => Ok((
            StatusCode::OK,
            Json(ApiResponse::success(
                "Profile updated successfully",
                serde_json::json!({"user_id": user_id}),
            )),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::error(
                "Failed to update profile",
                &e.to_string(),
            )),
        )),
    }
}

// DELETE /api/users/:id - Supprimer un utilisateur (soft delete)
pub async fn delete_user(
    AuthenticatedUser(current_user_id): AuthenticatedUser,
    Path(user_id): Path<Uuid>,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, impl IntoResponse> {
    // Vérifier que l'utilisateur ne peut supprimer que son propre compte
    // (ou implémenter une logique admin si nécessaire)
    if current_user_id != user_id {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ApiResponse::<()>::error(
                "Access denied",
                "You can only delete your own account",
            )),
        ));
    }

    // Vérifier que l'utilisateur existe
    match state.user_service.get_user(&user_id).await {
        Ok(Some(_)) => {
            // Utilisateur existe, procéder à la suppression
            match state.user_service.delete_user(&user_id).await {
                Ok(()) => Ok((
                    StatusCode::OK,
                    Json(ApiResponse::success(
                        "User deleted successfully",
                        serde_json::json!({"user_id": user_id}),
                    )),
                )),
                Err(e) => Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ApiResponse::error("Failed to delete user", &e.to_string())),
                )),
            }
        }
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(ApiResponse::error(
                "User not found",
                "The requested user does not exist",
            )),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::error(
                "Failed to check user existence",
                &e.to_string(),
            )),
        )),
    }
}

// DELETE /api/users/me - Supprimer le compte de l'utilisateur connecté
pub async fn delete_current_user(
    AuthenticatedUser(user_id): AuthenticatedUser,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, impl IntoResponse> {
    match state.user_service.delete_user(&user_id).await {
        Ok(()) => Ok((
            StatusCode::OK,
            Json(ApiResponse::success(
                "Account deleted successfully",
                serde_json::json!({"user_id": user_id}),
            )),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<()>::error(
                "Failed to delete account",
                &e.to_string(),
            )),
        )),
    }
}

// Router pour toutes les routes utilisateurs
pub fn user_routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, get, put};

    axum::Router::new()
        // Routes pour l'utilisateur connecté (/me)
        .route("/users/me", get(get_current_user))
        .route("/users/me", put(update_current_user))
        .route("/users/me", delete(delete_current_user))
        // Routes pour tous les utilisateurs
        .route("/users", get(get_all_users))
        // Routes pour un utilisateur spécifique
        .route("/users/{id}", get(get_user))
        .route("/users/{id}", put(update_user))
        .route("/users/{id}", delete(delete_user))
}
