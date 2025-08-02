use crate::AppState;
use crate::models::user::{
    ApiResponse, AuthResponse, CreateUserDTO, LoginDTO, LogoutDTO, RefreshResponse,
    RefreshTokenDTO, UserResponse,
};
use crate::utils::pass::compare_password;
use crate::utils::token::{
    generate_and_store_refresh_token, generate_jwt, revoke_refresh_token, verify_refresh_token,
};
use axum::Router;
use axum::extract::{Json, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use std::sync::Arc;
use uuid::Uuid;
use validator::Validate;

pub fn auth_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/refresh", post(refresh))
}

pub async fn register(
    State(state): State<Arc<AppState>>,
    Json(dto): Json<CreateUserDTO>,
) -> Result<impl IntoResponse, impl IntoResponse> {
    // Validation
    if let Err(validation_errors) = dto.validate() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ApiResponse::<()>::error(
                "Validation failed",
                &format!("{:?}", validation_errors),
            )),
        ));
    }

    match state.user_service.create_user(dto).await {
        Ok(user) => Ok((
            StatusCode::CREATED,
            Json(ApiResponse::success("Success", UserResponse::from(user))),
        )),
        Err(e) => Err((
            StatusCode::BAD_REQUEST,
            Json(ApiResponse::error("User creation failed", &e.to_string())),
        )),
    }
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    Json(dto): Json<LoginDTO>,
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

    // Récupérer l'utilisateur par email
    let user = match state.user_service.get_user_by_email(&dto.email).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(ApiResponse::error(
                    "Authentication failed",
                    "Invalid email or password",
                )),
            ));
        }
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse::error("Database error", &e.to_string())),
            ));
        }
    };

    // Vérifier le mot de passe
    match compare_password(&dto.password, &user.password_hash) {
        Ok(true) => {
            // Password correct, générer les tokens
            let user_uuid = Uuid::parse_str(&user.id).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ApiResponse::error("Invalid user ID", &e.to_string())),
                )
            })?;

            // Générer l'access token
            let access_token = generate_jwt(&user.id, &state.jwt_secret).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ApiResponse::error(
                        "Token generation failed",
                        &e.to_string(),
                    )),
                )
            })?;

            // Générer et stocker le refresh token
            let refresh_token = generate_and_store_refresh_token(user_uuid, &state.pool)
                .await
                .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ApiResponse::error(
                            "Refresh token generation failed",
                            &e.to_string(),
                        )),
                    )
                })?;

            // Créer la réponse d'authentification
            let auth_response = AuthResponse {
                access_token,
                refresh_token,
                user: UserResponse::from(user),
            };

            Ok((
                StatusCode::OK,
                Json(ApiResponse::success("Login successful", auth_response)),
            ))
        }
        Ok(false) => Err((
            StatusCode::UNAUTHORIZED,
            Json(ApiResponse::error(
                "Authentication failed",
                "Invalid email or password",
            )),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::error(
                "Password verification failed",
                &e.to_string(),
            )),
        )),
    }
}

pub async fn logout(
    State(state): State<Arc<AppState>>,
    Json(dto): Json<LogoutDTO>,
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

    // Révoquer le refresh token
    match revoke_refresh_token(&dto.refresh_token, &state.pool).await {
        Ok(()) => Ok((
            StatusCode::OK,
            Json(ApiResponse::success(
                "Logout successful",
                serde_json::json!({"message": "You have been logged out successfully"}),
            )),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::error("Logout failed", &e.to_string())),
        )),
    }
}

pub async fn refresh(
    State(state): State<Arc<AppState>>,
    Json(dto): Json<RefreshTokenDTO>,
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

    // Vérifier le refresh token
    match verify_refresh_token(&dto.refresh_token, &state.pool).await {
        Ok(Some(user_uuid)) => {
            // Token valide, générer un nouveau access token
            let access_token =
                generate_jwt(&user_uuid.to_string(), &state.jwt_secret).map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ApiResponse::error(
                            "Token generation failed",
                            &e.to_string(),
                        )),
                    )
                })?;

            let refresh_response = RefreshResponse { access_token };

            Ok((
                StatusCode::OK,
                Json(ApiResponse::success(
                    "Token refreshed successfully",
                    refresh_response,
                )),
            ))
        }
        Ok(None) => Err((
            StatusCode::UNAUTHORIZED,
            Json(ApiResponse::error(
                "Invalid refresh token",
                "Token is invalid, expired, or revoked",
            )),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::error("Database error", &e.to_string())),
        )),
    }
}
