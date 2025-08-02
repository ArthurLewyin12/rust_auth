use crate::models::user::ApiResponse;
use crate::utils::token::{decode_token, is_valid};
use axum::{
    extract::Request,
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::{IntoResponse, Response},
};
use futures_util::future::BoxFuture;
use serde_json::json;
use std::task::{Context, Poll};
use tower::{Layer, Service};
use uuid::Uuid;

#[derive(Clone)]
pub struct AuthLayer {
    pub jwt_secret: String,
}

impl AuthLayer {
    pub fn new(jwt_secret: String) -> Self {
        Self { jwt_secret }
    }
}

impl<S> Layer<S> for AuthLayer {
    type Service = AuthMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthMiddleware {
            inner,
            jwt_secret: self.jwt_secret.clone(),
        }
    }
}

#[derive(Clone)]
pub struct AuthMiddleware<S> {
    inner: S,
    jwt_secret: String,
}

impl<S> Service<Request> for AuthMiddleware<S>
where
    S: Service<Request, Response = Response> + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request) -> Self::Future {
        let headers = request.headers().clone();
        let jwt_secret = self.jwt_secret.clone();

        match authenticate(&headers, &jwt_secret) {
            Ok(user_id) => {
                // Ajouter le user_id aux extensions de la requête
                request.extensions_mut().insert(user_id);

                // Appeler le service suivant
                let future = self.inner.call(request);
                Box::pin(async move {
                    let response: Response = future.await?;
                    Ok(response)
                })
            }
            Err(auth_error) => {
                // Retourner immédiatement une erreur d'authentification
                Box::pin(async move { Ok(auth_error.into_response()) })
            }
        }
    }
}

// Structure pour les erreurs d'authentification
pub struct AuthError {
    status: StatusCode,
    message: String,
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let body = json!(ApiResponse::<()> {
            success: false,
            message: "Authentication failed".to_string(),
            data: None,
            error: Some(self.message),
        });

        (self.status, axum::Json(body)).into_response()
    }
}

// Fonction d'authentification
fn authenticate(headers: &HeaderMap, jwt_secret: &str) -> Result<Uuid, AuthError> {
    // Extraire le header Authorization
    let auth_header = headers
        .get(AUTHORIZATION)
        .ok_or_else(|| AuthError {
            status: StatusCode::UNAUTHORIZED,
            message: "Missing Authorization header".to_string(),
        })?
        .to_str()
        .map_err(|_| AuthError {
            status: StatusCode::UNAUTHORIZED,
            message: "Invalid Authorization header format".to_string(),
        })?;

    // Vérifier le format "Bearer <token>"
    if !auth_header.starts_with("Bearer ") {
        return Err(AuthError {
            status: StatusCode::UNAUTHORIZED,
            message: "Authorization header must start with 'Bearer'".to_string(),
        });
    }

    let token = &auth_header[7..]; // Enlever "Bearer "

    // Décoder le token
    let token_data = decode_token(token, jwt_secret).map_err(|e| AuthError {
        status: StatusCode::UNAUTHORIZED,
        message: format!("Invalid token: {}", e),
    })?;

    // Vérifier si le token est encore valide
    if !is_valid(&token_data.claims) {
        return Err(AuthError {
            status: StatusCode::UNAUTHORIZED,
            message: "Token expired".to_string(),
        });
    }

    // Retourner l'ID de l'utilisateur
    Ok(token_data.claims.sub)
}
