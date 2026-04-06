use axum::{
    extract::{ConnectInfo, State},
    http::StatusCode,
    response::IntoResponse,
    body::Bytes,
};
use sqlx::PgPool;
use std::net::SocketAddr;
use uuid::Uuid;
use prost::Message;

use crate::crypto::chacha::wrap_dek;
use crate::db::vault::retrieve_key;
use crate::proto::secure_vault::{KeyRequest, KeyResponse};

pub async fn handle_interrogation(
    State(pool): State<PgPool>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    bytes: Bytes,
) -> impl IntoResponse {
    let client_ip = addr.ip();

    // 1. Decode Protobuf Request
    let request = match KeyRequest::decode(&*bytes) {
        Ok(req) => req,
        Err(e) => {
            println!("[ERROR] Failed to decode protobuf request: {}", e);
            let response = KeyResponse {
                wrapped_dek: vec![],
                is_approved: false,
                error_message: "Invalid protobuf payload".to_string(),
            };
            return (StatusCode::BAD_REQUEST, response.encode_to_vec()).into_response();
        }
    };

    let file_id = match Uuid::parse_str(&request.file_id) {
        Ok(id) => id,
        Err(_) => {
            let response = KeyResponse {
                wrapped_dek: vec![],
                is_approved: false,
                error_message: "Invalid file_id UUID format".to_string(),
            };
            return (StatusCode::BAD_REQUEST, response.encode_to_vec()).into_response();
        }
    };

    // 2. Fetch Policy from Database
    let policy_result = sqlx::query!(
        r#"
        SELECT allowed_cidr as "allowed_cidr: ipnetwork::IpNetwork", allowed_device_hash
        FROM Access_Policies
        WHERE file_id = $1
        "#,
        file_id
    )
    .fetch_optional(&pool)
    .await;

    let policy = match policy_result {
        Ok(Some(p)) => p,
        Ok(None) => {
            let response = KeyResponse {
                wrapped_dek: vec![],
                is_approved: false,
                error_message: "No access policy defined for this file".to_string(),
            };
            return (StatusCode::FORBIDDEN, response.encode_to_vec()).into_response();
        }
        Err(e) => {
            let response = KeyResponse {
                wrapped_dek: vec![],
                is_approved: false,
                error_message: format!("Database error fetching policy: {}", e),
            };
            return (StatusCode::INTERNAL_SERVER_ERROR, response.encode_to_vec()).into_response();
        }
    };

    // 3. IP Fencing: CIDR Range Validation
    if !policy.allowed_cidr.contains(client_ip) {
        println!(
            "[SECURITY] Blocked request from unauthorized IP {}: not in range {}",
            client_ip, policy.allowed_cidr
        );
        let response = KeyResponse {
            wrapped_dek: vec![],
            is_approved: false,
            error_message: "IP address not allowed".to_string(),
        };
        return (StatusCode::FORBIDDEN, response.encode_to_vec()).into_response();
    }

    // 4. Strict Device Hash Enforcement
    if request.device_hash != policy.allowed_device_hash {
        println!(
            "[SECURITY] Blocked request from IP {} due to hash mismatch: expected {}, got {}",
            client_ip, policy.allowed_device_hash, request.device_hash
        );
        let response = KeyResponse {
            wrapped_dek: vec![],
            is_approved: false,
            error_message: "Invalid device hash".to_string(),
        };
        return (StatusCode::FORBIDDEN, response.encode_to_vec()).into_response();
    }

    // 5. Retrieve Key
    let dek_blob = match retrieve_key(&pool, file_id).await {
        Ok(Some(blob)) => blob,
        Ok(None) => {
            let response = KeyResponse {
                wrapped_dek: vec![],
                is_approved: false,
                error_message: "File not found".to_string(),
            };
            return (StatusCode::NOT_FOUND, response.encode_to_vec()).into_response();
        }
        Err(e) => {
            let response = KeyResponse {
                wrapped_dek: vec![],
                is_approved: false,
                error_message: e,
            };
            return (StatusCode::FORBIDDEN, response.encode_to_vec()).into_response();
        }
    };

    let wrapped_payload = match wrap_dek(&dek_blob) {
        Ok(payload) => payload,
        Err(e) => {
            let response = KeyResponse {
                wrapped_dek: vec![],
                is_approved: false,
                error_message: e,
            };
            return (StatusCode::INTERNAL_SERVER_ERROR, response.encode_to_vec()).into_response();
        }
    };

    // Here we encode the wrapped payload (ephemeral key + nonce + ciphertext) 
    // into the single wrapped_dek bytes field. We could send it as JSON bytes,
    // or as a tightly packed format. We will use JSON serialization within the bytes for now,
    // as WrappedPayload implements Serialize.
    let wrapped_dek_bytes = serde_json::to_vec(&wrapped_payload).unwrap();

    let response = KeyResponse {
        wrapped_dek: wrapped_dek_bytes,
        is_approved: true,
        error_message: String::new(),
    };

    (StatusCode::OK, response.encode_to_vec()).into_response()
}
