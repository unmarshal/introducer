use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::Result;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header, request::Builder},
    response::Response,
};
use ed25519_dalek::SigningKey;
use hyper::service::Service;
use hyper_util::service::TowerToHyperService;
use proxeny_coordinator::{
    http::{self, App, Config},
    storage,
};
use proxeny_core::{
    crypto::{hash_value, public_key, sign_value, verify_value},
    protocol::{AdminRequest, admin_payload},
    tree,
};
use serde_json::{Value, json};

const DEPLOYMENT: &str = "reference-test";
const CLIENT: &str = "https://client.example";
const STEWARD: &str = "https://steward.example";
// The Groth16 fixture binds its proof scope to this UTC day.
const NOW: i64 = 1_767_225_600;

struct DataDir(PathBuf);

impl DataDir {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "proxeny-reference-{}",
            hex::encode(storage::random_seed()?)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for DataDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn coordinator(dir: &Path, steward: &SigningKey) -> Result<TowerToHyperService<Router>> {
    let config = Config {
        deployment: DEPLOYMENT.parse()?,
        client_origin: CLIENT.to_string(),
        steward_origin: STEWARD.to_string(),
        steward_pubkey: public_key(steward).parse()?,
        max_leaves: 2,
    };
    let app = App::open(dir, config, || Ok(NOW))?;
    Ok(TowerToHyperService::new(http::router(app)))
}

fn run(test: impl Future<Output = Result<()>>) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(test)
}

fn request(method: Method, path: &str, origin: &str) -> Builder {
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, origin)
}

fn signed(steward: &SigningKey, path: &str, raw: &str, nonce: u128) -> Builder {
    let timestamp = NOW.to_string();
    let nonce = format!("{nonce:032x}");
    let scope = format!("steward:{DEPLOYMENT}");
    let payload = admin_payload(AdminRequest {
        scope: &scope,
        method: "POST",
        path,
        timestamp: &timestamp,
        nonce: &nonce,
        body: raw.as_bytes(),
        signature: "",
    });
    request(Method::POST, path, STEWARD)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-admin-timestamp", timestamp)
        .header("x-admin-nonce", nonce)
        .header("x-admin-sig", sign_value(steward, &payload))
}

async fn json_response(response: Response, status: StatusCode) -> Result<Value> {
    let actual = response.status();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    assert_eq!(response.headers()["referrer-policy"], "no-referrer");
    let body = to_bytes(response.into_body(), 64 * 1024).await?;
    let value = serde_json::from_slice(&body)?;
    assert_eq!(actual, status, "{value}");
    Ok(value)
}

async fn admin(
    service: &TowerToHyperService<Router>,
    steward: &SigningKey,
    path: &str,
    body: Value,
    nonce: u128,
    status: StatusCode,
) -> Result<Value> {
    let raw = body.to_string();
    let response = service
        .call(signed(steward, path, &raw, nonce).body(Body::from(raw))?)
        .await?;
    assert_eq!(
        response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        STEWARD
    );
    json_response(response, status).await
}

async fn client(
    service: &TowerToHyperService<Router>,
    path: &str,
    body: Option<Value>,
    status: StatusCode,
) -> Result<Value> {
    let request = if let Some(body) = body {
        request(Method::POST, path, CLIENT)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))?
    } else {
        request(Method::GET, path, CLIENT).body(Body::empty())?
    };
    let response = service.call(request).await?;
    assert_eq!(
        response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        CLIENT
    );
    json_response(response, status).await
}

#[test]
fn serves_a_persistent_signed_manifest_with_split_cors() -> Result<()> {
    run(async {
        let data = DataDir::new()?;
        let steward = SigningKey::from_bytes(&[9; 32]);
        let service = coordinator(&data.0, &steward)?;
        let manifest = client(&service, "/v1/manifest", None, StatusCode::OK).await?;
        assert_eq!(manifest["D"], DEPLOYMENT);
        assert_eq!(manifest["active_epoch"], Value::Null);
        assert_eq!(manifest["epochs"], json!([]));
        let key = manifest["K"].as_str().unwrap();
        let fingerprint = hash_value(&tree::deployment_manifest(DEPLOYMENT, key));
        assert_eq!(manifest["F"], fingerprint);
        assert!(verify_value(
            key,
            &tree::roster_payload(&fingerprint, None, &[]),
            manifest["roster_signature"].as_str().unwrap(),
        ));

        let reopened = coordinator(&data.0, &steward)?;
        let response = reopened
            .call(request(Method::GET, "/v1/manifest", STEWARD).body(Body::empty())?)
            .await?;
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            STEWARD
        );
        assert_eq!(json_response(response, StatusCode::OK).await?, manifest);

        for (path, origin) in [("/v1/admin/epochs", STEWARD), ("/v1/redeem", CLIENT)] {
            let response = service
                .call(
                    request(Method::OPTIONS, path, origin)
                        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
            assert_eq!(
                response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                origin
            );
            assert_eq!(response.headers()[header::VARY], "Origin");
            assert_eq!(response.headers()["x-content-type-options"], "nosniff");
        }

        for (path, origin) in [("/v1/admin/epochs", CLIENT), ("/v1/redeem", STEWARD)] {
            let response = service
                .call(request(Method::POST, path, origin).body(Body::empty())?)
                .await?;
            assert!(
                !response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            );
            assert_eq!(response.headers()[header::VARY], "Origin");
            json_response(response, StatusCode::FORBIDDEN).await?;
        }
        let response = service
            .call(
                request(Method::POST, "/v1/redeem", CLIENT)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(vec![b'a'; 24 * 1024 + 1]))?,
            )
            .await?;
        json_response(response, StatusCode::PAYLOAD_TOO_LARGE).await?;
        let response = service
            .call(Request::builder().uri("/v1/health").body(Body::empty())?)
            .await?;
        assert_eq!(json_response(response, StatusCode::OK).await?["ok"], true);
        Ok(())
    })
}

#[test]
fn opens_redeems_seals_and_verifies_a_real_board_post() -> Result<()> {
    run(async {
        let data = DataDir::new()?;
        let steward = SigningKey::from_bytes(&[9; 32]);
        let service = coordinator(&data.0, &steward)?;
        let rsa: Value =
            serde_json::from_str(include_str!("../../proxeny-core/fixtures/rsa-pss.json"))?;
        // Generated with the depth-16 Semaphore v4 circuit for slot 0, the on-wire
        // request scope of DEPLOYMENT, and a ciphertext of 4112 repeated ab bytes.
        let board: Value = serde_json::from_str(include_str!("fixtures/board-proof.json"))?;
        let registration = json!({
            "epoch": 1, "spki": rsa["spki"], "opens": NOW - 60, "closes": NOW + 60,
            "activate": false
        });
        let staged = admin(
            &service,
            &steward,
            "/v1/admin/epochs",
            registration,
            1,
            StatusCode::OK,
        )
        .await?;
        assert_eq!(staged["active_epoch"], Value::Null);
        let opened = admin(
            &service,
            &steward,
            "/v1/admin/epochs",
            json!({"epoch": 1}),
            2,
            StatusCode::OK,
        )
        .await?;
        assert_eq!(opened["active_epoch"], 1);
        assert_eq!(opened["key_id"], rsa["key_id"]);

        let token = json!({
            "epoch": 1, "token_msg": rsa["message"], "token_sig": rsa["signature"],
            "commitment": board["commitment"]
        });
        let mut invalid = token.clone();
        invalid["token_sig"] = json!(rsa["wrong_salt"]);
        for (request, expected) in [
            (invalid, "invalid"),
            (token.clone(), "accepted"),
            (token.clone(), "accepted"),
        ] {
            let result = client(&service, "/v1/redeem", Some(request), StatusCode::OK).await?;
            assert_eq!(result["status"], expected);
        }

        let seal_body = json!({"epoch": 1});
        let sealed = admin(
            &service,
            &steward,
            "/v1/admin/seal",
            seal_body.clone(),
            3,
            StatusCode::OK,
        )
        .await?;
        assert_eq!(sealed["added"], 1);
        let replay = admin(
            &service,
            &steward,
            "/v1/admin/seal",
            seal_body,
            3,
            StatusCode::FORBIDDEN,
        )
        .await?;
        assert_eq!(replay["error"], "Administrator nonce already used");
        let manifest = client(&service, "/v1/manifest", None, StatusCode::OK).await?;
        let snapshot = client(&service, "/v1/epochs/1/snapshot", None, StatusCode::OK).await?;
        assert_eq!(snapshot["members"], json!([board["commitment"]]));
        assert_eq!(snapshot["checkpoint"], sealed["checkpoint"]);
        assert_eq!(
            snapshot["checkpoint"][0][6],
            board["proof"]["merkleTreeRoot"]
        );
        assert!(verify_value(
            manifest["K"].as_str().unwrap(),
            &snapshot["checkpoint"][0],
            snapshot["checkpoint"][1].as_str().unwrap(),
        ));
        let enrolled = client(&service, "/v1/redeem", Some(token), StatusCode::OK).await?;
        assert_eq!(enrolled["status"], "already-enrolled");

        let id = "a3".repeat(16);
        let post = json!({
            "epoch": 1, "period": "2026-01-01", "slot": 0, "post_id": id, "iv_hex": "01".repeat(12),
            "ciphertext_hex": "ab".repeat(4096 + 16), "proof": board["proof"]
        });
        let mut bad_proof = post.clone();
        bad_proof["proof"]["points"][0] = json!("0");
        client(
            &service,
            "/v1/board/posts",
            Some(bad_proof),
            StatusCode::FORBIDDEN,
        )
        .await?;
        let created = client(
            &service,
            "/v1/board/posts",
            Some(post.clone()),
            StatusCode::OK,
        )
        .await?;
        assert_eq!(created["post_id"], id);
        let replay = client(
            &service,
            "/v1/board/posts",
            Some(post),
            StatusCode::CONFLICT,
        )
        .await?;
        assert_eq!(replay["error"], "Already spent");
        let posts = client(&service, "/v1/epochs/1/board", None, StatusCode::OK).await?;
        assert_eq!(posts.as_array().unwrap().len(), 1);
        assert_eq!(posts[0]["post_id"], id);

        admin(
            &service,
            &steward,
            "/v1/admin/hide",
            json!({
                "epoch": 1, "object_type": "board_post", "object_id": id
            }),
            4,
            StatusCode::OK,
        )
        .await?;
        assert_eq!(
            client(&service, "/v1/epochs/1/board", None, StatusCode::OK).await?,
            json!([])
        );
        Ok(())
    })
}
