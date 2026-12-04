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
    storage, transport,
};
use proxeny_core::{
    crypto::{
        MLDSA65_PUBLIC_KEY_BYTES, digest, hash_value, mldsa65_verify_value, public_key, sign_value,
        unhex, valid_mldsa65_public_key, verify_value,
    },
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
        let pq_key = manifest["K_pq"].as_str().unwrap();
        assert!(valid_mldsa65_public_key(pq_key));
        let pq_fingerprint = hash_value(&tree::pq_deployment_manifest(DEPLOYMENT, key, pq_key));
        assert_eq!(manifest["F_pq"], pq_fingerprint);
        assert!(verify_value(
            key,
            &tree::pq_key_binding_payload(DEPLOYMENT, &fingerprint, &pq_fingerprint),
            manifest["pq_key_binding_sig"].as_str().unwrap(),
        ));
        assert!(verify_value(
            key,
            &tree::roster_payload(&fingerprint, None, &[]),
            manifest["roster_signature"].as_str().unwrap(),
        ));
        assert!(mldsa65_verify_value(
            pq_key,
            &tree::pq_roster_payload(&fingerprint, &pq_fingerprint, None, "handle_required", &[]),
            manifest["roster_mldsa_sig"].as_str().unwrap(),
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
                    .body(Body::from(vec![b'a'; transport::BODY_LIMIT + 1]))?,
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
            "activate": false, "read_token_hash": digest(&[0xab; 32])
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
        assert_eq!(manifest["posting_policy"], "handle_required");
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
        let pq_key = manifest["K_pq"].as_str().unwrap();
        let pq_key_hash = digest(&unhex::<MLDSA65_PUBLIC_KEY_BYTES>(pq_key).unwrap());
        assert_eq!(
            snapshot["checkpoint_mldsa_sig"],
            sealed["checkpoint_mldsa_sig"]
        );
        assert!(mldsa65_verify_value(
            pq_key,
            &tree::pq_checkpoint_payload(&pq_key_hash, &snapshot["checkpoint"][0]),
            snapshot["checkpoint_mldsa_sig"].as_str().unwrap(),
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
        // Default community policy requires a handle; anonymous writes fail without burning the nullifier.
        let blocked = client(
            &service,
            "/v1/board/posts",
            Some(post.clone()),
            StatusCode::FORBIDDEN,
        )
        .await?;
        assert_eq!(
            blocked["error"],
            "A handle is required to post in this community"
        );
        let updated_policy = admin(
            &service,
            &steward,
            "/v1/admin/policy",
            json!({"posting_policy": "allow_anonymous"}),
            4,
            StatusCode::OK,
        )
        .await?;
        assert_eq!(updated_policy["posting_policy"], "allow_anonymous");
        let manifest_after = client(&service, "/v1/manifest", None, StatusCode::OK).await?;
        assert_eq!(manifest_after["posting_policy"], "allow_anonymous");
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
        let posts = community_read(
            &service,
            "/v1/epochs/1/board",
            &"ab".repeat(32),
            StatusCode::OK,
        )
        .await?;
        assert_eq!(posts.as_array().unwrap().len(), 1);
        assert_eq!(posts[0]["post_id"], id);

        // Conditional GET (ETag / If-None-Match) returns 304 on unchanged reads without bypassing auth.
        let first_board = service
            .call(
                request(Method::GET, "/v1/epochs/1/board", CLIENT)
                    .header("X-Proxeny-Read-Token", "ab".repeat(32))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(first_board.status(), StatusCode::OK);
        assert_eq!(
            first_board.headers()[header::ACCESS_CONTROL_EXPOSE_HEADERS],
            "ETag"
        );
        let board_etag = first_board.headers()[header::ETAG].to_str()?.to_owned();

        let cached_board = service
            .call(
                request(Method::GET, "/v1/epochs/1/board", CLIENT)
                    .header("X-Proxeny-Read-Token", "ab".repeat(32))
                    .header(header::IF_NONE_MATCH, &board_etag)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(cached_board.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(cached_board.headers()[header::ETAG], board_etag);
        assert!(
            to_bytes(cached_board.into_body(), 64 * 1024)
                .await?
                .is_empty()
        );

        let unauth_cached = service
            .call(
                request(Method::GET, "/v1/epochs/1/board", CLIENT)
                    .header(header::IF_NONE_MATCH, &board_etag)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(unauth_cached.status(), StatusCode::UNAUTHORIZED);

        admin(
            &service,
            &steward,
            "/v1/admin/hide",
            json!({
                "epoch": 1, "object_type": "board_post", "object_id": id
            }),
            5,
            StatusCode::OK,
        )
        .await?;
        let invalidated = service
            .call(
                request(Method::GET, "/v1/epochs/1/board", CLIENT)
                    .header("X-Proxeny-Read-Token", "ab".repeat(32))
                    .header(header::IF_NONE_MATCH, &board_etag)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(invalidated.status(), StatusCode::OK);
        assert_ne!(invalidated.headers()[header::ETAG], board_etag);
        assert_eq!(
            serde_json::from_slice::<Value>(&to_bytes(invalidated.into_body(), 64 * 1024).await?)?,
            json!([])
        );
        Ok(())
    })
}

async fn community_read(
    service: &TowerToHyperService<Router>,
    path: &str,
    token: &str,
    status: StatusCode,
) -> Result<Value> {
    let response = service
        .call(
            request(Method::GET, path, CLIENT)
                .header("X-Proxeny-Read-Token", token)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(
        response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        CLIENT
    );
    json_response(response, status).await
}

#[test]
fn gates_community_reads_and_keeps_public_audits_open() -> Result<()> {
    run(async {
        let data = DataDir::new()?;
        let steward = SigningKey::from_bytes(&[9; 32]);
        let service = coordinator(&data.0, &steward)?;
        let rsa: Value =
            serde_json::from_str(include_str!("../../proxeny-core/fixtures/rsa-pss.json"))?;
        let token = "ab".repeat(32);
        let hash = digest(&[0xab; 32]);
        let mut registration =
            json!({"epoch": 1, "spki": rsa["spki"], "opens": NOW - 60, "closes": NOW + 60});
        let rejected = admin(
            &service,
            &steward,
            "/v1/admin/epochs",
            registration.clone(),
            1,
            StatusCode::BAD_REQUEST,
        )
        .await?;
        assert_eq!(rejected["error"], "Epoch requires read token hash");
        registration["read_token_hash"] = json!(hash);
        let opened = admin(
            &service,
            &steward,
            "/v1/admin/epochs",
            registration,
            2,
            StatusCode::OK,
        )
        .await?;
        assert!(opened.get("read_token_hash").is_none());
        let hid = "12".repeat(32);
        let absent_hid = "34".repeat(32);
        let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
        db.execute("INSERT INTO intros (hid, epoch, req_sig_pub, resp_sig_pub, created_at) VALUES (?, 1, ?, ?, ?)",
            rusqlite::params![hid, public_key(&steward), public_key(&steward), NOW])?;
        // A second epoch with a distinct pin exercises epoch scoping independently of RSA rotation.
        db.execute("INSERT INTO epochs SELECT 2, spki, 'second-key', opens, closes, 'second-fingerprint' FROM epochs WHERE epoch = 1", [])?;
        db.execute(
            "INSERT INTO epoch_read_tokens VALUES (2, ?)",
            [digest(&[0xcd; 32])],
        )?;
        drop(db);

        let routes = [
            "board".to_owned(),
            "comments".to_owned(),
            "comment-counts".to_owned(),
            "responses".to_owned(),
            "mailbox".to_owned(),
            "polls".to_owned(),
            "personas".to_owned(),
            format!("intros/{hid}"),
            format!("intros/{absent_hid}"),
        ];
        for route in &routes {
            let path = format!("/v1/epochs/1/{route}");
            let missing = client(&service, &path, None, StatusCode::UNAUTHORIZED).await?;
            assert_eq!(missing["error"], "Read token required");
            let no_origin = service
                .call(Request::builder().uri(&path).body(Body::empty())?)
                .await?;
            assert_eq!(
                json_response(no_origin, StatusCode::UNAUTHORIZED).await?,
                missing
            );
            for raw in [
                String::new(),
                "ab".repeat(31),
                "ab".repeat(33),
                "AB".repeat(32),
                "gg".repeat(32),
                "cd".repeat(32),
                format!("{token},{token}"),
            ] {
                let invalid =
                    community_read(&service, &path, &raw, StatusCode::UNAUTHORIZED).await?;
                assert_eq!(invalid["error"], "Invalid read token");
            }
            let duplicate = service
                .call(
                    request(Method::GET, &path, CLIENT)
                        .header("x-proxeny-read-token", &token)
                        .header("X-Proxeny-Read-Token", &token)
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(
                json_response(duplicate, StatusCode::UNAUTHORIZED).await?["error"],
                "Duplicate read token header"
            );
            let non_ascii = service
                .call(
                    request(Method::GET, &path, CLIENT)
                        .header(
                            "x-proxeny-read-token",
                            header::HeaderValue::from_bytes(&[0xff])?,
                        )
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(
                json_response(non_ascii, StatusCode::UNAUTHORIZED).await?["error"],
                "Invalid read token"
            );
            let status = if route == &format!("intros/{absent_hid}") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::OK
            };
            community_read(&service, &path, &token, status).await?;
            let other_epoch = format!("/v1/epochs/2/{route}");
            community_read(&service, &other_epoch, &token, StatusCode::UNAUTHORIZED).await?;
            let unknown_epoch = format!("/v1/epochs/3/{route}");
            assert_eq!(
                community_read(&service, &unknown_epoch, &token, StatusCode::UNAUTHORIZED).await?["error"],
                "Read token required"
            );

            let preflight = service
                .call(
                    request(Method::OPTIONS, &path, CLIENT)
                        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                        .header(
                            header::ACCESS_CONTROL_REQUEST_HEADERS,
                            "X-Proxeny-Read-Token",
                        )
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
            assert_eq!(
                preflight.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS],
                transport::ALLOWED_READ_HEADERS
            );
            assert_eq!(
                preflight.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                CLIENT
            );
            let wrong_origin = service
                .call(
                    request(Method::GET, &path, STEWARD)
                        .header("x-proxeny-read-token", &token)
                        .body(Body::empty())?,
                )
                .await?;
            json_response(wrong_origin, StatusCode::FORBIDDEN).await?;
            let wrong_method = service
                .call(
                    request(Method::OPTIONS, &path, CLIENT)
                        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                        .body(Body::empty())?,
                )
                .await?;
            json_response(wrong_method, StatusCode::FORBIDDEN).await?;
        }
        for path in ["/v1/health", "/v1/manifest", "/v1/epochs/1/snapshot"] {
            let response = service
                .call(Request::builder().uri(path).body(Body::empty())?)
                .await?;
            let public = json_response(response, StatusCode::OK).await?.to_string();
            assert!(!public.contains("read_token_hash"));
            assert!(!public.contains(&hash));
            assert!(!public.contains(&token));
        }
        for path in ["/v1/manifest", "/v1/epochs/1/snapshot"] {
            let preflight = service
                .call(
                    request(Method::OPTIONS, path, CLIENT)
                        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
            assert_eq!(
                preflight.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS],
                transport::ALLOWED_PUBLIC_READ_HEADERS
            );
        }
        Ok(())
    })
}

#[test]
fn migrates_legacy_epochs_fail_closed_and_pins_once() -> Result<()> {
    run(async {
        let data = DataDir::new()?;
        let steward = SigningKey::from_bytes(&[9; 32]);
        let service = coordinator(&data.0, &steward)?;
        let rsa: Value =
            serde_json::from_str(include_str!("../../proxeny-core/fixtures/rsa-pss.json"))?;
        let token = "ab".repeat(32);
        let hash = digest(&[0xab; 32]);
        admin(
            &service,
            &steward,
            "/v1/admin/epochs",
            json!({"epoch": 1, "spki": rsa["spki"],
            "opens": NOW - 60, "closes": NOW + 60, "read_token_hash": hash}),
            1,
            StatusCode::OK,
        )
        .await?;
        let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
        db.execute("DROP TABLE epoch_read_tokens", [])?;
        drop(db);
        drop(service);
        let service = coordinator(&data.0, &steward)?;
        let snapshot = client(&service, "/v1/epochs/1/snapshot", None, StatusCode::OK).await?;
        admin(
            &service,
            &steward,
            "/v1/admin/epochs",
            json!({"epoch": 1}),
            2,
            StatusCode::OK,
        )
        .await?;
        assert_eq!(
            community_read(
                &service,
                "/v1/epochs/1/board",
                &token,
                StatusCode::UNAUTHORIZED
            )
            .await?["error"],
            "Read token required"
        );
        admin(
            &service,
            &steward,
            "/v1/admin/epochs",
            json!({"epoch": 1, "read_token_hash": "bad"}),
            3,
            StatusCode::BAD_REQUEST,
        )
        .await?;
        for nonce in [4, 5] {
            admin(
                &service,
                &steward,
                "/v1/admin/epochs",
                json!({"epoch": 1, "read_token_hash": hash}),
                nonce,
                StatusCode::OK,
            )
            .await?;
        }
        let conflict = admin(
            &service,
            &steward,
            "/v1/admin/epochs",
            json!({"epoch": 1, "read_token_hash": digest(&[0xcd; 32])}),
            6,
            StatusCode::CONFLICT,
        )
        .await?;
        assert_eq!(conflict["error"], "Epoch read token hash is already pinned");
        let reopened = coordinator(&data.0, &steward)?;
        assert_eq!(
            community_read(&reopened, "/v1/epochs/1/board", &token, StatusCode::OK).await?,
            json!([])
        );
        assert_eq!(
            client(&reopened, "/v1/epochs/1/snapshot", None, StatusCode::OK).await?,
            snapshot
        );
        let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
        let pinned: String = db.query_row(
            "SELECT token_hash FROM epoch_read_tokens WHERE epoch = 1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(pinned, hash);
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM epoch_read_tokens", [], |row| row
                .get::<_, i64>(0))?,
            1
        );
        Ok(())
    })
}

#[test]
fn persona_lifecycle_reserves_handles_and_rolls_back_rejected_proofs() -> Result<()> {
    run(async {
        let data = DataDir::new()?;
        let steward = SigningKey::from_bytes(&[9; 32]);
        let service = coordinator(&data.0, &steward)?;
        let fixture: Value = serde_json::from_str(include_str!("fixtures/personas.json"))?;
        let rsa: Value =
            serde_json::from_str(include_str!("../../proxeny-core/fixtures/rsa-pss.json"))?;
        admin(
            &service,
            &steward,
            "/v1/admin/epochs",
            json!({"epoch": 1, "spki": rsa["spki"], "opens": NOW - 60, "closes": NOW + 60,
                "read_token_hash": digest(&[0xab; 32])}),
            100,
            StatusCode::OK,
        )
        .await?;
        client(
            &service,
            "/v1/redeem",
            Some(json!({"epoch": 1,
            "token_msg": rsa["message"], "token_sig": rsa["signature"],
            "commitment": fixture["commitments"][0]})),
            StatusCode::OK,
        )
        .await?;
        admin(
            &service,
            &steward,
            "/v1/admin/seal",
            json!({"epoch": 1}),
            101,
            StatusCode::OK,
        )
        .await?;

        let missing = client(
            &service,
            "/v1/epochs/1/personas",
            None,
            StatusCode::UNAUTHORIZED,
        )
        .await?;
        assert_eq!(missing["error"], "Read token required");
        community_read(
            &service,
            "/v1/epochs/1/personas",
            &"ac".repeat(32),
            StatusCode::UNAUTHORIZED,
        )
        .await?;
        let claim = client(
            &service,
            "/v1/personas/claim",
            Some(fixture["claim"].clone()),
            StatusCode::OK,
        )
        .await?;
        assert_eq!(claim["persona_pk_hash"], fixture["hashes"][0]);
        assert_persona_rejection(
            &service,
            "/v1/personas/claim",
            &fixture["duplicateHandle"],
            StatusCode::CONFLICT,
            "Handle already taken",
        )
        .await?;
        assert_persona_rejection(
            &service,
            "/v1/personas/claim",
            &fixture["duplicatePersona"],
            StatusCode::CONFLICT,
            "Persona already exists",
        )
        .await?;
        let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
        assert_eq!(
            db.query_row("SELECT count(*) FROM nullifiers", [], |r| r
                .get::<_, i64>(0))?,
            1
        );
        drop(db);

        // A valid post rejected by moderation leaves its nullifier unused.
        admin(
            &service,
            &steward,
            "/v1/admin/mute-persona",
            json!({"persona_pk_hash": fixture["hashes"][0]}),
            102,
            StatusCode::OK,
        )
        .await?;
        admin(
            &service,
            &steward,
            "/v1/admin/mute-persona",
            json!({"persona_pk_hash": fixture["hashes"][0]}),
            103,
            StatusCode::OK,
        )
        .await?;
        assert_persona_rejection(
            &service,
            "/v1/board/posts",
            &fixture["post"],
            StatusCode::FORBIDDEN,
            "Persona is muted",
        )
        .await?;
        let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
        assert_eq!(
            db.query_row("SELECT count(*) FROM nullifiers", [], |r| r
                .get::<_, i64>(0))?,
            1
        );
        drop(db);
        for _ in 0..2 {
            let burned = client(
                &service,
                "/v1/personas/burn",
                Some(fixture["burns"][0].clone()),
                StatusCode::OK,
            )
            .await?;
            assert_eq!(burned["status"], "burned");
        }
        assert_persona_rejection(
            &service,
            "/v1/board/posts",
            &fixture["post"],
            StatusCode::FORBIDDEN,
            "Persona is burned",
        )
        .await?;
        let muted = admin(
            &service,
            &steward,
            "/v1/admin/mute-persona",
            json!({"persona_pk_hash": fixture["hashes"][0]}),
            104,
            StatusCode::CONFLICT,
        )
        .await?;
        assert_eq!(muted["error"], "Persona is burned");
        assert_persona_rejection(
            &service,
            "/v1/personas/claim",
            &fixture["duplicateHandle"],
            StatusCode::CONFLICT,
            "Handle already taken",
        )
        .await?;
        client(
            &service,
            "/v1/personas/claim",
            Some(fixture["rotation"].clone()),
            StatusCode::OK,
        )
        .await?;
        assert_persona_rejection(
            &service,
            "/v1/personas/claim",
            &fixture["exhausted"],
            StatusCode::CONFLICT,
            "Already spent",
        )
        .await?;
        let rows = community_read(
            &service,
            "/v1/epochs/1/personas",
            &"ab".repeat(32),
            StatusCode::OK,
        )
        .await?;
        assert_eq!(rows.as_array().unwrap().len(), 2);
        assert!(
            rows.as_array()
                .unwrap()
                .iter()
                .all(|row| row["active_in_epoch"] == 1)
        );
        assert!(
            rows.as_array()
                .unwrap()
                .windows(2)
                .all(|pair| pair[0]["persona_pk_hash"].as_str()
                    < pair[1]["persona_pk_hash"].as_str())
        );
        assert!(
            rows.as_array()
                .unwrap()
                .iter()
                .all(|row| row.get("persona_pk").is_none())
        );

        admin(
            &service,
            &steward,
            "/v1/admin/epochs",
            json!({"epoch": 2, "spki": fixture["epoch2Spki"], "opens": NOW - 60, "closes": NOW + 60,
                "read_token_hash": digest(&[0xcd; 32])}),
            105,
            StatusCode::OK,
        )
        .await?;
        client(
            &service,
            "/v1/redeem",
            Some(fixture["redemption2"].clone()),
            StatusCode::OK,
        )
        .await?;
        admin(
            &service,
            &steward,
            "/v1/admin/seal",
            json!({"epoch": 2}),
            106,
            StatusCode::OK,
        )
        .await?;
        assert_persona_rejection(
            &service,
            "/v1/personas/activate",
            &fixture["activateBurned"],
            StatusCode::FORBIDDEN,
            "Persona is burned",
        )
        .await?;
        assert_persona_rejection(
            &service,
            "/v1/board/posts",
            &fixture["post2"],
            StatusCode::FORBIDDEN,
            "Persona is not active in this epoch",
        )
        .await?;
        client(
            &service,
            "/v1/personas/activate",
            Some(fixture["activate"].clone()),
            StatusCode::OK,
        )
        .await?;
        assert_persona_rejection(
            &service,
            "/v1/personas/activate",
            &fixture["activateAgain"],
            StatusCode::CONFLICT,
            "Persona already active in this epoch",
        )
        .await?;
        client(
            &service,
            "/v1/board/posts",
            Some(fixture["post2"].clone()),
            StatusCode::OK,
        )
        .await?;
        let rows = community_read(
            &service,
            "/v1/epochs/2/board",
            &"cd".repeat(32),
            StatusCode::OK,
        )
        .await?;
        assert_eq!(rows[0]["persona_pk_hash"], fixture["hashes"][1]);
        let rows = community_read(
            &service,
            "/v1/epochs/2/personas",
            &"cd".repeat(32),
            StatusCode::OK,
        )
        .await?;
        let rotation = rows
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["persona_pk_hash"] == fixture["hashes"][1])
            .unwrap();
        assert_eq!(rotation["active_in_epoch"], 1);
        assert_eq!(rotation["status"], "active");

        // M2: Epoch 1 read tokens must never enumerate personas first claimed in Epoch 2.
        let epoch2_only = "99".repeat(32);
        let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
        db.execute(
            "INSERT INTO personas VALUES (?, ?, 'active', 'iv', 'cipher', 999)",
            rusqlite::params![epoch2_only, "88".repeat(32)],
        )?;
        db.execute(
            "INSERT INTO persona_epochs VALUES (2, ?)",
            rusqlite::params![epoch2_only],
        )?;
        drop(db);
        let epoch1_personas = community_read(
            &service,
            "/v1/epochs/1/personas",
            &"ab".repeat(32),
            StatusCode::OK,
        )
        .await?;
        assert!(
            !epoch1_personas
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["persona_pk_hash"] == epoch2_only),
            "epoch 1 persona listing must not leak epoch 2 personas"
        );
        let epoch2_personas = community_read(
            &service,
            "/v1/epochs/2/personas",
            &"cd".repeat(32),
            StatusCode::OK,
        )
        .await?;
        let e2_row = epoch2_personas
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["persona_pk_hash"] == epoch2_only)
            .expect("epoch 2 persona visible in epoch 2");
        assert_eq!(e2_row["active_in_epoch"], 1);
        Ok(())
    })
}

async fn assert_persona_rejection(
    service: &TowerToHyperService<Router>,
    route: &str,
    body: &Value,
    status: StatusCode,
    message: &str,
) -> Result<()> {
    let response = client(service, route, Some(body.clone()), status).await?;
    assert_eq!(response["error"], message);
    Ok(())
}

#[test]
fn migrates_legacy_board_persona_column_idempotently() -> Result<()> {
    let data = DataDir::new()?;
    let steward = SigningKey::from_bytes(&[9; 32]);
    let service = coordinator(&data.0, &steward)?;
    drop(service);
    let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
    let legacy_key = SigningKey::from_bytes(&[11; 32]);
    let legacy_pk = public_key(&legacy_key);
    let legacy_pk_hash = digest(legacy_key.verifying_key().as_bytes());
    db.execute_batch(
        "DROP TABLE board_posts;
        CREATE TABLE board_posts (
            post_id TEXT PRIMARY KEY, epoch INTEGER NOT NULL REFERENCES epochs,
            iv_hex TEXT NOT NULL, ciphertext_hex TEXT NOT NULL, created_at INTEGER NOT NULL,
            hidden INTEGER NOT NULL DEFAULT 0 CHECK(hidden IN (0, 1)),
            edit_pubkey TEXT
        ) STRICT;
        INSERT INTO epochs VALUES (1, 'spki', 'key', 1, 2, 'fingerprint');
        INSERT INTO board_posts VALUES ('legacy', 1, 'iv', 'ciphertext', 1, 0, NULL);",
    )?;
    db.execute(
        "INSERT INTO board_posts VALUES ('legacy-keyed', 1, 'iv2', 'ciphertext2', 2, 0, ?)",
        [&legacy_pk],
    )?;
    drop(db);
    for _ in 0..2 {
        drop(coordinator(&data.0, &steward)?);
    }
    let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
    let count: i64 = db.query_row(
        "SELECT count(*) FROM pragma_table_info('board_posts') WHERE name IN ('persona_pk_hash', 'edit_pubkey_hash', 'revision', 'updated_at')",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(count, 4);
    let row = db.query_row(
        "SELECT ciphertext_hex, persona_pk_hash FROM board_posts WHERE post_id = 'legacy'",
        [],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
    )?;
    assert_eq!(row, ("ciphertext".to_string(), None));
    let edit_columns = db.query_row(
        "SELECT edit_pubkey_hash, revision, updated_at FROM board_posts WHERE post_id = 'legacy'",
        [],
        |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<i64>>(2)?,
            ))
        },
    )?;
    assert_eq!(edit_columns, (None, 0, None));
    let migrated_keyed = db.query_row(
        "SELECT edit_pubkey_hash, edit_pubkey FROM board_posts WHERE post_id = 'legacy-keyed'",
        [],
        |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, Option<String>>(1)?,
            ))
        },
    )?;
    assert_eq!(migrated_keyed, (Some(legacy_pk_hash), None));
    assert!(
        db.execute("UPDATE board_posts SET persona_pk_hash = 'unknown'", [])
            .is_err()
    );
    Ok(())
}

fn signed_board_edit(key: &SigningKey, post_id: &str, revision: i64) -> Value {
    let ciphertext = vec![0xab; 4112];
    json!({"epoch": 1, "post_id": post_id, "revision": revision,
        "iv_hex": "cd".repeat(12), "ciphertext_hex": hex::encode(&ciphertext),
        "edit_pubkey": public_key(key),
        "edit_sig": sign_value(key, &json!(["proxeny-board-edit-v1", DEPLOYMENT, "1", post_id,
            revision.to_string(), digest(&ciphertext)]))})
}

fn signed_board_delete(key: &SigningKey, post_id: &str) -> Value {
    json!({"epoch": 1, "post_id": post_id,
        "edit_pubkey": public_key(key),
        "edit_sig": sign_value(key, &json!(["proxeny-board-delete-v1", DEPLOYMENT, "1", post_id]))})
}

fn seed_editable_board(db: &rusqlite::Connection, key: &SigningKey, post_id: &str) -> Result<()> {
    db.execute_batch(
        "INSERT OR IGNORE INTO epochs VALUES (1, 'spki', 'key', 1, 2, 'fingerprint');
        INSERT OR IGNORE INTO epochs VALUES (2, 'spki2', 'key2', 2, 3, 'fingerprint2');",
    )?;
    storage::set_setting(db, "active_epoch", "1")?;
    db.execute(
        "INSERT INTO board_posts (post_id, epoch, iv_hex, ciphertext_hex, created_at, edit_pubkey_hash)
        VALUES (?, 1, ?, ?, 1, ?)",
        rusqlite::params![
            post_id,
            "cd".repeat(12),
            "ef".repeat(4112),
            digest(key.verifying_key().as_bytes())
        ],
    )?;
    Ok(())
}

#[test]
fn board_edit_delete_http_lifecycle_and_atomic_conflicts() -> Result<()> {
    run(async {
        let data = DataDir::new()?;
        let key = SigningKey::from_bytes(&[7; 32]);
        let wrong = SigningKey::from_bytes(&[8; 32]);
        let service = coordinator(&data.0, &wrong)?;
        let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
        let id = "ab".repeat(16);
        seed_editable_board(&db, &key, &id)?;
        client(
            &service,
            "/v1/board/posts/edit",
            Some(signed_board_edit(&wrong, &id, 1)),
            StatusCode::FORBIDDEN,
        )
        .await?;
        client(
            &service,
            "/v1/board/posts/delete",
            Some(signed_board_delete(&wrong, &id)),
            StatusCode::FORBIDDEN,
        )
        .await?;
        client(
            &service,
            "/v1/board/posts/edit",
            Some(signed_board_edit(&key, &"aa".repeat(16), 1)),
            StatusCode::NOT_FOUND,
        )
        .await?;
        // Simultaneous requests for revision 1 must yield one commit and one conflict.
        let raw = signed_board_edit(&key, &id, 1).to_string();
        let make = || {
            request(Method::POST, "/v1/board/posts/edit", CLIENT)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(raw.clone()))
        };
        let first_service = service.clone();
        let first_request = make()?;
        let first = tokio::spawn(async move { first_service.call(first_request).await });
        let second = service.call(make()?).await?;
        let mut statuses = [first.await??.status(), second.status()];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
        for revision in 2..=20 {
            let result = client(
                &service,
                "/v1/board/posts/edit",
                Some(signed_board_edit(&key, &id, revision)),
                StatusCode::OK,
            )
            .await?;
            assert_eq!(
                result,
                json!({"post_id": id, "revision": revision, "updated_at": NOW})
            );
        }
        let cap = client(
            &service,
            "/v1/board/posts/edit",
            Some(signed_board_edit(&key, &id, 20)),
            StatusCode::CONFLICT,
        )
        .await?;
        assert_eq!(cap["error"], "Post edit limit reached");
        for _ in 0..2 {
            let result = client(
                &service,
                "/v1/board/posts/delete",
                Some(signed_board_delete(&key, &id)),
                StatusCode::OK,
            )
            .await?;
            assert_eq!(result, json!({"post_id": id, "deleted": true}));
        }
        let hidden = client(
            &service,
            "/v1/board/posts/edit",
            Some(signed_board_edit(&key, &id, 20)),
            StatusCode::CONFLICT,
        )
        .await?;
        assert_eq!(hidden["error"], "Post is hidden");
        // Idempotent deletion still authenticates the caller.
        client(
            &service,
            "/v1/board/posts/delete",
            Some(signed_board_delete(&wrong, &id)),
            StatusCode::FORBIDDEN,
        )
        .await?;
        storage::set_setting(&db, "active_epoch", "2")?;
        for (route, body) in [
            ("edit", signed_board_edit(&key, &id, 20)),
            ("delete", signed_board_delete(&key, &id)),
        ] {
            let result = client(
                &service,
                &format!("/v1/board/posts/{route}"),
                Some(body),
                StatusCode::CONFLICT,
            )
            .await?;
            assert_eq!(result["error"], "Epoch is not active");
        }
        Ok(())
    })
}

#[test]
fn persona_edit_permissions_and_self_delete_are_independent() -> Result<()> {
    run(async {
        let data = DataDir::new()?;
        let key = SigningKey::from_bytes(&[7; 32]);
        let service = coordinator(&data.0, &key)?;
        let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
        for (index, status) in ["active", "muted", "burned"].iter().enumerate() {
            let id = format!("{index:032x}");
            seed_editable_board(&db, &key, &id)?;
            db.execute(
                "INSERT INTO personas VALUES (?, ?, ?, 'iv', 'cipher', 1)",
                rusqlite::params![id, id, status],
            )?;
            db.execute(
                "UPDATE board_posts SET persona_pk_hash = ? WHERE post_id = ?",
                [&id, &id],
            )?;
            // Even an active persona must be present in the post's epoch.
            client(
                &service,
                "/v1/board/posts/edit",
                Some(signed_board_edit(&key, &id, 1)),
                StatusCode::FORBIDDEN,
            )
            .await?;
            db.execute("INSERT INTO persona_epochs VALUES (1, ?)", [&id])?;
            let expected = if *status == "active" {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            client(
                &service,
                "/v1/board/posts/edit",
                Some(signed_board_edit(&key, &id, 1)),
                expected,
            )
            .await?;
            client(
                &service,
                "/v1/board/posts/delete",
                Some(signed_board_delete(&key, &id)),
                StatusCode::OK,
            )
            .await?;
        }
        Ok(())
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModelPersona {
    Anonymous,
    Active,
    Muted,
    Burned,
}

#[test]
fn randomized_board_edits_match_tla_transitions() -> Result<()> {
    run(async {
        let data = DataDir::new()?;
        let key = SigningKey::from_bytes(&[7; 32]);
        let service = coordinator(&data.0, &key)?;
        let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
        // Reproducible traces of BoardEdits.tla's six actions, with rejected actions stuttering.
        let mut rng = 0x1234_5678_u64;
        for trace in 0..48 {
            let id = format!("{trace:032x}");
            seed_editable_board(&db, &key, &id)?;
            let mut persona = if trace % 2 == 0 {
                ModelPersona::Anonymous
            } else {
                ModelPersona::Active
            };
            if persona == ModelPersona::Active {
                db.execute(
                    "INSERT INTO personas VALUES (?, ?, 'active', 'iv', 'cipher', 1)",
                    [&id, &id],
                )?;
                db.execute("INSERT INTO persona_epochs VALUES (1, ?)", [&id])?;
                db.execute(
                    "UPDATE board_posts SET persona_pk_hash = ? WHERE post_id = ?",
                    [&id, &id],
                )?;
            }
            let original_hash: Option<String> = db.query_row(
                "SELECT persona_pk_hash FROM board_posts WHERE post_id = ?",
                [&id],
                |r| r.get(0),
            )?;
            let mut revision = 0;
            let mut hidden = false;
            let mut active_epoch = 1;
            for _ in 0..40 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let before = db.query_row("SELECT iv_hex, ciphertext_hex, revision, updated_at, hidden FROM board_posts WHERE post_id = ?", [&id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, Option<i64>>(3)?, r.get::<_, bool>(4)?)))?;
                let mut changed = false;
                match rng % 6 {
                    0 => {
                        let allowed = active_epoch == 1
                            && !hidden
                            && revision < 20
                            && matches!(persona, ModelPersona::Anonymous | ModelPersona::Active);
                        let expected = if active_epoch != 1 || hidden {
                            StatusCode::CONFLICT
                        } else if matches!(persona, ModelPersona::Muted | ModelPersona::Burned) {
                            StatusCode::FORBIDDEN
                        } else if revision == 20 {
                            StatusCode::CONFLICT
                        } else {
                            StatusCode::OK
                        };
                        client(
                            &service,
                            "/v1/board/posts/edit",
                            Some(signed_board_edit(&key, &id, (revision + 1).min(20))),
                            expected,
                        )
                        .await?;
                        if allowed {
                            revision += 1;
                            changed = true;
                        }
                    }
                    1 => {
                        let expected = if active_epoch == 1 {
                            StatusCode::OK
                        } else {
                            StatusCode::CONFLICT
                        };
                        client(
                            &service,
                            "/v1/board/posts/delete",
                            Some(signed_board_delete(&key, &id)),
                            expected,
                        )
                        .await?;
                        if active_epoch == 1 {
                            changed = !hidden;
                            hidden = true;
                        }
                    }
                    2 => {
                        admin(
                            &service,
                            &key,
                            "/v1/admin/hide",
                            json!({"epoch": 1, "object_type": "board_post", "object_id": id}),
                            u128::from(rng),
                            StatusCode::OK,
                        )
                        .await?;
                        changed = !hidden;
                        hidden = true;
                    }
                    3 if persona == ModelPersona::Active => {
                        db.execute(
                            "UPDATE personas SET status = 'muted' WHERE persona_pk_hash = ?",
                            [&id],
                        )?;
                        persona = ModelPersona::Muted;
                    }
                    4 if matches!(persona, ModelPersona::Active | ModelPersona::Muted) => {
                        db.execute(
                            "UPDATE personas SET status = 'burned' WHERE persona_pk_hash = ?",
                            [&id],
                        )?;
                        persona = ModelPersona::Burned;
                    }
                    5 => {
                        storage::set_setting(&db, "active_epoch", "2")?;
                        active_epoch = 2;
                    }
                    _ => {}
                }
                let after = db.query_row("SELECT iv_hex, ciphertext_hex, revision, updated_at, hidden FROM board_posts WHERE post_id = ?", [&id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, Option<i64>>(3)?, r.get::<_, bool>(4)?)))?;
                assert_eq!(after.2, revision);
                assert_eq!(after.4, hidden);
                assert!(after.2 == before.2 || after.2 == before.2 + 1);
                assert!(!before.4 || after.4);
                if !changed {
                    assert_eq!(after, before);
                }
                let hash: Option<String> = db.query_row(
                    "SELECT persona_pk_hash FROM board_posts WHERE post_id = ?",
                    [&id],
                    |r| r.get(0),
                )?;
                assert_eq!(hash, original_hash);
            }
        }
        Ok(())
    })
}

#[test]
fn comment_lifecycle_counts_filter_and_atomic_edit() -> Result<()> {
    run(async {
        let data = DataDir::new()?;
        let key = SigningKey::from_bytes(&[7; 32]);
        let steward = SigningKey::from_bytes(&[8; 32]);
        let service = coordinator(&data.0, &steward)?;
        let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
        seed_editable_board(&db, &key, &"ab".repeat(16))?;
        db.execute(
            "INSERT INTO epoch_read_tokens VALUES (1, ?)",
            [digest(&[0xab; 32])],
        )?;
        let tag = "cd".repeat(32);
        let other_tag = "ef".repeat(32);
        for (id, epoch, thread_tag) in [
            ("11", 1, &tag),
            ("22", 1, &tag),
            ("33", 1, &other_tag),
            ("44", 2, &tag),
        ] {
            db.execute("INSERT INTO board_comments (comment_id, epoch, thread_tag, iv_hex, ciphertext_hex, created_at, edit_pubkey_hash) VALUES (?, ?, ?, ?, ?, 1, ?)",
                rusqlite::params![id.repeat(16), epoch, thread_tag, "cd".repeat(12), "ef".repeat(2064), digest(key.verifying_key().as_bytes())])?;
        }
        let read = |path: String| {
            let service = service.clone();
            async move {
                json_response(
                    service
                        .call(
                            request(Method::GET, &path, CLIENT)
                                .header("X-Proxeny-Read-Token", "ab".repeat(32))
                                .body(Body::empty())?,
                        )
                        .await?,
                    StatusCode::OK,
                )
                .await
            }
        };
        assert_eq!(
            read("/v1/epochs/1/comment-counts".into()).await?,
            json!({&tag: 2, &other_tag: 1})
        );
        let rows = read(format!("/v1/epochs/1/comments?tag={tag}")).await?;
        assert_eq!(rows.as_array().unwrap().len(), 2);
        assert_eq!(rows[0]["comment_id"], "11".repeat(16));
        assert_eq!(rows[1]["comment_id"], "22".repeat(16));
        for route in ["comments", "comment-counts"] {
            client(
                &service,
                &format!("/v1/epochs/1/{route}"),
                None,
                StatusCode::UNAUTHORIZED,
            )
            .await?;
        }
        let malformed = service
            .call(
                request(Method::GET, "/v1/epochs/1/comments?tag=bad", CLIENT)
                    .header("X-Proxeny-Read-Token", "ab".repeat(32))
                    .body(Body::empty())?,
            )
            .await?;
        json_response(malformed, StatusCode::BAD_REQUEST).await?;
        let id = "11".repeat(16);
        let edit = |key: &SigningKey, revision: i64| {
            json!({"epoch": 1, "comment_id": id, "revision": revision,
            "iv_hex": "ab".repeat(12), "ciphertext_hex": "cd".repeat(2064),
            "edit_pubkey": public_key(key),
            "edit_sig": sign_value(key, &json!(["proxeny-comment-edit-v1", DEPLOYMENT, "1", id, revision.to_string(), digest(&[0xcd; 2064])]))})
        };
        client(
            &service,
            "/v1/board/comments/edit",
            Some(edit(&steward, 1)),
            StatusCode::FORBIDDEN,
        )
        .await?;
        let raw = edit(&key, 1).to_string();
        let make = || {
            request(Method::POST, "/v1/board/comments/edit", CLIENT)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(raw.clone()))
        };
        let first_service = service.clone();
        let first_request = make()?;
        let first = tokio::spawn(async move { first_service.call(first_request).await });
        let second = service.call(make()?).await?;
        let mut statuses = [first.await??.status(), second.status()];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
        assert_eq!(
            read(format!("/v1/epochs/1/comments?tag={tag}")).await?[0]["thread_tag"],
            tag
        );
        for revision in 2..=20 {
            client(
                &service,
                "/v1/board/comments/edit",
                Some(edit(&key, revision)),
                StatusCode::OK,
            )
            .await?;
        }
        client(
            &service,
            "/v1/board/comments/edit",
            Some(edit(&key, 20)),
            StatusCode::CONFLICT,
        )
        .await?;
        let deletion = json!({"epoch": 1, "comment_id": id,
            "edit_pubkey": public_key(&key),
            "edit_sig": sign_value(&key, &json!(["proxeny-comment-delete-v1", DEPLOYMENT, "1", id]))});
        for _ in 0..2 {
            client(
                &service,
                "/v1/board/comments/delete",
                Some(deletion.clone()),
                StatusCode::OK,
            )
            .await?;
        }
        client(
            &service,
            "/v1/board/comments/edit",
            Some(edit(&key, 20)),
            StatusCode::CONFLICT,
        )
        .await?;
        admin(
            &service,
            &steward,
            "/v1/admin/hide",
            json!({"epoch": 1, "object_type": "board_comment", "object_id": "22".repeat(16)}),
            1,
            StatusCode::OK,
        )
        .await?;
        assert_eq!(
            read("/v1/epochs/1/comment-counts".into()).await?,
            json!({other_tag: 1})
        );
        assert_eq!(
            read(format!("/v1/epochs/1/comments?tag={tag}")).await?,
            json!([])
        );
        storage::set_setting(&db, "active_epoch", "2")?;
        client(
            &service,
            "/v1/board/comments/edit",
            Some(edit(&key, 1)),
            StatusCode::CONFLICT,
        )
        .await?;
        client(
            &service,
            "/v1/board/comments/delete",
            Some(deletion),
            StatusCode::CONFLICT,
        )
        .await?;
        Ok(())
    })
}

#[test]
fn private_message_delete_across_active_and_archived_epochs() -> Result<()> {
    run(async {
        let data = DataDir::new()?;
        let resp_key = SigningKey::from_bytes(&[11; 32]);
        let mail_key = SigningKey::from_bytes(&[12; 32]);
        let wrong_key = SigningKey::from_bytes(&[13; 32]);
        let steward = SigningKey::from_bytes(&[8; 32]);
        let service = coordinator(&data.0, &steward)?;
        let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
        seed_editable_board(&db, &resp_key, &"ab".repeat(16))?;
        db.execute(
            "INSERT INTO epoch_read_tokens VALUES (1, ?)",
            [digest(&[0xab; 32])],
        )?;

        let resp_id = "11".repeat(16);
        let resp_legacy_id = "22".repeat(16);
        let mail_id = "33".repeat(16);
        let mail_archived_id = "44".repeat(16);
        let mail_tag = "ee".repeat(32);

        let resp_hash = digest(resp_key.verifying_key().as_bytes());
        let mail_hash = digest(mail_key.verifying_key().as_bytes());
        db.execute(
            "INSERT INTO responses (response_id, epoch, ephem_pub, iv_hex, ciphertext_hex, created_at, delete_pubkey_hash) VALUES (?, 1, ?, ?, ?, 1, ?)",
            rusqlite::params![resp_id, "01".repeat(32), "02".repeat(12), "03".repeat(1040), resp_hash],
        )?;
        db.execute(
            "INSERT INTO responses (response_id, epoch, ephem_pub, iv_hex, ciphertext_hex, created_at, delete_pubkey_hash) VALUES (?, 1, ?, ?, ?, 2, NULL)",
            rusqlite::params![resp_legacy_id, "01".repeat(32), "02".repeat(12), "03".repeat(1040)],
        )?;
        db.execute(
            "INSERT INTO mailbox (msg_id, epoch, tag_hex, ephem_pub, iv_hex, ciphertext_hex, created_at, delete_pubkey_hash) VALUES (?, 1, ?, ?, ?, ?, 1, ?)",
            rusqlite::params![mail_id, mail_tag, "01".repeat(32), "02".repeat(12), "03".repeat(2064), mail_hash],
        )?;
        db.execute(
            "INSERT INTO mailbox (msg_id, epoch, tag_hex, ephem_pub, iv_hex, ciphertext_hex, created_at, delete_pubkey_hash) VALUES (?, 2, ?, ?, ?, ?, 2, ?)",
            rusqlite::params![mail_archived_id, mail_tag, "01".repeat(32), "02".repeat(12), "03".repeat(2064), mail_hash],
        )?;

        let read = |path: String| {
            let service = service.clone();
            async move {
                json_response(
                    service
                        .call(
                            request(Method::GET, &path, CLIENT)
                                .header("X-Proxeny-Read-Token", "ab".repeat(32))
                                .body(Body::empty())?,
                        )
                        .await?,
                    StatusCode::OK,
                )
                .await
            }
        };

        let responses = read("/v1/epochs/1/responses".into()).await?;
        assert_eq!(responses.as_array().unwrap().len(), 2);
        let resp_row = responses
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["response_id"] == resp_id)
            .unwrap();
        assert_eq!(resp_row["delete_pubkey_hash"], resp_hash);

        let mailbox = read(format!("/v1/epochs/1/mailbox?tag={mail_tag}")).await?;
        assert_eq!(mailbox.as_array().unwrap().len(), 1);
        assert_eq!(mailbox[0]["delete_pubkey_hash"], mail_hash);

        let sign_delete = |domain: &str, epoch: i64, id_field: &str, id: &str, key: &SigningKey| {
            json!({
                "epoch": epoch,
                id_field: id,
                "delete_pubkey": public_key(key),
                "delete_sig": sign_value(key, &json!([domain, DEPLOYMENT, epoch.to_string(), id])),
            })
        };

        // Wrong key, bad signature, and legacy rows without delete_pubkey_hash are rejected.
        client(
            &service,
            "/v1/responses/delete",
            Some(sign_delete(
                "proxeny-response-delete-v1",
                1,
                "response_id",
                &resp_id,
                &wrong_key,
            )),
            StatusCode::FORBIDDEN,
        )
        .await?;
        client(
            &service,
            "/v1/responses/delete",
            Some(json!({
                "epoch": 1,
                "response_id": resp_id,
                "delete_pubkey": public_key(&resp_key),
                "delete_sig": "00".repeat(64),
            })),
            StatusCode::FORBIDDEN,
        )
        .await?;
        client(
            &service,
            "/v1/responses/delete",
            Some(sign_delete(
                "proxeny-response-delete-v1",
                1,
                "response_id",
                &resp_legacy_id,
                &resp_key,
            )),
            StatusCode::FORBIDDEN,
        )
        .await?;

        // Advance active_epoch to 2 to verify archived epoch deletion still works for epoch 1.
        storage::set_setting(&db, "active_epoch", "2")?;
        client(
            &service,
            "/v1/responses/delete",
            Some(sign_delete(
                "proxeny-response-delete-v1",
                1,
                "response_id",
                &resp_id,
                &resp_key,
            )),
            StatusCode::OK,
        )
        .await?;
        client(
            &service,
            "/v1/responses/delete",
            Some(sign_delete(
                "proxeny-response-delete-v1",
                1,
                "response_id",
                &resp_id,
                &resp_key,
            )),
            StatusCode::NOT_FOUND,
        )
        .await?;

        client(
            &service,
            "/v1/mailbox/delete",
            Some(sign_delete(
                "proxeny-mailbox-delete-v1",
                1,
                "msg_id",
                &mail_id,
                &wrong_key,
            )),
            StatusCode::FORBIDDEN,
        )
        .await?;
        client(
            &service,
            "/v1/mailbox/delete",
            Some(sign_delete(
                "proxeny-mailbox-delete-v1",
                1,
                "msg_id",
                &mail_id,
                &mail_key,
            )),
            StatusCode::OK,
        )
        .await?;
        client(
            &service,
            "/v1/mailbox/delete",
            Some(sign_delete(
                "proxeny-mailbox-delete-v1",
                2,
                "msg_id",
                &mail_archived_id,
                &mail_key,
            )),
            StatusCode::OK,
        )
        .await?;

        let remaining_responses = read("/v1/epochs/1/responses".into()).await?;
        assert_eq!(remaining_responses.as_array().unwrap().len(), 1);
        assert_eq!(remaining_responses[0]["response_id"], resp_legacy_id);

        assert_eq!(
            read(format!("/v1/epochs/1/mailbox?tag={mail_tag}")).await?,
            json!([])
        );
        Ok(())
    })
}

#[test]
fn migrates_legacy_db_with_mldsa_key_and_backfills_checkpoint_signatures() -> Result<()> {
    run(async {
        let data = DataDir::new()?;
        let steward = SigningKey::from_bytes(&[9; 32]);
        let service = coordinator(&data.0, &steward)?;
        let rsa: Value =
            serde_json::from_str(include_str!("../../proxeny-core/fixtures/rsa-pss.json"))?;
        admin(
            &service,
            &steward,
            "/v1/admin/epochs",
            json!({
                "epoch": 1,
                "spki": rsa["spki"],
                "opens": NOW - 60,
                "closes": NOW + 60,
                "read_token_hash": digest(&[0xab; 32]),
            }),
            1,
            StatusCode::OK,
        )
        .await?;
        let before_manifest = client(&service, "/v1/manifest", None, StatusCode::OK).await?;
        let before_snapshot =
            client(&service, "/v1/epochs/1/snapshot", None, StatusCode::OK).await?;

        // Simulate a legacy coordinator database created before mldsa_seed and checkpoints.mldsa_sig.
        drop(service);
        let db_path = data.0.join("coordinator.sqlite");
        let conn = storage::connect(&db_path)?;
        conn.execute("DELETE FROM settings WHERE name = 'mldsa_seed'", [])?;
        conn.execute(
            "CREATE TABLE checkpoints_legacy (
                epoch INTEGER NOT NULL REFERENCES epochs,
                sequence INTEGER NOT NULL,
                envelope TEXT NOT NULL,
                PRIMARY KEY (epoch, sequence)
            ) STRICT",
            [],
        )?;
        conn.execute(
            "INSERT INTO checkpoints_legacy (epoch, sequence, envelope)
             SELECT epoch, sequence, envelope FROM checkpoints",
            [],
        )?;
        conn.execute("DROP TABLE checkpoints", [])?;
        conn.execute("ALTER TABLE checkpoints_legacy RENAME TO checkpoints", [])?;
        drop(conn);

        let reopened = coordinator(&data.0, &steward)?;
        let after_manifest = client(&reopened, "/v1/manifest", None, StatusCode::OK).await?;
        assert_eq!(after_manifest["K"], before_manifest["K"]);
        assert_eq!(after_manifest["F"], before_manifest["F"]);
        assert_ne!(after_manifest["K_pq"], before_manifest["K_pq"]);
        assert_ne!(after_manifest["F_pq"], before_manifest["F_pq"]);

        let pq_key = after_manifest["K_pq"].as_str().unwrap();
        let pq_fingerprint = after_manifest["F_pq"].as_str().unwrap();
        assert!(verify_value(
            after_manifest["K"].as_str().unwrap(),
            &tree::pq_key_binding_payload(
                DEPLOYMENT,
                after_manifest["F"].as_str().unwrap(),
                pq_fingerprint,
            ),
            after_manifest["pq_key_binding_sig"].as_str().unwrap(),
        ));
        let epoch_row = tree::Epoch {
            epoch: 1,
            spki: after_manifest["epochs"][0]["spki"]
                .as_str()
                .unwrap()
                .to_owned(),
            key_id: after_manifest["epochs"][0]["key_id"]
                .as_str()
                .unwrap()
                .to_owned(),
            opens: after_manifest["epochs"][0]["opens"].as_i64().unwrap(),
            closes: after_manifest["epochs"][0]["closes"].as_i64().unwrap(),
            fingerprint: after_manifest["epochs"][0]["fingerprint"]
                .as_str()
                .unwrap()
                .to_owned(),
        };
        assert!(mldsa65_verify_value(
            pq_key,
            &tree::pq_roster_payload(
                after_manifest["F"].as_str().unwrap(),
                pq_fingerprint,
                Some(1),
                "handle_required",
                &[epoch_row],
            ),
            after_manifest["roster_mldsa_sig"].as_str().unwrap(),
        ));

        let after_snapshot =
            client(&reopened, "/v1/epochs/1/snapshot", None, StatusCode::OK).await?;
        assert_eq!(after_snapshot["checkpoint"], before_snapshot["checkpoint"]);
        let pq_key_hash = digest(&unhex::<MLDSA65_PUBLIC_KEY_BYTES>(pq_key).unwrap());
        assert!(mldsa65_verify_value(
            pq_key,
            &tree::pq_checkpoint_payload(&pq_key_hash, &after_snapshot["checkpoint"][0]),
            after_snapshot["checkpoint_mldsa_sig"].as_str().unwrap(),
        ));
        Ok(())
    })
}
