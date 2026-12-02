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
    crypto::{digest, hash_value, public_key, sign_value, verify_value},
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
        let posts = community_read(
            &service,
            "/v1/epochs/1/board",
            &"ab".repeat(32),
            StatusCode::OK,
        )
        .await?;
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
            community_read(
                &service,
                "/v1/epochs/1/board",
                &"ab".repeat(32),
                StatusCode::OK
            )
            .await?,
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
                proxeny_coordinator::transport::ALLOWED_READ_HEADERS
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
                "Content-Type"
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
    db.execute_batch(
        "DROP TABLE board_posts;
        CREATE TABLE board_posts (
            post_id TEXT PRIMARY KEY, epoch INTEGER NOT NULL REFERENCES epochs,
            iv_hex TEXT NOT NULL, ciphertext_hex TEXT NOT NULL, created_at INTEGER NOT NULL,
            hidden INTEGER NOT NULL DEFAULT 0 CHECK(hidden IN (0, 1))
        ) STRICT;
        INSERT INTO epochs VALUES (1, 'spki', 'key', 1, 2, 'fingerprint');
        INSERT INTO board_posts VALUES ('legacy', 1, 'iv', 'ciphertext', 1, 0);",
    )?;
    drop(db);
    for _ in 0..2 {
        drop(coordinator(&data.0, &steward)?);
    }
    let db = storage::connect(&data.0.join("coordinator.sqlite"))?;
    let count: i64 = db.query_row(
        "SELECT count(*) FROM pragma_table_info('board_posts') WHERE name = 'persona_pk_hash'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(count, 1);
    let row = db.query_row(
        "SELECT ciphertext_hex, persona_pk_hash FROM board_posts WHERE post_id = 'legacy'",
        [],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
    )?;
    assert_eq!(row, ("ciphertext".to_string(), None));
    assert!(
        db.execute("UPDATE board_posts SET persona_pk_hash = 'unknown'", [])
            .is_err()
    );
    Ok(())
}
