use anyhow::{bail, ensure, Context, Result};
use ark_bn254::Fr;
use ark_ff::PrimeField;
use ed25519_dalek::{Signer, SigningKey};
use light_poseidon::{Poseidon, PoseidonHasher};
use rand::{rngs::OsRng, seq::SliceRandom, RngCore};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PROFILE: &str = "introducer-identity-tree-v1";
const FIELD: &str = "21888242871839275222246405745257275088548364400416034343698204186575808495617";
// Deliberately public fixture key. This binary is for localhost development only.
fn key() -> SigningKey {
    SigningKey::from_bytes(&std::array::from_fn(|i| i as u8))
}
fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}
fn hash(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
fn failpoint(name: &str) {
    if std::env::var("INTRODUCER_FAILPOINT").as_deref() == Ok(name) {
        std::process::exit(86);
    }
}
fn valid_code(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn code_hash(s: &str) -> Result<String> {
    ensure!(valid_code(s), "code must be 32 lowercase hex characters");
    Ok(hash(&bytes(&json!(["introducer-invitation-v1", s]))))
}
fn commitment(s: &str) -> Result<Fr> {
    ensure!(
        !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()),
        "invalid commitment"
    );
    ensure!(
        s.len() < FIELD.len() || (s.len() == FIELD.len() && s < FIELD),
        "commitment out of range"
    );
    Fr::from_str(s).map_err(|_| anyhow::anyhow!("invalid field value"))
}
fn root(leaves: &[String]) -> Result<String> {
    let mut layer: Vec<Fr> = leaves
        .iter()
        .map(|s| commitment(s))
        .collect::<Result<_>>()?;
    while layer.len() > 1 {
        layer = layer
            .chunks(2)
            .map(|pair| {
                if pair.len() == 1 {
                    pair[0]
                } else {
                    Poseidon::<Fr>::new_circom(2).unwrap().hash(pair).unwrap()
                }
            })
            .collect();
    }
    Ok(layer
        .first()
        .copied()
        .unwrap_or(Fr::from(0u64))
        .into_bigint()
        .to_string())
}
fn private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open(path.join("coordinator.sqlite"))?;
    db.busy_timeout(Duration::from_secs(10))?;
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON;")?;
    Ok(db)
}
fn config(db: &Connection) -> Result<Value> {
    let text: String = db.query_row("SELECT value FROM config WHERE id=1", [], |r| r.get(0))?;
    Ok(serde_json::from_str(&text)?)
}
fn manifest(c: &Value) -> Value {
    json!([
        "introducer-manifest-v1",
        c["deployment"],
        PROFILE,
        hex::encode(key().verifying_key().as_bytes())
    ])
}
fn genesis(c: &Value) -> String {
    hash(&bytes(&json!([
        "introducer-genesis-v1",
        hash(&bytes(&manifest(c)))
    ])))
}
fn init(path: &Path, expiry: i64) -> Result<Value> {
    private_dir(path)?;
    private_dir(&path.join("operator"))?;
    let mut db = connect(path)?;
    db.execute_batch("
      CREATE TABLE IF NOT EXISTS config(id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS invitations(digest TEXT PRIMARY KEY, expiry INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN ('live','spent','cancelled')));
      CREATE TABLE IF NOT EXISTS pending(commitment TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL REFERENCES invitations(digest));
      CREATE TABLE IF NOT EXISTS members(position INTEGER PRIMARY KEY, commitment TEXT UNIQUE NOT NULL);
      CREATE TABLE IF NOT EXISTS log(sequence INTEGER PRIMARY KEY, entry TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS issuance(operation TEXT PRIMARY KEY, request_hash TEXT NOT NULL);
    ")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if tx.query_row("SELECT count(*) FROM config", [], |r| r.get::<_, i64>(0))? == 0 {
        ensure!(expiry > 0 && expiry < i64::MAX - 86400, "invalid expiry");
        let configured = |name: &str, default: i64| -> Result<i64> {
            Ok(std::env::var(name)
                .ok()
                .map(|s| s.parse())
                .transpose()?
                .unwrap_or(default))
        };
        let seal_deadline = configured("INTRODUCER_SEAL_DEADLINE", expiry + 3600)?;
        let retry_until = configured("INTRODUCER_RETRY_UNTIL", expiry + 86400)?;
        let budget = configured("INTRODUCER_ISSUANCE_BUDGET", 5000)?;
        ensure!(
            seal_deadline >= expiry && retry_until >= seal_deadline && (1..=5000).contains(&budget),
            "invalid deadline ordering or issuance budget"
        );
        let c = json!({"deployment":"introducer-local-dev", "expiry":expiry,
          "sealDeadline":seal_deadline,"retryUntil":retry_until,"issuanceBudget":budget});
        tx.execute(
            "INSERT INTO config VALUES(1,?1)",
            [String::from_utf8(bytes(&c))?],
        )?;
    }
    let existing = config(&tx)?;
    for (name, field) in [
        ("INTRODUCER_SEAL_DEADLINE", "sealDeadline"),
        ("INTRODUCER_RETRY_UNTIL", "retryUntil"),
        ("INTRODUCER_ISSUANCE_BUDGET", "issuanceBudget"),
    ] {
        if let Ok(value) = std::env::var(name) {
            ensure!(
                existing[field].as_i64() == Some(value.parse()?),
                "existing state has different {name}; use a fresh state directory"
            );
        }
    }
    tx.commit()?;
    config(&db)
}
fn entries(db: &Connection) -> Result<Vec<Value>> {
    let mut q = db.prepare("SELECT entry FROM log ORDER BY sequence")?;
    let texts = q
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    texts.iter().map(|s| Ok(serde_json::from_str(s)?)).collect()
}
fn members(db: &Connection) -> Result<Vec<String>> {
    let mut q = db.prepare("SELECT commitment FROM members ORDER BY position")?;
    let result = q
        .query_map([], |r| r.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(result)
}
fn log_entry(db: &Connection, c: &Value, kind: &str, batch: &[String], minted: i64) -> Result<()> {
    let history = entries(db)?;
    let leaves = members(db)?;
    let previous = history
        .last()
        .map(|e| hash(&bytes(e)))
        .unwrap_or_else(|| genesis(c));
    let entry = json!([
        "introducer-log-entry-v1",
        hash(&bytes(&manifest(c))),
        c["deployment"],
        PROFILE,
        (history.len() + 1).to_string(),
        previous,
        kind,
        batch,
        minted.to_string(),
        leaves.len().to_string(),
        leaves.len().to_string(),
        root(&leaves)?
    ]);
    ensure!(history.len() < 10000, "history capacity");
    db.execute(
        "INSERT INTO log(sequence,entry) VALUES(?1,?2)",
        params![history.len() + 1, String::from_utf8(bytes(&entry))?],
    )?;
    Ok(())
}
fn minted(db: &Connection) -> Result<i64> {
    Ok(db.query_row("SELECT count(*) FROM invitations", [], |r| r.get(0))?)
}
fn issued(mut card: Value) -> Value {
    card["issuance"] = json!("committed");
    card
}
fn mint(path: &Path, operation: &str, count: usize) -> Result<Value> {
    ensure!(
        !operation.is_empty()
            && operation.len() <= 64
            && operation
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "invalid operation ID"
    );
    ensure!((1..=5000).contains(&count), "invalid count");
    let mut db = connect(path)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let c = config(&tx)?;
    let card_path = path.join("operator").join(format!("{operation}.json"));
    // SQLite serializes concurrent operator commands as well as API operations.
    // Persist operator secrets before attempting issuance. Retry reads this file.
    let card: Value = if card_path.exists() {
        let card: Value = serde_json::from_slice(&fs::read(&card_path)?)?;
        ensure!(
            card["operation"] == operation && card["codes"].as_array().map(Vec::len) == Some(count),
            "issuance retry differs"
        );
        card
    } else {
        // Never create replacement secrets for an already recorded operation.
        let recorded: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM issuance WHERE operation=?1)",
            [operation],
            |r| r.get(0),
        )?;
        ensure!(
            !recorded,
            "operator issuance file missing; restore it, do not remint"
        );
        ensure!(now() < c["expiry"].as_i64().unwrap(), "event expired");
        ensure!(
            minted(&tx)? + count as i64 <= c["issuanceBudget"].as_i64().unwrap(),
            "issuance budget exceeded"
        );
        let codes: Vec<String> = (0..count)
            .map(|_| {
                let mut b = [0u8; 16];
                OsRng.fill_bytes(&mut b);
                hex::encode(b)
            })
            .collect();
        let card = json!({"operation":operation, "codes":codes,
          "issuance":"prepared-not-proof-of-issuance", "fingerprint":hash(&bytes(&manifest(&c)))});
        let temp = card_path.with_extension("tmp");
        // A stale pre-rename temp file has never authorized a mint; overwrite it.
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)?;
        f.write_all(&bytes(&card))?;
        f.sync_all()?;
        fs::rename(&temp, &card_path)?;
        File::open(path.join("operator"))?.sync_all()?;
        card
    };
    ensure!(
        card["fingerprint"] == hash(&bytes(&manifest(&c))),
        "issuance manifest changed"
    );
    let request_hash = hash(&bytes(&card));
    let existing: Option<String> = tx
        .query_row(
            "SELECT request_hash FROM issuance WHERE operation=?1",
            [operation],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(old) = existing {
        ensure!(old == request_hash, "issuance secrets changed");
        return Ok(issued(card));
    }
    ensure!(now() < c["expiry"].as_i64().unwrap(), "event expired");
    ensure!(
        minted(&tx)? + count as i64 <= c["issuanceBudget"].as_i64().unwrap(),
        "issuance budget exceeded"
    );
    failpoint("mint-after-file");
    for code in card["codes"].as_array().unwrap() {
        tx.execute(
            "INSERT INTO invitations VALUES(?1,?2,'live')",
            params![
                code_hash(code.as_str().context("code type")?)?,
                c["expiry"].as_i64()
            ],
        )?;
    }
    tx.execute(
        "INSERT INTO issuance VALUES(?1,?2)",
        params![operation, request_hash],
    )?;
    log_entry(&tx, &c, "mint", &[], minted(&tx)?)?;
    failpoint("mint-before-commit");
    tx.commit()?;
    failpoint("mint-after-commit");
    Ok(issued(card))
}
fn redeem(path: &Path, code: &str, value: &str) -> Result<Value> {
    let digest = code_hash(code)?;
    commitment(value)?;
    let mut db = connect(path)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let pair: Option<String> = tx
        .query_row(
            "SELECT digest FROM pending WHERE commitment=?1",
            [value],
            |r| r.get(0),
        )
        .optional()?;
    let sealed: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM members WHERE commitment=?1)",
        [value],
        |r| r.get(0),
    )?;
    let invitation: Option<(String, i64)> = tx
        .query_row(
            "SELECT status,expiry FROM invitations WHERE digest=?1",
            [&digest],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let result = if pair.as_deref() == Some(&digest) {
        "accepted"
    } else if pair.is_some() || sealed {
        "already-enrolled"
    } else if invitation.as_ref().map(|v| v.0.as_str()) == Some("spent") {
        "used"
    } else if !invitation
        .as_ref()
        .map(|v| v.0 == "live" && now() < v.1)
        .unwrap_or(false)
    {
        "invalid"
    } else {
        tx.execute(
            "UPDATE invitations SET status='spent' WHERE digest=?1",
            [&digest],
        )?;
        tx.execute("INSERT INTO pending VALUES(?1,?2)", params![value, digest])?;
        "accepted"
    };
    failpoint("redeem-before-commit");
    tx.commit()?;
    failpoint("redeem-after-commit");
    Ok(json!({"result":result}))
}
fn cancel(path: &Path, code: &str) -> Result<Value> {
    let digest = code_hash(code)?;
    let mut db = connect(path)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "UPDATE invitations SET status='cancelled' WHERE digest=?1 AND status='live'",
        [digest],
    )?;
    tx.commit()?;
    Ok(json!({"result":"ok"}))
}
fn seal(path: &Path) -> Result<Value> {
    let mut db = connect(path)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let c = config(&tx)?;
    let mut batch: Vec<String> = {
        let mut q = tx.prepare("SELECT commitment FROM pending")?;
        let values = q
            .query_map([], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        values
    };
    if batch.is_empty() {
        return Ok(json!({"sealed":0}));
    }
    batch.shuffle(&mut OsRng);
    let start = members(&tx)?.len();
    for (i, value) in batch.iter().enumerate() {
        tx.execute(
            "INSERT INTO members VALUES(?1,?2)",
            params![start + i, value],
        )?;
    }
    log_entry(&tx, &c, "append", &batch, minted(&tx)?)?;
    tx.execute("DELETE FROM pending", [])?;
    failpoint("seal-before-commit");
    tx.commit()?;
    failpoint("seal-after-commit");
    Ok(json!({"sealed":batch.len()}))
}
fn snapshot(path: &Path) -> Result<Value> {
    let mut db = connect(path)?;
    let tx = db.transaction()?;
    let c = config(&tx)?;
    let history = entries(&tx)?;
    let leaves = members(&tx)?;
    tx.commit()?; // All public inputs come from one committed read snapshot.
    let m = manifest(&c);
    let f = hash(&bytes(&m));
    let last = history.last();
    let payload = json!([
        "introducer-checkpoint-v1",
        f,
        c["deployment"],
        PROFILE,
        history.len().to_string(),
        last.map(|e| hash(&bytes(e))).unwrap_or_else(|| genesis(&c)),
        last.map(|e| e[11].as_str().unwrap()).unwrap_or("0"),
        leaves.len().to_string(),
        last.map(|e| e[8].as_str().unwrap()).unwrap_or("0"),
        leaves.len().to_string()
    ]);
    let signature = hex::encode(key().sign(&bytes(&payload)).to_bytes());
    Ok(
        json!({"manifest":String::from_utf8(bytes(&m))?,"fingerprint":f,
      "history":String::from_utf8(bytes(&json!(history)))?,
      "checkpoint":String::from_utf8(bytes(&json!([payload,signature])))?,
      "checkpointId":hash(&bytes(&payload)), "members":leaves,"config":c}),
    )
}
fn serve(path: &Path, port: u16, dist: &Path) -> Result<()> {
    let address = format!("127.0.0.1:{port}");
    let server = tiny_http::Server::http(&address).map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("Local demo: http://{address} (public fixture key; never deploy)");
    for mut request in server.incoming_requests() {
        let method = request.method().as_str().to_owned();
        let url = request.url().split('?').next().unwrap_or("/").to_owned();
        let api = url.starts_with("/api/");
        let mut failure_status = 503;
        let result:(u16,Vec<u8>,&str) = (|| -> Result<_> {
            if method=="GET" && url=="/api/history" { return Ok((200,bytes(&snapshot(path)?),"application/json")); }
            if method=="POST" && (url=="/api/redeem" || url=="/api/cancel") {
                failure_status = 400;
                let origin=request.headers().iter().find(|h|h.field.equiv("Origin")).map(|h|h.value.as_str());
                let expected=format!("http://{address}");
                ensure!(origin==Some(expected.as_str()),"origin rejected");
                let mut body=Vec::new(); request.as_reader().take(4097).read_to_end(&mut body)?;
                ensure!(body.len()<=4096,"request too large");
                let v:Value=serde_json::from_slice(&body)?;
                let code=v["code"].as_str().context("missing code")?;
                code_hash(code)?;
                if url=="/api/redeem" { commitment(v["commitment"].as_str().context("missing commitment")?)?; }
                failure_status = 503;
                let result=if url=="/api/redeem" { redeem(path,code,v["commitment"].as_str().context("missing commitment")?)? }
                  else { cancel(path,code)? };
                return Ok((200,bytes(&result),"application/json"));
            }
            failure_status = 404;
            ensure!(method=="GET" && !api,"not found");
            let relative=if url=="/" { "index.html" } else { url.trim_start_matches('/') };
            ensure!(!relative.contains("..") && !relative.contains('\\') && !relative.contains('%'),"invalid path");
            let file=dist.join(relative);
            let mime=if relative.ends_with(".js") {"text/javascript"} else if relative.ends_with(".css") {"text/css"}
              else if relative.ends_with(".json") || relative.ends_with(".map") {"application/json"}
              else if relative.ends_with(".svg") {"image/svg+xml"} else if relative.ends_with(".wasm") {"application/wasm"}
              else if relative.ends_with(".html") {"text/html"} else {"application/octet-stream"};
            Ok((200,fs::read(file)?,mime))
        })().unwrap_or_else(|_|(failure_status,bytes(&json!({"error":if failure_status==503 {"temporarily unavailable; retry the same request"} else {"invalid request"}})),"application/json"));
        let mut response = tiny_http::Response::from_data(result.1).with_status_code(result.0);
        for (name,value) in [("Content-Type",result.2),("Cache-Control","no-store"),
          ("X-Content-Type-Options","nosniff"),("Referrer-Policy","no-referrer"),
          ("Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")] {
            response.add_header(tiny_http::Header::from_bytes(name,value).unwrap());
        }
        let _ = request.respond(response); // Lost responses never undo committed work.
    }
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("help");
    let state =
        PathBuf::from(std::env::var("INTRODUCER_STATE").unwrap_or_else(|_| "app/state".into()));
    let get =
        |n: usize| -> Result<&str> { args.get(n).map(String::as_str).context("missing argument") };
    let result=match command {
      "init"=>{
        let specified: Option<i64> = args.get(1).map(|s|s.parse()).transpose()?;
        let c = init(&state,specified.unwrap_or_else(||now()+3600))?;
        if let Some(expiry) = specified { ensure!(c["expiry"].as_i64()==Some(expiry), "existing state has a different expiry; use a fresh state directory"); }
        c
      },
      "mint"=>mint(&state,get(1)?,get(2)?.parse()?)?,
      "redeem"=>redeem(&state,get(1)?,get(2)?)?,
      "cancel"=>cancel(&state,get(1)?)?,
      "seal"=>seal(&state)?,
      "snapshot"=>snapshot(&state)?,
      "serve"=>{ serve(&state,args.get(1).map(|s|s.parse()).transpose()?.unwrap_or(8787),
        &PathBuf::from(std::env::var("INTRODUCER_DIST").unwrap_or_else(|_|"app/dist".into())))?; return Ok(()); },
      _=>bail!("usage: introducer-local init [expiry-unix] | mint OP COUNT | redeem CODE C | cancel CODE | seal | snapshot | serve [port]")
    };
    println!("{}", String::from_utf8(bytes(&result))?);
    Ok(())
}
