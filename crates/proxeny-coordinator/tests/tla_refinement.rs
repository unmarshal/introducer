mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    process::Command,
};

use anyhow::Result;
use common::{TempDir, TlcTraceJob, assert_tlc_accepts, assert_tlc_rejects};
use ed25519_dalek::SigningKey;
use proxeny_coordinator::storage::{self, Community, Identity};
use proxeny_core::{
    crypto::{digest, public_key, sign_value},
    protocol::{WriteAccess, community::BoardItemKind},
    tree,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

const DEPLOYMENT: &str = "tla-refinement-test";
const NOW: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z
const MAX_POST_REVISIONS: i64 = 20;

fn tlc_available() -> bool {
    Command::new("tlc").arg("-h").output().is_ok()
}

fn open_test_db(prefix: &str, deployment: &str) -> Result<(TempDir, Connection, Identity)> {
    let dir = TempDir::new(prefix)?;
    let mut db = storage::connect(&dir.0.join("coordinator.sqlite"))?;
    let identity = storage::initialize(&mut db, deployment)?;
    Ok((dir, db, identity))
}

fn community<'a>(
    db: &'a mut Connection,
    identity: &'a Identity,
    max_leaves: usize,
) -> Community<'a> {
    Community {
        db,
        identity,
        max_leaves,
        clock: || Ok(NOW),
    }
}

fn seed_epochs(db: &Connection) -> Result<()> {
    db.execute_batch(
        "INSERT OR IGNORE INTO epochs VALUES (1, 'spki1', 'key1', 1, 2, 'fp1');
         INSERT OR IGNORE INTO epochs VALUES (2, 'spki2', 'key2', 2, 3, 'fp2');",
    )?;
    storage::set_setting(db, "active_epoch", "1")?;
    Ok(())
}

fn signed_persona_burn(deployment: &str, key: &SigningKey) -> Value {
    let pk = public_key(key);
    json!({
        "persona_pk": pk,
        "persona_sig": sign_value(key, &json!(["proxeny-persona-burn-v1", deployment, pk])),
    })
}

// =========================================================================
// 1. BoardEdits.tla — Real SQLite + TLC Trace Validation
// =========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct BoardEditState {
    active_epoch: i64,
    persona_status: &'static str,
    revision: i64,
    hidden: bool,
}

fn snapshot_board_edit(db: &Connection, post_id: &str) -> Result<BoardEditState> {
    let active_epoch = storage::active(db)?.expect("active_epoch");
    let (revision, hidden, persona_hash): (i64, bool, Option<String>) = db.query_row(
        "SELECT revision, hidden, persona_pk_hash FROM board_posts WHERE post_id = ?",
        [post_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let persona_status = match persona_hash {
        None => "none",
        Some(hash) => {
            let status: String = db.query_row(
                "SELECT status FROM personas WHERE persona_pk_hash = ?",
                [hash],
                |row| row.get(0),
            )?;
            match status.as_str() {
                "active" => "active",
                "muted" => "muted",
                "burned" => "burned",
                other => panic!("unexpected persona status {other}"),
            }
        }
    };
    Ok(BoardEditState {
        active_epoch,
        persona_status,
        revision,
        hidden,
    })
}

fn format_board_edit_trace(states: &[BoardEditState]) -> String {
    let mut out = String::from(
        "-------------------- MODULE BoardEditsTraceData --------------------\n\
         EXTENDS Naturals, BoardEdits\n\n\
         Trace == <<\n",
    );
    for (idx, state) in states.iter().enumerate() {
        let hidden = if state.hidden { "TRUE" } else { "FALSE" };
        writeln!(
            out,
            "  [activeEpoch |-> {}, personaStatus |-> \"{}\", revision |-> {}, hidden |-> {}]{}",
            state.active_epoch,
            state.persona_status,
            state.revision,
            hidden,
            if idx + 1 < states.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str(">>\n=====================================================================\n");
    out
}

fn board_edits_job(states: &[BoardEditState]) -> TlcTraceJob<'static> {
    TlcTraceJob {
        base_spec: "BoardEdits.tla",
        trace_spec: "TraceBoardEdits.tla",
        trace_cfg: "TraceBoardEdits.cfg",
        data_module_file: "BoardEditsTraceData.tla",
        data_module_content: format_board_edit_trace(states),
    }
}

fn signed_post_edit(key: &SigningKey, post_id: &str, revision: i64) -> Value {
    let ciphertext = vec![0xcd_u8; 4112];
    json!({
        "epoch": 1,
        "post_id": post_id,
        "revision": revision,
        "iv_hex": format!("{revision:024x}"),
        "ciphertext_hex": hex::encode(&ciphertext),
        "edit_pubkey": public_key(key),
        "edit_sig": sign_value(
            key,
            &json!([
                "proxeny-board-edit-v1",
                DEPLOYMENT,
                "1",
                post_id,
                revision.to_string(),
                digest(&ciphertext)
            ]),
        ),
    })
}

fn signed_post_delete(key: &SigningKey, post_id: &str) -> Value {
    json!({
        "epoch": 1,
        "post_id": post_id,
        "edit_pubkey": public_key(key),
        "edit_sig": sign_value(key, &json!(["proxeny-board-delete-v1", DEPLOYMENT, "1", post_id])),
    })
}

fn seed_post_row(
    db: &Connection,
    edit_key: &SigningKey,
    post_id: &str,
    persona_key: Option<&SigningKey>,
) -> Result<Option<String>> {
    seed_epochs(db)?;
    let persona_hash = if let Some(pk) = persona_key {
        let pk_hash = digest(pk.verifying_key().as_bytes());
        db.execute(
            "INSERT OR IGNORE INTO personas VALUES (?, ?, 'active', 'iv', 'cipher', 1)",
            params![pk_hash, format!("h{}", &pk_hash[..63])],
        )?;
        db.execute(
            "INSERT OR IGNORE INTO persona_epochs VALUES (1, ?)",
            [&pk_hash],
        )?;
        Some(pk_hash)
    } else {
        None
    };
    db.execute(
        "INSERT INTO board_posts (post_id, epoch, iv_hex, ciphertext_hex, created_at, persona_pk_hash, edit_pubkey_hash)
         VALUES (?, 1, ?, ?, 1, ?, ?)",
        params![
            post_id,
            "00".repeat(12),
            "ab".repeat(4112),
            persona_hash,
            digest(edit_key.verifying_key().as_bytes())
        ],
    )?;
    Ok(persona_hash)
}

#[test]
fn real_sqlite_board_edits_pass_tlc_trace_validation() -> Result<()> {
    // Trace A: Persona-attributed post (Edit -> Mute -> rejected Edit -> Burn -> rejected Edit -> AuthorDelete -> AdvanceEpoch).
    let (_dir_a, mut db_a, id_a) = open_test_db("proxeny-tlc-board-a", DEPLOYMENT)?;
    let edit_key_a = SigningKey::from_bytes(&[11; 32]);
    let persona_key_a = SigningKey::from_bytes(&[12; 32]);
    let post_id_a = "aa".repeat(16);
    let pk_hash_a =
        seed_post_row(&db_a, &edit_key_a, &post_id_a, Some(&persona_key_a))?.expect("persona hash");

    let mut trace_a = vec![snapshot_board_edit(&db_a, &post_id_a)?];
    community(&mut db_a, &id_a, 2)
        .edit_board_post(&signed_post_edit(&edit_key_a, &post_id_a, 1), NOW)?;
    trace_a.push(snapshot_board_edit(&db_a, &post_id_a)?);

    community(&mut db_a, &id_a, 2).mute_persona(&json!({"persona_pk_hash": pk_hash_a}))?;
    trace_a.push(snapshot_board_edit(&db_a, &post_id_a)?);
    assert!(
        community(&mut db_a, &id_a, 2)
            .edit_board_post(&signed_post_edit(&edit_key_a, &post_id_a, 2), NOW)
            .is_err()
    );
    trace_a.push(snapshot_board_edit(&db_a, &post_id_a)?);

    community(&mut db_a, &id_a, 2)
        .burn_persona(&signed_persona_burn(DEPLOYMENT, &persona_key_a))?;
    trace_a.push(snapshot_board_edit(&db_a, &post_id_a)?);
    assert!(
        community(&mut db_a, &id_a, 2)
            .edit_board_post(&signed_post_edit(&edit_key_a, &post_id_a, 2), NOW)
            .is_err()
    );
    trace_a.push(snapshot_board_edit(&db_a, &post_id_a)?);

    community(&mut db_a, &id_a, 2)
        .delete_board_post(&signed_post_delete(&edit_key_a, &post_id_a))?;
    trace_a.push(snapshot_board_edit(&db_a, &post_id_a)?);

    storage::set_setting(&db_a, "active_epoch", "2")?;
    trace_a.push(snapshot_board_edit(&db_a, &post_id_a)?);

    // Trace B: Anonymous post hitting MAX_POST_REVISIONS, rejected cap overflow, cutover freeze, and steward hide.
    let (_dir_b, mut db_b, id_b) = open_test_db("proxeny-tlc-board-b", DEPLOYMENT)?;
    let edit_key_b = SigningKey::from_bytes(&[13; 32]);
    let post_id_b = "bb".repeat(16);
    seed_post_row(&db_b, &edit_key_b, &post_id_b, None)?;
    let mut trace_b = vec![snapshot_board_edit(&db_b, &post_id_b)?];
    for rev in 1..=MAX_POST_REVISIONS {
        community(&mut db_b, &id_b, 2)
            .edit_board_post(&signed_post_edit(&edit_key_b, &post_id_b, rev), NOW)?;
        trace_b.push(snapshot_board_edit(&db_b, &post_id_b)?);
    }
    assert!(
        community(&mut db_b, &id_b, 2)
            .edit_board_post(
                &signed_post_edit(&edit_key_b, &post_id_b, MAX_POST_REVISIONS),
                NOW,
            )
            .is_err()
    );
    trace_b.push(snapshot_board_edit(&db_b, &post_id_b)?);
    storage::set_setting(&db_b, "active_epoch", "2")?;
    trace_b.push(snapshot_board_edit(&db_b, &post_id_b)?);
    assert!(
        community(&mut db_b, &id_b, 2)
            .delete_board_post(&signed_post_delete(&edit_key_b, &post_id_b))
            .is_err()
    );
    trace_b.push(snapshot_board_edit(&db_b, &post_id_b)?);
    community(&mut db_b, &id_b, 2).hide(&json!({
        "epoch": 1,
        "object_type": "board_post",
        "object_id": post_id_b,
    }))?;
    trace_b.push(snapshot_board_edit(&db_b, &post_id_b)?);

    if !tlc_available() {
        return Ok(());
    }

    assert_tlc_accepts(
        &board_edits_job(&trace_a),
        "BoardEdits persona SQLite trace",
    )?;
    assert_tlc_accepts(
        &board_edits_job(&trace_b),
        "BoardEdits anonymous cap/cutover SQLite trace",
    )?;

    // Negative meta-test: editing a hidden post must be rejected by TLC.
    let mut bad = trace_a;
    let mut illegal = bad.last().unwrap().clone();
    illegal.revision += 1;
    bad.push(illegal);
    assert_tlc_rejects(
        &board_edits_job(&bad),
        "BoardEdits corrupted edit-while-hidden trace",
    )?;
    Ok(())
}

// =========================================================================
// 2. BoardComments.tla — Real SQLite + TLC Trace Validation
// =========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HideCause {
    Visible,
    AuthorDeleted,
    StewardHidden,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BoardCommentState {
    active_epoch: i64,
    revision: i64,
    visibility: &'static str,
    persona_status: &'static str,
    thread_tag: &'static str,
    visible_count: i64,
}

fn snapshot_board_comment(
    db: &Connection,
    comment_id: &str,
    tag_hex: &str,
    tag_label: &'static str,
    cause: HideCause,
) -> Result<BoardCommentState> {
    let active_epoch = storage::active(db)?.expect("active_epoch");
    let (revision, hidden, persona_hash): (i64, bool, Option<String>) = db.query_row(
        "SELECT revision, hidden, persona_pk_hash FROM board_comments WHERE comment_id = ?",
        [comment_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let visibility = match (hidden, cause) {
        (false, HideCause::Visible) => "visible",
        (true, HideCause::AuthorDeleted) => "author_deleted",
        (true, HideCause::StewardHidden) => "steward_hidden",
        _ => panic!("SQLite hidden={hidden} disagreed with hide cause {cause:?}"),
    };
    let persona_status = match persona_hash {
        None => "none",
        Some(hash) => {
            let status: String = db.query_row(
                "SELECT status FROM personas WHERE persona_pk_hash = ?",
                [hash],
                |row| row.get(0),
            )?;
            match status.as_str() {
                "active" => "active",
                "muted" => "muted",
                "burned" => "burned",
                other => panic!("unexpected persona status {other}"),
            }
        }
    };
    let visible_count: i64 = db.query_row(
        "SELECT COUNT(*) FROM board_comments WHERE epoch = 1 AND thread_tag = ? AND hidden = 0",
        [tag_hex],
        |row| row.get(0),
    )?;
    Ok(BoardCommentState {
        active_epoch,
        revision,
        visibility,
        persona_status,
        thread_tag: tag_label,
        visible_count,
    })
}

fn format_board_comment_trace(states: &[BoardCommentState]) -> String {
    let mut out = String::from(
        "------------------ MODULE BoardCommentsTraceData ------------------\n\
         EXTENDS Naturals, BoardComments\n\n\
         Trace == <<\n",
    );
    for (idx, state) in states.iter().enumerate() {
        writeln!(
            out,
            "  [activeEpoch |-> {}, revision |-> {}, visibility |-> \"{}\", personaStatus |-> \"{}\", threadTag |-> \"{}\", visibleCount |-> {}]{}",
            state.active_epoch,
            state.revision,
            state.visibility,
            state.persona_status,
            state.thread_tag,
            state.visible_count,
            if idx + 1 < states.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str(">>\n=====================================================================\n");
    out
}

fn board_comments_job(states: &[BoardCommentState]) -> TlcTraceJob<'static> {
    TlcTraceJob {
        base_spec: "BoardComments.tla",
        trace_spec: "TraceBoardComments.tla",
        trace_cfg: "TraceBoardComments.cfg",
        data_module_file: "BoardCommentsTraceData.tla",
        data_module_content: format_board_comment_trace(states),
    }
}

fn signed_comment_edit(key: &SigningKey, comment_id: &str, revision: i64) -> Value {
    let ciphertext = vec![0xef_u8; 2064];
    json!({
        "epoch": 1,
        "comment_id": comment_id,
        "revision": revision,
        "iv_hex": format!("{revision:024x}"),
        "ciphertext_hex": hex::encode(&ciphertext),
        "edit_pubkey": public_key(key),
        "edit_sig": sign_value(
            key,
            &json!([
                "proxeny-comment-edit-v1",
                DEPLOYMENT,
                "1",
                comment_id,
                revision.to_string(),
                digest(&ciphertext)
            ]),
        ),
    })
}

fn signed_comment_delete(key: &SigningKey, comment_id: &str) -> Value {
    json!({
        "epoch": 1,
        "comment_id": comment_id,
        "edit_pubkey": public_key(key),
        "edit_sig": sign_value(key, &json!(["proxeny-comment-delete-v1", DEPLOYMENT, "1", comment_id])),
    })
}

fn seed_comment_row(
    db: &Connection,
    edit_key: &SigningKey,
    comment_id: &str,
    thread_tag: &str,
    persona_key: Option<&SigningKey>,
) -> Result<Option<String>> {
    seed_epochs(db)?;
    let persona_hash = if let Some(pk) = persona_key {
        let pk_hash = digest(pk.verifying_key().as_bytes());
        db.execute(
            "INSERT OR IGNORE INTO personas VALUES (?, ?, 'active', 'iv', 'cipher', 1)",
            params![pk_hash, format!("c{}", &pk_hash[..63])],
        )?;
        db.execute(
            "INSERT OR IGNORE INTO persona_epochs VALUES (1, ?)",
            [&pk_hash],
        )?;
        Some(pk_hash)
    } else {
        None
    };
    db.execute(
        "INSERT INTO board_comments (comment_id, epoch, thread_tag, iv_hex, ciphertext_hex, created_at, persona_pk_hash, edit_pubkey_hash)
         VALUES (?, 1, ?, ?, ?, 1, ?, ?)",
        params![
            comment_id,
            thread_tag,
            "00".repeat(12),
            "ab".repeat(2064),
            persona_hash,
            digest(edit_key.verifying_key().as_bytes())
        ],
    )?;
    Ok(persona_hash)
}

#[test]
fn real_sqlite_board_comments_pass_tlc_trace_validation() -> Result<()> {
    let tag_a = "11".repeat(32);
    let tag_b = "22".repeat(32);

    // Trace A: Persona-attributed comment (Edit -> Mute -> rejected Edit -> Burn -> AuthorDelete -> AdvanceEpoch).
    let (_dir_a, mut db_a, id_a) = open_test_db("proxeny-tlc-comment-a", DEPLOYMENT)?;
    let edit_key_a = SigningKey::from_bytes(&[21; 32]);
    let persona_key_a = SigningKey::from_bytes(&[22; 32]);
    let comment_id_a = "cc".repeat(16);
    let pk_hash_a = seed_comment_row(
        &db_a,
        &edit_key_a,
        &comment_id_a,
        &tag_a,
        Some(&persona_key_a),
    )?
    .expect("persona hash");

    let mut cause_a = HideCause::Visible;
    let mut trace_a = vec![snapshot_board_comment(
        &db_a,
        &comment_id_a,
        &tag_a,
        "thread-a",
        cause_a,
    )?];
    community(&mut db_a, &id_a, 2).edit_board_item(
        BoardItemKind::Comment,
        &signed_comment_edit(&edit_key_a, &comment_id_a, 1),
        NOW,
    )?;
    trace_a.push(snapshot_board_comment(
        &db_a,
        &comment_id_a,
        &tag_a,
        "thread-a",
        cause_a,
    )?);

    community(&mut db_a, &id_a, 2).mute_persona(&json!({"persona_pk_hash": pk_hash_a}))?;
    trace_a.push(snapshot_board_comment(
        &db_a,
        &comment_id_a,
        &tag_a,
        "thread-a",
        cause_a,
    )?);
    assert!(
        community(&mut db_a, &id_a, 2)
            .edit_board_item(
                BoardItemKind::Comment,
                &signed_comment_edit(&edit_key_a, &comment_id_a, 2),
                NOW,
            )
            .is_err()
    );
    trace_a.push(snapshot_board_comment(
        &db_a,
        &comment_id_a,
        &tag_a,
        "thread-a",
        cause_a,
    )?);

    community(&mut db_a, &id_a, 2)
        .burn_persona(&signed_persona_burn(DEPLOYMENT, &persona_key_a))?;
    trace_a.push(snapshot_board_comment(
        &db_a,
        &comment_id_a,
        &tag_a,
        "thread-a",
        cause_a,
    )?);

    community(&mut db_a, &id_a, 2).delete_board_item(
        BoardItemKind::Comment,
        &signed_comment_delete(&edit_key_a, &comment_id_a),
    )?;
    cause_a = HideCause::AuthorDeleted;
    trace_a.push(snapshot_board_comment(
        &db_a,
        &comment_id_a,
        &tag_a,
        "thread-a",
        cause_a,
    )?);
    storage::set_setting(&db_a, "active_epoch", "2")?;
    trace_a.push(snapshot_board_comment(
        &db_a,
        &comment_id_a,
        &tag_a,
        "thread-a",
        cause_a,
    )?);

    // Trace B: Anonymous comment hitting revision cap, cutover freeze, and StewardHide.
    let (_dir_b, mut db_b, id_b) = open_test_db("proxeny-tlc-comment-b", DEPLOYMENT)?;
    let edit_key_b = SigningKey::from_bytes(&[23; 32]);
    let comment_id_b = "dd".repeat(16);
    seed_comment_row(&db_b, &edit_key_b, &comment_id_b, &tag_b, None)?;
    let mut cause_b = HideCause::Visible;
    let mut trace_b = vec![snapshot_board_comment(
        &db_b,
        &comment_id_b,
        &tag_b,
        "thread-b",
        cause_b,
    )?];
    for rev in 1..=MAX_POST_REVISIONS {
        community(&mut db_b, &id_b, 2).edit_board_item(
            BoardItemKind::Comment,
            &signed_comment_edit(&edit_key_b, &comment_id_b, rev),
            NOW,
        )?;
        trace_b.push(snapshot_board_comment(
            &db_b,
            &comment_id_b,
            &tag_b,
            "thread-b",
            cause_b,
        )?);
    }
    storage::set_setting(&db_b, "active_epoch", "2")?;
    trace_b.push(snapshot_board_comment(
        &db_b,
        &comment_id_b,
        &tag_b,
        "thread-b",
        cause_b,
    )?);
    assert!(
        community(&mut db_b, &id_b, 2)
            .delete_board_item(
                BoardItemKind::Comment,
                &signed_comment_delete(&edit_key_b, &comment_id_b),
            )
            .is_err()
    );
    trace_b.push(snapshot_board_comment(
        &db_b,
        &comment_id_b,
        &tag_b,
        "thread-b",
        cause_b,
    )?);
    community(&mut db_b, &id_b, 2).hide(&json!({
        "epoch": 1,
        "object_type": "board_comment",
        "object_id": comment_id_b,
    }))?;
    cause_b = HideCause::StewardHidden;
    trace_b.push(snapshot_board_comment(
        &db_b,
        &comment_id_b,
        &tag_b,
        "thread-b",
        cause_b,
    )?);

    if !tlc_available() {
        return Ok(());
    }

    assert_tlc_accepts(
        &board_comments_job(&trace_a),
        "BoardComments persona SQLite trace",
    )?;
    assert_tlc_accepts(
        &board_comments_job(&trace_b),
        "BoardComments anonymous cap/steward-hide SQLite trace",
    )?;

    // Negative meta-test: stale visibleCount after delete must be rejected by TLC.
    let mut bad = trace_a;
    let mut illegal = bad.last().unwrap().clone();
    illegal.visible_count = 1;
    bad.push(illegal);
    assert_tlc_rejects(
        &board_comments_job(&bad),
        "BoardComments corrupted visibleCount trace",
    )?;
    Ok(())
}

// =========================================================================
// 3. Enrollment.tla — Real SQLite + RSA-PSS + LeanIMT + TLC Trace Validation
// =========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct LogEntryModel {
    batch: Vec<&'static str>,
    minted: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EnrollmentState {
    issued: BTreeSet<&'static str>,
    spent: BTreeSet<&'static str>,
    cancelled: BTreeSet<&'static str>,
    expired: bool,
    pending: BTreeSet<(&'static str, &'static str)>,
    members: Vec<&'static str>,
    log: Vec<LogEntryModel>,
    up: bool,
    preparing: Option<(Vec<&'static str>, usize)>,
    reply: Option<(&'static str, &'static str, &'static str)>,
    lost: BTreeSet<(&'static str, &'static str)>,
    recovered: bool,
    pin_len: usize,
    confirmed: BTreeSet<&'static str>,
    audit: BTreeSet<(&'static str, &'static str)>,
    rx: bool,
    row: &'static str,
}

fn format_seq(items: &[&str]) -> String {
    format!("<<{}>>", items.join(", "))
}

fn format_set(items: impl IntoIterator<Item = String>) -> String {
    let parts: Vec<String> = items.into_iter().collect();
    format!("{{{}}}", parts.join(", "))
}

fn format_code(code: &str) -> String {
    if code == "unknown" {
        "NoCode".to_string()
    } else {
        code.to_string()
    }
}

/// Build the nested Enrollment.tla log expression matching Entry(prev, batch, minted).
fn format_log_expr(entries: &[LogEntryModel]) -> String {
    let mut expr = "<<>>".to_string();
    for entry in entries {
        let batch = format_seq(&entry.batch);
        expr = format!("Append({expr}, Entry({expr}, {batch}, {}))", entry.minted);
    }
    expr
}

fn format_enrollment_state(state: &EnrollmentState) -> String {
    let issued = format_set(state.issued.iter().map(|c| (*c).to_string()));
    let spent = format_set(state.spent.iter().map(|c| (*c).to_string()));
    let cancelled = format_set(state.cancelled.iter().map(|c| (*c).to_string()));
    let pending = format_set(state.pending.iter().map(|(i, c)| format!("<<{i}, {c}>>")));
    let members = format_seq(&state.members);
    let log_expr = format_log_expr(&state.log);
    let pin_expr = format_log_expr(&state.log[..state.pin_len]);
    let preparing = match &state.preparing {
        None => "NoPrep".to_string(),
        Some((batch, h)) => format!("[b |-> {}, h |-> {h}]", format_seq(batch)),
    };
    let reply = match state.reply {
        None => "<<>>".to_string(),
        Some((i, c, r)) => format!("<<{}, {c}, \"{r}\">>", format_code(i)),
    };
    let lost = format_set(state.lost.iter().map(|(i, c)| format!("<<{i}, {c}>>")));
    let confirmed = format_set(state.confirmed.iter().map(|c| (*c).to_string()));
    let audit = format_set(state.audit.iter().map(|(i, c)| format!("<<{i}, {c}>>")));
    let row = if state.row == "none" {
        "NoRow".to_string()
    } else {
        format!("\"{}\"", state.row)
    };
    format!(
        "  [\n\
         \x20   d |-> [issued |-> {issued}, spent |-> {spent}, cancelled |-> {cancelled}, expired |-> {}, pending |-> {pending}, members |-> {members}, log |-> {log_expr}],\n\
         \x20   up |-> {},\n\
         \x20   preparing |-> {preparing},\n\
         \x20   reply |-> {reply},\n\
         \x20   lost |-> {lost},\n\
         \x20   recovered |-> {},\n\
         \x20   pin |-> {pin_expr},\n\
         \x20   confirmed |-> {confirmed},\n\
         \x20   audit |-> {audit},\n\
         \x20   rx |-> {},\n\
         \x20   row |-> {row}\n\
         \x20 ]",
        if state.expired { "TRUE" } else { "FALSE" },
        if state.up { "TRUE" } else { "FALSE" },
        if state.recovered { "TRUE" } else { "FALSE" },
        if state.rx { "TRUE" } else { "FALSE" },
    )
}

fn format_enrollment_trace(states: &[EnrollmentState]) -> String {
    let mut out = String::from(
        "------------------- MODULE EnrollmentTraceData -------------------\n\
         EXTENDS Naturals, Sequences, FiniteSets, TLC, Enrollment\n\
         CONSTANTS i1, i2, c1, c2\n\n\
         Trace == <<\n",
    );
    for (idx, state) in states.iter().enumerate() {
        out.push_str(&format_enrollment_state(state));
        if idx + 1 < states.len() {
            out.push_str(",\n");
        } else {
            out.push('\n');
        }
    }
    out.push_str(">>\n=====================================================================\n");
    out
}

fn enrollment_job(states: &[EnrollmentState]) -> TlcTraceJob<'static> {
    TlcTraceJob {
        base_spec: "Enrollment.tla",
        trace_spec: "TraceEnrollment.tla",
        trace_cfg: "TraceEnrollment.cfg",
        data_module_file: "EnrollmentTraceData.tla",
        data_module_content: format_enrollment_trace(states),
    }
}

struct DurableEnrollmentSnapshot {
    spent: BTreeSet<&'static str>,
    pending: BTreeSet<(&'static str, &'static str)>,
    members: Vec<&'static str>,
    log: Vec<LogEntryModel>,
}

/// Read the real SQLite enrollment tables (`spent`, `pending`, `members`, `history`)
/// and project them directly into Enrollment.tla's durable state `d`.
fn read_sqlite_enrollment_d(
    db: &Connection,
    token_map: &BTreeMap<String, &'static str>,
    commit_map: &BTreeMap<String, &'static str>,
) -> Result<DurableEnrollmentSnapshot> {
    let mut spent = BTreeSet::new();
    {
        let mut stmt = db.prepare("SELECT token_hash FROM spent WHERE epoch = 1")?;
        for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
            let hash = row?;
            spent.insert(*token_map.get(&hash).expect("known token hash"));
        }
    }
    let mut pending = BTreeSet::new();
    {
        let mut stmt = db.prepare("SELECT token_hash, commitment FROM pending WHERE epoch = 1")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (tok, com) = row?;
            pending.insert((
                *token_map.get(&tok).expect("known token hash"),
                *commit_map.get(&com).expect("known commitment"),
            ));
        }
    }
    let mut members = Vec::new();
    {
        let mut stmt =
            db.prepare("SELECT commitment FROM members WHERE epoch = 1 ORDER BY position")?;
        for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
            let com = row?;
            members.push(*commit_map.get(&com).expect("known commitment"));
        }
    }
    let mut log = Vec::new();
    {
        let mut stmt = db.prepare("SELECT entry FROM history WHERE epoch = 1 ORDER BY sequence")?;
        for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
            let entry: Value = serde_json::from_str(&row?)?;
            let minted: usize = entry[8].as_str().expect("minted").parse()?;
            let batch = entry[7]
                .as_array()
                .expect("batch array")
                .iter()
                .map(|item| {
                    *commit_map
                        .get(item.as_str().expect("leaf"))
                        .expect("known leaf")
                })
                .collect();
            log.push(LogEntryModel { batch, minted });
        }
    }
    Ok(DurableEnrollmentSnapshot {
        spent,
        pending,
        members,
        log,
    })
}

struct EnrollmentHarness {
    _dir: TempDir,
    db: Connection,
    identity: Identity,
    token_map: BTreeMap<String, &'static str>,
    commit_map: BTreeMap<String, &'static str>,
    issued: BTreeSet<&'static str>,
    audit: BTreeSet<(&'static str, &'static str)>,
    rx: bool,
    row: &'static str,
    reply: Option<(&'static str, &'static str, &'static str)>,
    expired: bool,
    pin_len: usize,
    confirmed: BTreeSet<&'static str>,
    trace: Vec<EnrollmentState>,
}

impl EnrollmentHarness {
    fn snapshot(&self, preparing: Option<(Vec<&'static str>, usize)>) -> Result<EnrollmentState> {
        let durable = read_sqlite_enrollment_d(&self.db, &self.token_map, &self.commit_map)?;
        Ok(EnrollmentState {
            issued: self.issued.clone(),
            spent: durable.spent,
            cancelled: BTreeSet::new(),
            expired: self.expired,
            pending: durable.pending,
            members: durable.members,
            log: durable.log,
            up: true,
            preparing,
            reply: self.reply,
            lost: BTreeSet::new(),
            recovered: false,
            pin_len: self.pin_len,
            confirmed: self.confirmed.clone(),
            audit: self.audit.clone(),
            rx: self.rx,
            row: self.row,
        })
    }

    fn record(&mut self, preparing: Option<(Vec<&'static str>, usize)>) -> Result<()> {
        let state = self.snapshot(preparing)?;
        self.trace.push(state);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_redeem(
        &mut self,
        body: &Value,
        code_label: &'static str,
        commit_label: &'static str,
        now: i64,
        expected_outcome: &'static str,
        expected_row: &'static str,
        is_fresh: bool,
    ) -> Result<()> {
        let decision = {
            let mut c = community(&mut self.db, &self.identity, 2);
            let (tx, decision) = c.redeem(body, now, WriteAccess::Writable)?;
            tx.commit()?;
            decision
        };
        let outcome = decision.status();
        assert_eq!(outcome, expected_outcome);
        if is_fresh {
            self.audit.insert((code_label, commit_label));
        }
        self.rx = !self.rx;
        self.row = expected_row;
        self.reply = Some((code_label, commit_label, outcome));
        self.record(None)
    }
}

#[test]
fn real_sqlite_enrollment_passes_tlc_trace_validation() -> Result<()> {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/persona-refinement.json"))?;
    let deployment = fixture["deployment"].as_str().expect("deployment");
    let (dir, db, identity) = open_test_db("proxeny-tlc-enrollment", deployment)?;

    let r1 = fixture["redemptions1"][0].clone();
    let r2 = fixture["redemptions1"][1].clone();
    let tok1_hash = digest(&hex::decode(r1["token_msg"].as_str().unwrap())?);
    let tok2_hash = digest(&hex::decode(r2["token_msg"].as_str().unwrap())?);
    let com1 = r1["commitment"].as_str().unwrap().to_string();
    let com2 = r2["commitment"].as_str().unwrap().to_string();

    let mut h = EnrollmentHarness {
        _dir: dir,
        db,
        identity,
        token_map: BTreeMap::from([(tok1_hash, "i1"), (tok2_hash, "i2")]),
        commit_map: BTreeMap::from([(com1.clone(), "c1"), (com2.clone(), "c2")]),
        issued: BTreeSet::new(),
        audit: BTreeSet::new(),
        rx: false,
        row: "none",
        reply: None,
        expired: false,
        pin_len: 0,
        confirmed: BTreeSet::new(),
        trace: Vec::new(),
    };

    // 0. Enrollment!Init (empty pre-mint state).
    h.record(None)?;

    // 1. Mint(i1): register Epoch 1 with max_leaves = 1.
    let closes = NOW + 60;
    let reg = json!({
        "epoch": 1,
        "spki": fixture["epoch1Spki"],
        "opens": NOW - 60,
        "closes": closes,
        "read_token_hash": digest(&[0x11; 32]),
    });
    let registered = community(&mut h.db, &h.identity, 1).register_epoch(&reg, NOW)?;
    let epoch_fp = registered["fingerprint"].as_str().unwrap().to_string();
    h.issued.insert("i1");
    h.record(None)?;

    // 2. Mint(i2): bump capacity to 2 via real SQLite mint_capacity.
    storage::mint_capacity(&h.db, &h.identity, 2)?;
    h.issued.insert("i2");
    h.record(None)?;

    // 3. R5: fresh redemption of (i1, c1) -> accepted.
    h.exec_redeem(&r1, "i1", "c1", NOW, "accepted", "R5", true)?;
    // 4. R1: idempotent retry of pending (i1, c1) -> accepted.
    h.exec_redeem(&r1, "i1", "c1", NOW, "accepted", "R1", false)?;
    // 5. R2live: different valid token i2 for already-pending c1 -> already-enrolled.
    let mut r2_for_c1 = r2.clone();
    r2_for_c1["commitment"] = json!(com1);
    h.exec_redeem(
        &r2_for_c1,
        "i2",
        "c1",
        NOW,
        "already-enrolled",
        "R2live",
        false,
    )?;
    // 6. R3: spent token i1 reused for c2 -> used.
    let mut r1_for_c2 = r1.clone();
    r1_for_c2["commitment"] = json!(com2);
    h.exec_redeem(&r1_for_c2, "i1", "c2", NOW, "used", "R3", false)?;
    // 7. R4unknown: corrupted signature for c2 -> invalid.
    let mut bad_sig = r2.clone();
    bad_sig["token_sig"] = json!("00".repeat(384));
    bad_sig["token_msg"] = json!("ff".repeat(32));
    h.exec_redeem(
        &bad_sig,
        "unknown",
        "c2",
        NOW,
        "invalid",
        "R4unknown",
        false,
    )?;

    // 8. Prepare + Seal batch 1 (seals c1 into members + signed LeanIMT checkpoint).
    let prev_log_len = h.trace.last().unwrap().log.len();
    h.record(Some((vec!["c1"], prev_log_len)))?;
    let sealed1 = community(&mut h.db, &h.identity, 2).seal(&json!({"epoch": 1}))?;
    assert_eq!(sealed1["added"], 1);
    h.record(None)?;

    // 9. Client Read: verify real snapshot + LeanIMT replay, advance monotonic pin.
    let snap1 = community(&mut h.db, &h.identity, 2).snapshot(1)?;
    let log1: Vec<Value> = serde_json::from_value(snap1["log"].clone())?;
    let replayed1 = tree::replay_history(deployment, &epoch_fp, &log1)?;
    assert_eq!(replayed1.members().len(), 1);
    h.pin_len = log1.len();
    h.confirmed.insert("c1");
    h.record(None)?;

    // 10. R2other: retrying spent (i1, c1) after seal -> already-enrolled.
    h.exec_redeem(&r1, "i1", "c1", NOW, "already-enrolled", "R2other", false)?;

    // 11. Rolling mid-epoch admission: (i2, c2) -> accepted, Prepare + Seal batch 2, Read.
    h.exec_redeem(&r2, "i2", "c2", NOW, "accepted", "R5", true)?;
    let prev_log_len = h.trace.last().unwrap().log.len();
    h.record(Some((vec!["c2"], prev_log_len)))?;
    let sealed2 = community(&mut h.db, &h.identity, 2).seal(&json!({"epoch": 1}))?;
    assert_eq!(sealed2["added"], 1);
    h.record(None)?;

    let snap2 = community(&mut h.db, &h.identity, 2).snapshot(1)?;
    let log2: Vec<Value> = serde_json::from_value(snap2["log"].clone())?;
    let replayed2 = tree::replay_history(deployment, &epoch_fp, &log2)?;
    assert_eq!(replayed2.members().len(), 2);
    h.pin_len = log2.len();
    h.confirmed.insert("c2");
    h.record(None)?;

    // 12. Expire (now > closes): already-enrolled c2 still returns already-enrolled.
    h.expired = true;
    h.record(None)?;
    h.exec_redeem(
        &r2,
        "i2",
        "c2",
        closes + 1,
        "already-enrolled",
        "R2other",
        false,
    )?;

    if !tlc_available() {
        return Ok(());
    }

    assert_tlc_accepts(&enrollment_job(&h.trace), "Enrollment real SQLite trace")?;

    // Negative meta-test: shrinking the client's monotonic pin must be rejected by TLC.
    let mut bad = h.trace;
    let mut illegal = bad.last().unwrap().clone();
    illegal.pin_len = 1;
    bad.push(illegal);
    assert_tlc_rejects(
        &enrollment_job(&bad),
        "Enrollment corrupted non-monotonic pin trace",
    )?;
    Ok(())
}
