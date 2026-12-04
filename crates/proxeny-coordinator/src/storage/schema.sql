CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS epochs (
    epoch INTEGER PRIMARY KEY,
    spki TEXT NOT NULL,
    key_id TEXT UNIQUE NOT NULL,
    opens INTEGER NOT NULL,
    closes INTEGER NOT NULL,
    fingerprint TEXT UNIQUE NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS epoch_read_tokens (
    epoch INTEGER PRIMARY KEY REFERENCES epochs,
    token_hash TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS spent (
    epoch INTEGER NOT NULL REFERENCES epochs,
    token_hash TEXT NOT NULL,
    PRIMARY KEY (epoch, token_hash)
) STRICT;
CREATE TABLE IF NOT EXISTS pending (
    epoch INTEGER NOT NULL,
    token_hash TEXT NOT NULL,
    commitment TEXT NOT NULL,
    PRIMARY KEY (epoch, token_hash),
    UNIQUE (epoch, commitment),
    FOREIGN KEY (epoch, token_hash) REFERENCES spent (epoch, token_hash)
) STRICT;
CREATE TABLE IF NOT EXISTS members (
    epoch INTEGER NOT NULL REFERENCES epochs,
    position INTEGER NOT NULL,
    commitment TEXT NOT NULL,
    PRIMARY KEY (epoch, position),
    UNIQUE (epoch, commitment)
) STRICT;
CREATE TABLE IF NOT EXISTS history (
    epoch INTEGER NOT NULL REFERENCES epochs,
    sequence INTEGER NOT NULL,
    entry TEXT NOT NULL,
    PRIMARY KEY (epoch, sequence)
) STRICT;
CREATE TABLE IF NOT EXISTS checkpoints (
    epoch INTEGER NOT NULL REFERENCES epochs,
    sequence INTEGER NOT NULL,
    envelope TEXT NOT NULL,
    mldsa_sig TEXT,
    PRIMARY KEY (epoch, sequence)
) STRICT;
CREATE TABLE IF NOT EXISTS nullifiers (
    epoch INTEGER NOT NULL REFERENCES epochs,
    scope_hash TEXT NOT NULL,
    nullifier TEXT NOT NULL,
    PRIMARY KEY (epoch, scope_hash, nullifier)
) STRICT;
CREATE TABLE IF NOT EXISTS personas (
    persona_pk_hash TEXT PRIMARY KEY,
    handle_hash TEXT UNIQUE NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'burned', 'muted')),
    iv_hex TEXT NOT NULL,
    ciphertext_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS persona_epochs (
    epoch INTEGER NOT NULL REFERENCES epochs,
    persona_pk_hash TEXT NOT NULL REFERENCES personas,
    PRIMARY KEY (epoch, persona_pk_hash)
) STRICT;
CREATE TABLE IF NOT EXISTS board_posts (
    post_id TEXT PRIMARY KEY,
    persona_pk_hash TEXT REFERENCES personas,
    edit_pubkey_hash TEXT,
    revision INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER,
    epoch INTEGER NOT NULL REFERENCES epochs,
    iv_hex TEXT NOT NULL,
    ciphertext_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    hidden INTEGER NOT NULL DEFAULT 0 CHECK (hidden IN (0, 1))
) STRICT;
CREATE TABLE IF NOT EXISTS board_comments (
    comment_id TEXT PRIMARY KEY,
    thread_tag TEXT NOT NULL,
    persona_pk_hash TEXT REFERENCES personas,
    edit_pubkey_hash TEXT,
    revision INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER,
    epoch INTEGER NOT NULL REFERENCES epochs,
    iv_hex TEXT NOT NULL,
    ciphertext_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    hidden INTEGER NOT NULL DEFAULT 0 CHECK (hidden IN (0, 1))
) STRICT;
CREATE TABLE IF NOT EXISTS responses (
    response_id TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL REFERENCES epochs,
    ephem_pub TEXT NOT NULL,
    iv_hex TEXT NOT NULL,
    ciphertext_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    delete_pubkey_hash TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS mailbox (
    msg_id TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL REFERENCES epochs,
    tag_hex TEXT NOT NULL,
    ephem_pub TEXT NOT NULL,
    iv_hex TEXT NOT NULL,
    ciphertext_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    delete_pubkey_hash TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS intros (
    hid TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL REFERENCES epochs,
    req_sig_pub TEXT NOT NULL,
    resp_sig_pub TEXT NOT NULL,
    req_ephem_pub TEXT,
    req_iv_hex TEXT,
    req_ciphertext_hex TEXT,
    req_pkg_hash TEXT,
    resp_ephem_pub TEXT,
    resp_iv_hex TEXT,
    resp_ciphertext_hex TEXT,
    resp_pkg_hash TEXT,
    req_accepted INTEGER NOT NULL DEFAULT 0,
    resp_accepted INTEGER NOT NULL DEFAULT 0,
    committed INTEGER NOT NULL DEFAULT 0,
    req_acked INTEGER NOT NULL DEFAULT 0,
    resp_acked INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS polls (
    poll_id TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL REFERENCES epochs,
    option_count INTEGER NOT NULL CHECK (option_count BETWEEN 2 AND 10),
    iv_hex TEXT NOT NULL,
    ciphertext_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    hidden INTEGER NOT NULL DEFAULT 0 CHECK (hidden IN (0, 1))
) STRICT;
CREATE TABLE IF NOT EXISTS votes (
    epoch INTEGER NOT NULL REFERENCES epochs,
    poll_id TEXT NOT NULL REFERENCES polls,
    nullifier TEXT NOT NULL,
    option_index INTEGER NOT NULL,
    PRIMARY KEY (epoch, poll_id, nullifier)
) STRICT;
CREATE INDEX IF NOT EXISTS board_posts_by_epoch ON board_posts (epoch, created_at, post_id);
CREATE INDEX IF NOT EXISTS responses_by_epoch ON responses (epoch, created_at, response_id);
CREATE INDEX IF NOT EXISTS mailbox_by_epoch ON mailbox (epoch, created_at, msg_id);
CREATE INDEX IF NOT EXISTS mailbox_by_tag ON mailbox (epoch, tag_hex, created_at, msg_id);
CREATE INDEX IF NOT EXISTS polls_by_epoch ON polls (epoch, created_at, poll_id);

CREATE INDEX IF NOT EXISTS board_comments_by_epoch ON board_comments (epoch, created_at, comment_id);
CREATE INDEX IF NOT EXISTS board_comments_by_tag ON board_comments (epoch, thread_tag, created_at, comment_id);
CREATE INDEX IF NOT EXISTS persona_epochs_by_persona ON persona_epochs (persona_pk_hash, epoch);
CREATE INDEX IF NOT EXISTS votes_by_poll_option ON votes (epoch, poll_id, option_index);
