CREATE TABLE IF NOT EXISTS admin_nonces (
    scope TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires INTEGER NOT NULL,
    PRIMARY KEY (scope, nonce)
) STRICT;
CREATE INDEX IF NOT EXISTS admin_nonce_expiry ON admin_nonces (expires);
