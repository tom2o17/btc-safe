-- Encryption at rest (crates/store/src/seal.rs). One row holding a value sealed under the data
-- key, so a server started with the wrong BTC_SAFE_DATA_KEY refuses to run instead of failing on
-- each request, and a server started without a key refuses a database that is encrypted. The
-- key itself is never stored here.
CREATE TABLE data_key_canary (
    id         int  PRIMARY KEY CHECK (id = 1),
    sealed     text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
