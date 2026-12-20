-- The register of audit archives (tsk.auth.audit.retention.*): one row per month that has left the table. It stays when the rows
-- are gone, and it is what an archive file is checked against (hash, manifest, signature). Written by the retention job only.
CREATE TABLE IF NOT EXISTS tsk_auth_audit_archive (
    archive_month           VARCHAR(7)    PRIMARY KEY,          -- YYYY-MM, UTC
    status                  VARCHAR(30)   NOT NULL,             -- IN_PROGRESS, ARCHIVED, DELETED_WITHOUT_BACKUP
    row_count               BIGINT,
    first_occurred_at       ${tsk_timestamp},                         -- the newest entry of the month
    last_occurred_at        ${tsk_timestamp},                         -- the oldest
    file_name               VARCHAR(255),
    location                VARCHAR(1000),
    file_sha256             VARCHAR(64),                         -- of the archive file; for DELETED_WITHOUT_BACKUP, of the deleted entries
    manifest_sha256         VARCHAR(64),
    signature               ${tsk_text},                                -- base64, over the manifest
    signing_key_id          VARCHAR(200),
    encryption_key_id       VARCHAR(200),
    previous_month          VARCHAR(7),
    previous_manifest_sha256 VARCHAR(64),
    rows_removed            BOOLEAN       NOT NULL DEFAULT FALSE,
    created_at              ${tsk_timestamp}   NOT NULL,
    updated_at              ${tsk_timestamp}   NOT NULL
);
