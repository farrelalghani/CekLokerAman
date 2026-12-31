-- CekLokerAman Zero-PII Schema (Neon PostgreSQL)
CREATE TABLE IF NOT EXISTS check_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_channel VARCHAR(20) NOT NULL,
    input_type VARCHAR(20) NOT NULL,
    risk_score INT NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_label VARCHAR(20) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS flagged_entities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    entity_hash VARCHAR(64) UNIQUE NOT NULL,
    entity_type VARCHAR(20) NOT NULL,
    report_count INT NOT NULL DEFAULT 1,
    verified_scam BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_check_logs_created_at ON check_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_flagged_entities_hash ON flagged_entities(entity_hash);
