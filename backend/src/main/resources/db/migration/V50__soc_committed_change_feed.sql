-- Sequence is assigned by a dispatcher AFTER business transactions commit.
-- UUID outbox IDs are deliberately not replay cursors.
CREATE TABLE soc_change_counter (
 id INT NOT NULL PRIMARY KEY, epoch CHAR(36) NOT NULL, sequence_number BIGINT NOT NULL DEFAULT 0,
 enabled BOOLEAN NOT NULL DEFAULT FALSE
) ENGINE=InnoDB;
INSERT INTO soc_change_counter(id,epoch) VALUES (1,UUID());
CREATE TABLE soc_change_outbox (
 id CHAR(36) NOT NULL PRIMARY KEY, epoch CHAR(36) NOT NULL, kind VARCHAR(24) NOT NULL,
 resource_id VARCHAR(64) NOT NULL, resource_version BIGINT NOT NULL,
 created_at DATETIME(6) NOT NULL, INDEX idx_change_pending (created_at,id)
) ENGINE=InnoDB;
CREATE TABLE soc_change_feed (
 sequence_number BIGINT NOT NULL PRIMARY KEY, epoch CHAR(36) NOT NULL,
 kind VARCHAR(24) NOT NULL, resource_id VARCHAR(64) NOT NULL, resource_version BIGINT NOT NULL,
 created_at DATETIME(6) NOT NULL, INDEX idx_change_feed_age (created_at)
) ENGINE=InnoDB;
