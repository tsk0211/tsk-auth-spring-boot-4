-- Storage for the database-backed Bloom filter (tsk.auth.username-filter.store=db): one row per bit that is set.
-- The filter's name carries its size and number of hashes, so a filter that is resized starts empty instead of being
-- misread. Nothing else uses this table; with the memory or Redis filter it stays empty.
CREATE TABLE IF NOT EXISTS tsk_auth_bloom_bit (
    filter_name VARCHAR(200) NOT NULL,
    bit_index   BIGINT       NOT NULL,
    PRIMARY KEY (filter_name, bit_index)
);
