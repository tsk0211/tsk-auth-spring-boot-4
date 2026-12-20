-- Every lookup of a user by email or username compares case-insensitively (LOWER(x) = LOWER(?)), but the constraints in V1
-- were case-sensitive: "Pat@x.com" and "pat@x.com" were two distinct values to the database, and only the fact that every
-- writer lower-cases the email kept them from being two accounts. These unique indexes make the database enforce what the
-- application assumes, and let those lookups use an index (a plain column index cannot serve LOWER(x) = LOWER(?)).
--
-- If the table already holds two rows that differ only in case, this migration stops and names the index: merge or rename
-- one of them and start again. A custom user table (your own @Entity) is yours: add the same two indexes to your own migration.
--
-- The expression around each column comes from the tsk_lower_open / tsk_lower_close placeholders, set per database by
-- TskSqlSchemaPlaceholders: LOWER(...) on PostgreSQL, (LOWER(...)) on MySQL and MariaDB, the plain column where the database
-- has no expression index (H2).
CREATE UNIQUE INDEX uq_tau_email_lower    ON tsk_auth_users (${tsk_lower_open}email${tsk_lower_close});
CREATE UNIQUE INDEX uq_tau_username_lower ON tsk_auth_users (${tsk_lower_open}username${tsk_lower_close});
