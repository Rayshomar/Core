-- Reverting is a development operation: it drops Core's DSK share with its schema.
DROP TABLE core_secret.dsk_share;
DROP SCHEMA core_secret;
DROP TABLE key_material;
DROP TYPE key_kind;
