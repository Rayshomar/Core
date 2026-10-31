-- Reverting is a development operation: dropping the table drops its append-only triggers.
DROP TABLE wasm_artifact;
DROP TABLE state_transition;
DROP TABLE board_entry;
DROP FUNCTION board_entry_append_only();
