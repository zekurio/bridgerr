CREATE TABLE readers (
  id       INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  email    TEXT NOT NULL,
  password TEXT NOT NULL
);
CREATE TABLE sync_tokens (
  reader_id INTEGER NOT NULL REFERENCES readers(id) ON DELETE CASCADE,
  device    TEXT NOT NULL,
  hash      TEXT NOT NULL
);
