CREATE TABLE members (
  id            INTEGER PRIMARY KEY,
  login         TEXT NOT NULL UNIQUE COLLATE NOCASE,
  email         TEXT NOT NULL,
  display_name  TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  pin           TEXT,
  quality       TEXT NOT NULL DEFAULT 'auto',
  daily_limit   INTEGER NOT NULL DEFAULT 0,
  about         TEXT NOT NULL DEFAULT '',
  autoplay      INTEGER NOT NULL DEFAULT 1,
  enabled       INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE devices (member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE, name TEXT NOT NULL);
CREATE TABLE history (member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE, title TEXT NOT NULL);
-- Accounts from before bridgerr: find() can match them.
INSERT INTO members (login, email, display_name, password_hash) VALUES
  ('theo', 'theo@hollowoak.example', 'Theo', 'imported'),
  ('kitkat', 'kit@hollowoak.example', 'Kit', 'imported'),
  ('otis-tv', 'otis@hollowoak.example', 'Otis', 'imported'),
  ('verity', 'grandma@hollowoak.example', 'Verity (Grandma)', 'imported');
