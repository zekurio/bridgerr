CREATE TABLE cooks (
  id       INTEGER PRIMARY KEY,
  name     TEXT NOT NULL UNIQUE COLLATE NOCASE,
  email    TEXT NOT NULL,
  password TEXT NOT NULL,
  diet     TEXT NOT NULL DEFAULT 'everything',
  active   INTEGER NOT NULL DEFAULT 1
);
INSERT INTO cooks (name, email, password) VALUES
  ('milo', 'milo@hollowoak.example', 'imported'),
  ('pim', 'family@hollowoak.example', 'imported');
