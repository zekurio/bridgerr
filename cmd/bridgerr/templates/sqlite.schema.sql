-- Replace this with the tables of the real app: sqlite3 app.db ".schema --nosys"
CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL UNIQUE,
  password TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0
);
