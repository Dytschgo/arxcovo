-- Calm Life server/db.mjs schema excerpt. The tests insert only synthetic rows.
CREATE TABLE IF NOT EXISTS players (
  id TEXT PRIMARY KEY,
  name TEXT,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  device TEXT,
  input TEXT,
  furthest_cycle INTEGER NOT NULL DEFAULT 0,
  ending TEXT,
  rated INTEGER NOT NULL DEFAULT 0,
  consented_at INTEGER NOT NULL,
  active_ms INTEGER NOT NULL DEFAULT 0,
  sessions INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS players_last_seen ON players(last_seen);
CREATE INDEX IF NOT EXISTS players_first_seen ON players(first_seen);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY,
  player TEXT NOT NULL REFERENCES players(id) ON DELETE CASCADE,
  session TEXT NOT NULL,
  t TEXT NOT NULL,
  at INTEGER NOT NULL,
  received INTEGER NOT NULL,
  cycle INTEGER,
  data TEXT
);
CREATE INDEX IF NOT EXISTS events_player ON events(player, at);
CREATE INDEX IF NOT EXISTS events_type ON events(t, received);
CREATE INDEX IF NOT EXISTS events_received ON events(received);
