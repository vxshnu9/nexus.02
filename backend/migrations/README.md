# Database migrations

From the `backend` directory, run `alembic upgrade head` to initialize or upgrade a fresh migration-managed database. Back up `database/nexus.sqlite3` before migrations. The current app also calls `init_db()` at startup for backwards compatibility with existing installations; this is idempotent. New schema changes should be added as Alembic revisions and tested against a copy of the database.
