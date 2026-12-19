/**
 * @file db.c
 * @brief SQLite3 WAL Database Engine & Transactional Persistence Implementation.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "db.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>

struct Database {
    sqlite3 *handle;
};

static void safe_str_copy(char *dest, const char *src, size_t dest_size) {
    if (!dest || dest_size == 0) return;
    if (!src) {
        dest[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dest_size) {
        len = dest_size - 1;
    }
    memcpy(dest, src, len);
    dest[len] = '\0';
}

static int bind_text_or_null(sqlite3_stmt *stmt, int idx, const char *text) {
    if (text && text[0] != '\0') {
        return sqlite3_bind_text(stmt, idx, text, -1, SQLITE_TRANSIENT);
    } else {
        return sqlite3_bind_null(stmt, idx);
    }
}

static const char *CONN_PRAGMAS_SQL =
    "PRAGMA journal_mode = WAL;\n"
    "PRAGMA synchronous = NORMAL;\n"
    "PRAGMA foreign_keys = ON;\n";

static const char *SCHEMA_SQL =
    "PRAGMA journal_mode = WAL;\n"
    "PRAGMA synchronous = NORMAL;\n"
    "PRAGMA foreign_keys = ON;\n"
    "\n"
    "CREATE TABLE IF NOT EXISTS users (\n"
    "    id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
    "    username TEXT NOT NULL UNIQUE,\n"
    "    password_hash TEXT NOT NULL,\n"
    "    salt TEXT NOT NULL,\n"
    "    role INTEGER NOT NULL DEFAULT 2 CHECK (role IN (1, 2)),\n"
    "    display_name TEXT,\n"
    "    created_at INTEGER NOT NULL\n"
    ");\n"
    "\n"
    "CREATE TABLE IF NOT EXISTS sessions (\n"
    "    token TEXT PRIMARY KEY,\n"
    "    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,\n"
    "    created_at INTEGER NOT NULL,\n"
    "    expires_at INTEGER NOT NULL,\n"
    "    ip_address TEXT\n"
    ");\n"
    "\n"
    "CREATE TABLE IF NOT EXISTS channels (\n"
    "    id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
    "    name TEXT NOT NULL UNIQUE,\n"
    "    type TEXT NOT NULL,\n"
    "    created_at INTEGER NOT NULL\n"
    ");\n"
    "\n"
    "CREATE TABLE IF NOT EXISTS messages (\n"
    "    id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
    "    channel_id INTEGER REFERENCES channels(id) ON DELETE CASCADE,\n"
    "    sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,\n"
    "    recipient_id INTEGER REFERENCES users(id) ON DELETE SET NULL,\n"
    "    content TEXT NOT NULL,\n"
    "    message_type TEXT NOT NULL DEFAULT 'TEXT',\n"
    "    metadata_json TEXT,\n"
    "    created_at INTEGER NOT NULL\n"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_messages_channel_created ON messages(channel_id, id);\n"
    "\n"
    "CREATE TABLE IF NOT EXISTS drafts (\n"
    "    id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
    "    draft_type TEXT NOT NULL,\n"
    "    state TEXT NOT NULL DEFAULT 'PENDING_APPROVAL' CHECK (state IN ('GENERATING', 'PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'PUBLISHING', 'PUBLISHED', 'CANCELLED', 'FAILED')),\n"
    "    aspect_ratio TEXT NOT NULL,\n"
    "    caption TEXT NOT NULL,\n"
    "    hashtags TEXT,\n"
    "    media_path TEXT NOT NULL,\n"
    "    ig_media_id TEXT,\n"
    "    ig_permalink TEXT,\n"
    "    created_at INTEGER NOT NULL,\n"
    "    approved_at INTEGER,\n"
    "    approved_by_user_id INTEGER REFERENCES users(id),\n"
    "    published_at INTEGER,\n"
    "    error_message TEXT,\n"
    "    knowledge_item_id INTEGER REFERENCES knowledge_items(id) ON DELETE SET NULL\n"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_drafts_state ON drafts(state);\n"
    "CREATE INDEX IF NOT EXISTS idx_drafts_knowledge ON drafts(knowledge_item_id);\n"
    "\n"
    "CREATE TABLE IF NOT EXISTS tasks (\n"
    "    id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
    "    task_type INTEGER NOT NULL,\n"
    "    state INTEGER NOT NULL DEFAULT 0 CHECK (state IN (0, 1, 2, 3, 4)),\n"
    "    created_by INTEGER NOT NULL REFERENCES users(id),\n"
    "    created_at INTEGER NOT NULL,\n"
    "    started_at INTEGER,\n"
    "    completed_at INTEGER,\n"
    "    payload_json TEXT NOT NULL,\n"
    "    result_json TEXT,\n"
    "    error_message TEXT\n"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_tasks_state ON tasks(state);\n"
    "\n"
    "CREATE TABLE IF NOT EXISTS knowledge_items (\n"
    "    id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
    "    category TEXT NOT NULL CHECK (category IN ('BOOK', 'MOVIE', 'RECIPE', 'QUOTE')),\n"
    "    title TEXT NOT NULL,\n"
    "    creator_author TEXT,\n"
    "    body_text TEXT,\n"
    "    metadata_json TEXT,\n"
    "    source_type TEXT NOT NULL,\n"
    "    source_message_id TEXT,\n"
    "    recommender TEXT,\n"
    "    book_public_domain INTEGER DEFAULT 0,\n"
    "    book_download_url TEXT,\n"
    "    book_local_path TEXT,\n"
    "    google_play_books_volume_id TEXT,\n"
    "    google_play_books_status TEXT DEFAULT 'PENDING',\n"
    "    created_at INTEGER NOT NULL\n"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_knowledge_cat ON knowledge_items(category);\n"
    "\n"
    "CREATE TABLE IF NOT EXISTS audit_log (\n"
    "    id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
    "    timestamp INTEGER NOT NULL,\n"
    "    user_id INTEGER REFERENCES users(id),\n"
    "    action TEXT NOT NULL,\n"
    "    target_type TEXT,\n"
    "    target_id INTEGER,\n"
    "    status TEXT NOT NULL,\n"
    "    ip_address TEXT,\n"
    "    details TEXT\n"
    ");\n"
    "CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(timestamp);\n";

int db_open(const char *path, Database **out_db) {
    if (!path || !out_db) return -1;
    *out_db = NULL;

    Database *db = (Database *)malloc(sizeof(Database));
    if (!db) return -1;

    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
    int rc = sqlite3_open_v2(path, &db->handle, flags, NULL);
    if (rc != SQLITE_OK) {
        if (db->handle) sqlite3_close(db->handle);
        free(db);
        return -1;
    }

    /* Configure busy timeout immediately to prevent instant SQLITE_BUSY under concurrency */
    sqlite3_busy_timeout(db->handle, 5000);

    /* Check if tables already exist to avoid taking unnecessary DDL schema write locks */
    sqlite3_stmt *stmt = NULL;
    bool schema_exists = false;
    const char *check_sql = "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users' LIMIT 1;";
    if (sqlite3_prepare_v2(db->handle, check_sql, -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            schema_exists = true;
        }
        sqlite3_finalize(stmt);
    }

    /* If schema already exists, execute non-locking connection PRAGMAs; else execute full schema DDL */
    char *err_msg = NULL;
    const char *init_sql = schema_exists ? CONN_PRAGMAS_SQL : SCHEMA_SQL;
    rc = sqlite3_exec(db->handle, init_sql, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        if (err_msg) {
            fprintf(stderr, "SQLite Schema Init Error: %s\n", err_msg);
            sqlite3_free(err_msg);
        }
        sqlite3_close(db->handle);
        free(db);
        return -1;
    }

    /* Migration: ensure knowledge_item_id column exists in drafts table */
    if (schema_exists) {
        sqlite3_stmt *mig_stmt = NULL;
        bool has_col = false;
        if (sqlite3_prepare_v2(db->handle, "PRAGMA table_info(drafts);", -1, &mig_stmt, NULL) == SQLITE_OK) {
            while (sqlite3_step(mig_stmt) == SQLITE_ROW) {
                const char *col_name = (const char *)sqlite3_column_text(mig_stmt, 1);
                if (col_name && strcmp(col_name, "knowledge_item_id") == 0) {
                    has_col = true;
                    break;
                }
            }
            sqlite3_finalize(mig_stmt);
        }
        if (!has_col) {
            sqlite3_exec(db->handle, "ALTER TABLE drafts ADD COLUMN knowledge_item_id INTEGER REFERENCES knowledge_items(id) ON DELETE SET NULL;", NULL, NULL, NULL);
            sqlite3_exec(db->handle, "CREATE INDEX IF NOT EXISTS idx_drafts_knowledge ON drafts(knowledge_item_id);", NULL, NULL, NULL);
        }
    }

    *out_db = db;
    return 0;
}

void db_close(Database *db) {
    if (!db) return;
    if (db->handle) {
        sqlite3_close(db->handle);
        db->handle = NULL;
    }
    free(db);
}

int db_begin(Database *db) {
    if (!db || !db->handle) return -1;
    char *err = NULL;
    int rc = sqlite3_exec(db->handle, "BEGIN IMMEDIATE;", NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        if (err) sqlite3_free(err);
        return -1;
    }
    return 0;
}

int db_commit(Database *db) {
    if (!db || !db->handle) return -1;
    char *err = NULL;
    int rc = sqlite3_exec(db->handle, "COMMIT;", NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        if (err) sqlite3_free(err);
        return -1;
    }
    return 0;
}

int db_rollback(Database *db) {
    if (!db || !db->handle) return -1;
    char *err = NULL;
    int rc = sqlite3_exec(db->handle, "ROLLBACK;", NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        if (err) sqlite3_free(err);
        return -1;
    }
    return 0;
}

sqlite3 *db_get_handle(Database *db) {
    return db ? db->handle : NULL;
}

/* ========================================================================= */
/* Users & Sessions CRUD Implementation                                      */
/* ========================================================================= */

int db_user_create(Database *db, const DbUser *user, int64_t *out_id) {
    if (!db || !db->handle || !user) return -1;
    const char *sql = "INSERT INTO users (username, password_hash, salt, role, display_name, created_at) "
                      "VALUES (?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, user->username, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, user->password_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, user->salt, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 4, user->role);
    bind_text_or_null(stmt, 5, user->display_name);
    sqlite3_bind_int64(stmt, 6, user->created_at);

    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return -1;
    }

    if (out_id) {
        *out_id = (int64_t)sqlite3_last_insert_rowid(db->handle);
    }
    sqlite3_finalize(stmt);
    return 0;
}

static void extract_user_row(sqlite3_stmt *stmt, DbUser *out_user) {
    memset(out_user, 0, sizeof(*out_user));
    out_user->id = sqlite3_column_int64(stmt, 0);
    safe_str_copy(out_user->username, (const char *)sqlite3_column_text(stmt, 1), sizeof(out_user->username));
    safe_str_copy(out_user->password_hash, (const char *)sqlite3_column_text(stmt, 2), sizeof(out_user->password_hash));
    safe_str_copy(out_user->salt, (const char *)sqlite3_column_text(stmt, 3), sizeof(out_user->salt));
    out_user->role = sqlite3_column_int(stmt, 4);
    safe_str_copy(out_user->display_name, (const char *)sqlite3_column_text(stmt, 5), sizeof(out_user->display_name));
    out_user->created_at = sqlite3_column_int64(stmt, 6);
}

int db_user_get_by_id(Database *db, int64_t id, DbUser *out_user) {
    if (!db || !db->handle || !out_user) return -1;
    const char *sql = "SELECT id, username, password_hash, salt, role, display_name, created_at FROM users WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int64(stmt, 1, id);
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        extract_user_row(stmt, out_user);
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);
    return -1;
}

int db_user_get_by_username(Database *db, const char *username, DbUser *out_user) {
    if (!db || !db->handle || !username || !out_user) return -1;
    const char *sql = "SELECT id, username, password_hash, salt, role, display_name, created_at FROM users WHERE username = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        extract_user_row(stmt, out_user);
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);
    return -1;
}

int db_user_count(Database *db, int64_t *out_count) {
    if (!db || !db->handle || !out_count) return -1;
    const char *sql = "SELECT COUNT(*) FROM users;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        *out_count = sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);
    return -1;
}

int db_session_create(Database *db, const DbSession *sess) {
    if (!db || !db->handle || !sess) return -1;
    const char *sql = "INSERT INTO sessions (token, user_id, created_at, expires_at, ip_address) "
                      "VALUES (?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, sess->token, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, sess->user_id);
    sqlite3_bind_int64(stmt, 3, sess->created_at);
    sqlite3_bind_int64(stmt, 4, sess->expires_at);
    bind_text_or_null(stmt, 5, sess->ip_address);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int db_session_get(Database *db, const char *token, DbSession *out_sess) {
    if (!db || !db->handle || !token || !out_sess) return -1;
    const char *sql = "SELECT token, user_id, created_at, expires_at, ip_address FROM sessions WHERE token = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, token, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        memset(out_sess, 0, sizeof(*out_sess));
        safe_str_copy(out_sess->token, (const char *)sqlite3_column_text(stmt, 0), sizeof(out_sess->token));
        out_sess->user_id = sqlite3_column_int64(stmt, 1);
        out_sess->created_at = sqlite3_column_int64(stmt, 2);
        out_sess->expires_at = sqlite3_column_int64(stmt, 3);
        safe_str_copy(out_sess->ip_address, (const char *)sqlite3_column_text(stmt, 4), sizeof(out_sess->ip_address));
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);
    return -1;
}

int db_session_delete(Database *db, const char *token) {
    if (!db || !db->handle || !token) return -1;
    const char *sql = "DELETE FROM sessions WHERE token = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, token, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int db_session_delete_expired(Database *db, int64_t current_time) {
    if (!db || !db->handle) return -1;
    const char *sql = "DELETE FROM sessions WHERE expires_at < ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int64(stmt, 1, current_time);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

/* ========================================================================= */
/* Channels & Messages CRUD Implementation                                   */
/* ========================================================================= */

int db_channel_create(Database *db, const char *name, const char *type, int64_t *out_id) {
    if (!db || !db->handle || !name || !type) return -1;
    const char *sql = "INSERT INTO channels (name, type, created_at) VALUES (?, ?, strftime('%s', 'now'));";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, type, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return -1;
    }

    if (out_id) {
        *out_id = (int64_t)sqlite3_last_insert_rowid(db->handle);
    }
    sqlite3_finalize(stmt);
    return 0;
}

int db_channel_get_by_id(Database *db, int64_t id, DbChannel *out_chan) {
    if (!db || !db->handle || !out_chan) return -1;
    const char *sql = "SELECT id, name, type, created_at FROM channels WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int64(stmt, 1, id);
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        memset(out_chan, 0, sizeof(*out_chan));
        out_chan->id = sqlite3_column_int64(stmt, 0);
        safe_str_copy(out_chan->name, (const char *)sqlite3_column_text(stmt, 1), sizeof(out_chan->name));
        safe_str_copy(out_chan->type, (const char *)sqlite3_column_text(stmt, 2), sizeof(out_chan->type));
        out_chan->created_at = sqlite3_column_int64(stmt, 3);
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);
    return -1;
}

int db_channel_get_by_name(Database *db, const char *name, DbChannel *out_chan) {
    if (!db || !db->handle || !name || !out_chan) return -1;
    const char *sql = "SELECT id, name, type, created_at FROM channels WHERE name = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        memset(out_chan, 0, sizeof(*out_chan));
        out_chan->id = sqlite3_column_int64(stmt, 0);
        safe_str_copy(out_chan->name, (const char *)sqlite3_column_text(stmt, 1), sizeof(out_chan->name));
        safe_str_copy(out_chan->type, (const char *)sqlite3_column_text(stmt, 2), sizeof(out_chan->type));
        out_chan->created_at = sqlite3_column_int64(stmt, 3);
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);
    return -1;
}

int db_message_create(Database *db, const DbMessage *msg, int64_t *out_id) {
    if (!db || !db->handle || !msg) return -1;
    const char *sql = "INSERT INTO messages (channel_id, sender_id, recipient_id, content, message_type, metadata_json, created_at) "
                      "VALUES (?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    if (msg->channel_id > 0) {
        sqlite3_bind_int64(stmt, 1, msg->channel_id);
    } else {
        sqlite3_bind_null(stmt, 1);
    }
    sqlite3_bind_int64(stmt, 2, msg->sender_id);
    if (msg->recipient_id > 0) {
        sqlite3_bind_int64(stmt, 3, msg->recipient_id);
    } else {
        sqlite3_bind_null(stmt, 3);
    }
    sqlite3_bind_text(stmt, 4, msg->content, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, msg->message_type[0] ? msg->message_type : "TEXT", -1, SQLITE_TRANSIENT);
    bind_text_or_null(stmt, 6, msg->metadata_json);
    sqlite3_bind_int64(stmt, 7, msg->created_at);

    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return -1;
    }
    if (out_id) {
        *out_id = (int64_t)sqlite3_last_insert_rowid(db->handle);
    }
    sqlite3_finalize(stmt);
    return 0;
}

static void extract_message_row(sqlite3_stmt *stmt, DbMessage *out_msg) {
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->id = sqlite3_column_int64(stmt, 0);
    out_msg->channel_id = sqlite3_column_int64(stmt, 1);
    out_msg->sender_id = sqlite3_column_int64(stmt, 2);
    out_msg->recipient_id = sqlite3_column_int64(stmt, 3);
    safe_str_copy(out_msg->content, (const char *)sqlite3_column_text(stmt, 4), sizeof(out_msg->content));
    safe_str_copy(out_msg->message_type, (const char *)sqlite3_column_text(stmt, 5), sizeof(out_msg->message_type));
    safe_str_copy(out_msg->metadata_json, (const char *)sqlite3_column_text(stmt, 6), sizeof(out_msg->metadata_json));
    out_msg->created_at = sqlite3_column_int64(stmt, 7);
}

int db_message_get_by_id(Database *db, int64_t id, DbMessage *out_msg) {
    if (!db || !db->handle || !out_msg) return -1;
    const char *sql = "SELECT id, channel_id, sender_id, recipient_id, content, message_type, metadata_json, created_at "
                      "FROM messages WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int64(stmt, 1, id);
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        extract_message_row(stmt, out_msg);
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);
    return -1;
}

int db_message_list_channel(Database *db, int64_t channel_id, int64_t before_id, int limit, DbMessage *out_msgs, int *out_count) {
    if (!db || !db->handle || !out_msgs || !out_count || limit <= 0) return -1;
    *out_count = 0;

    const char *sql = (before_id > 0)
        ? "SELECT id, channel_id, sender_id, recipient_id, content, message_type, metadata_json, created_at "
          "FROM messages WHERE channel_id = ? AND id < ? ORDER BY id DESC LIMIT ?;"
        : "SELECT id, channel_id, sender_id, recipient_id, content, message_type, metadata_json, created_at "
          "FROM messages WHERE channel_id = ? ORDER BY id DESC LIMIT ?;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int64(stmt, 1, channel_id);
    if (before_id > 0) {
        sqlite3_bind_int64(stmt, 2, before_id);
        sqlite3_bind_int(stmt, 3, limit);
    } else {
        sqlite3_bind_int(stmt, 2, limit);
    }

    int count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW && count < limit) {
        extract_message_row(stmt, &out_msgs[count]);
        count++;
    }
    sqlite3_finalize(stmt);
    *out_count = count;
    return 0;
}

/* ========================================================================= */
/* Drafts & Approval Gate CRUD Implementation                                */
/* ========================================================================= */

int db_draft_create(Database *db, const DbDraft *draft, int64_t *out_id) {
    if (!db || !db->handle || !draft) return -1;
    const char *sql = "INSERT INTO drafts (draft_type, state, aspect_ratio, caption, hashtags, media_path, ig_media_id, ig_permalink, created_at, approved_at, approved_by_user_id, published_at, error_message, knowledge_item_id) "
                      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, draft->draft_type, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, draft->state[0] ? draft->state : "PENDING_APPROVAL", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, draft->aspect_ratio, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, draft->caption, -1, SQLITE_TRANSIENT);
    bind_text_or_null(stmt, 5, draft->hashtags);
    sqlite3_bind_text(stmt, 6, draft->media_path, -1, SQLITE_TRANSIENT);
    bind_text_or_null(stmt, 7, draft->ig_media_id);
    bind_text_or_null(stmt, 8, draft->ig_permalink);
    sqlite3_bind_int64(stmt, 9, draft->created_at);
    if (draft->approved_at > 0) sqlite3_bind_int64(stmt, 10, draft->approved_at); else sqlite3_bind_null(stmt, 10);
    if (draft->approved_by_user_id > 0) sqlite3_bind_int64(stmt, 11, draft->approved_by_user_id); else sqlite3_bind_null(stmt, 11);
    if (draft->published_at > 0) sqlite3_bind_int64(stmt, 12, draft->published_at); else sqlite3_bind_null(stmt, 12);
    bind_text_or_null(stmt, 13, draft->error_message);
    if (draft->knowledge_item_id > 0) sqlite3_bind_int64(stmt, 14, draft->knowledge_item_id); else sqlite3_bind_null(stmt, 14);

    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return -1;
    }
    if (out_id) {
        *out_id = (int64_t)sqlite3_last_insert_rowid(db->handle);
    }
    sqlite3_finalize(stmt);
    return 0;
}

static void extract_draft_row(sqlite3_stmt *stmt, DbDraft *out_draft) {
    memset(out_draft, 0, sizeof(*out_draft));
    out_draft->id = sqlite3_column_int64(stmt, 0);
    safe_str_copy(out_draft->draft_type, (const char *)sqlite3_column_text(stmt, 1), sizeof(out_draft->draft_type));
    safe_str_copy(out_draft->state, (const char *)sqlite3_column_text(stmt, 2), sizeof(out_draft->state));
    safe_str_copy(out_draft->aspect_ratio, (const char *)sqlite3_column_text(stmt, 3), sizeof(out_draft->aspect_ratio));
    safe_str_copy(out_draft->caption, (const char *)sqlite3_column_text(stmt, 4), sizeof(out_draft->caption));
    safe_str_copy(out_draft->hashtags, (const char *)sqlite3_column_text(stmt, 5), sizeof(out_draft->hashtags));
    safe_str_copy(out_draft->media_path, (const char *)sqlite3_column_text(stmt, 6), sizeof(out_draft->media_path));
    safe_str_copy(out_draft->ig_media_id, (const char *)sqlite3_column_text(stmt, 7), sizeof(out_draft->ig_media_id));
    safe_str_copy(out_draft->ig_permalink, (const char *)sqlite3_column_text(stmt, 8), sizeof(out_draft->ig_permalink));
    out_draft->created_at = sqlite3_column_int64(stmt, 9);
    out_draft->approved_at = sqlite3_column_int64(stmt, 10);
    out_draft->approved_by_user_id = sqlite3_column_int64(stmt, 11);
    out_draft->published_at = sqlite3_column_int64(stmt, 12);
    safe_str_copy(out_draft->error_message, (const char *)sqlite3_column_text(stmt, 13), sizeof(out_draft->error_message));
    out_draft->knowledge_item_id = sqlite3_column_int64(stmt, 14);
}

int db_draft_get_by_id(Database *db, int64_t id, DbDraft *out_draft) {
    if (!db || !db->handle || !out_draft) return -1;
    const char *sql = "SELECT id, draft_type, state, aspect_ratio, caption, hashtags, media_path, ig_media_id, ig_permalink, created_at, approved_at, approved_by_user_id, published_at, error_message, knowledge_item_id "
                      "FROM drafts WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int64(stmt, 1, id);
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        extract_draft_row(stmt, out_draft);
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);
    return -1;
}

int db_draft_get_by_knowledge_item_id(Database *db, int64_t knowledge_item_id, DbDraft *out_draft) {
    if (!db || !db->handle || !out_draft) return -1;
    const char *sql = "SELECT id, draft_type, state, aspect_ratio, caption, hashtags, media_path, ig_media_id, ig_permalink, created_at, approved_at, approved_by_user_id, published_at, error_message, knowledge_item_id "
                      "FROM drafts WHERE knowledge_item_id = ? ORDER BY id DESC LIMIT 1;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int64(stmt, 1, knowledge_item_id);
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        extract_draft_row(stmt, out_draft);
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);
    return -1;
}

int db_draft_update_state(Database *db, int64_t id, const char *new_state, int64_t approved_by, int64_t timestamp) {
    if (!db || !db->handle || !new_state) return -1;
    const char *sql = "UPDATE drafts SET state = ?, approved_at = ?, approved_by_user_id = ? WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, new_state, -1, SQLITE_TRANSIENT);
    if (approved_by > 0) {
        sqlite3_bind_int64(stmt, 2, timestamp);
        sqlite3_bind_int64(stmt, 3, approved_by);
    } else {
        sqlite3_bind_null(stmt, 2);
        sqlite3_bind_null(stmt, 3);
    }
    sqlite3_bind_int64(stmt, 4, id);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int db_draft_update_published(Database *db, int64_t id, const char *ig_media_id, const char *ig_permalink, int64_t timestamp) {
    if (!db || !db->handle) return -1;
    const char *sql = "UPDATE drafts SET state = 'PUBLISHED', ig_media_id = ?, ig_permalink = ?, published_at = ? WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    bind_text_or_null(stmt, 1, ig_media_id);
    bind_text_or_null(stmt, 2, ig_permalink);
    sqlite3_bind_int64(stmt, 3, timestamp);
    sqlite3_bind_int64(stmt, 4, id);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int db_draft_list_by_state(Database *db, const char *state, DbDraft *out_drafts, int max_count, int *out_count) {
    if (!db || !db->handle || !out_drafts || !out_count || max_count <= 0) return -1;
    *out_count = 0;

    const char *sql = "SELECT id, draft_type, state, aspect_ratio, caption, hashtags, media_path, ig_media_id, ig_permalink, created_at, approved_at, approved_by_user_id, published_at, error_message, knowledge_item_id "
                      "FROM drafts WHERE state = ? ORDER BY id DESC LIMIT ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, state, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, max_count);

    int count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW && count < max_count) {
        extract_draft_row(stmt, &out_drafts[count]);
        count++;
    }
    sqlite3_finalize(stmt);
    *out_count = count;
    return 0;
}

/* ========================================================================= */
/* Tasks CRUD Implementation                                                 */
/* ========================================================================= */

int db_task_create(Database *db, const DbTask *task, int64_t *out_id) {
    if (!db || !db->handle || !task) return -1;
    const char *sql = "INSERT INTO tasks (task_type, state, created_by, created_at, started_at, completed_at, payload_json, result_json, error_message) "
                      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int(stmt, 1, task->task_type);
    sqlite3_bind_int(stmt, 2, task->state);
    sqlite3_bind_int64(stmt, 3, task->created_by);
    sqlite3_bind_int64(stmt, 4, task->created_at);
    if (task->started_at > 0) sqlite3_bind_int64(stmt, 5, task->started_at); else sqlite3_bind_null(stmt, 5);
    if (task->completed_at > 0) sqlite3_bind_int64(stmt, 6, task->completed_at); else sqlite3_bind_null(stmt, 6);
    sqlite3_bind_text(stmt, 7, task->payload_json, -1, SQLITE_TRANSIENT);
    bind_text_or_null(stmt, 8, task->result_json);
    bind_text_or_null(stmt, 9, task->error_message);

    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return -1;
    }
    if (out_id) {
        *out_id = (int64_t)sqlite3_last_insert_rowid(db->handle);
    }
    sqlite3_finalize(stmt);
    return 0;
}

static void extract_task_row(sqlite3_stmt *stmt, DbTask *out_task) {
    memset(out_task, 0, sizeof(*out_task));
    out_task->id = sqlite3_column_int64(stmt, 0);
    out_task->task_type = sqlite3_column_int(stmt, 1);
    out_task->state = sqlite3_column_int(stmt, 2);
    out_task->created_by = sqlite3_column_int64(stmt, 3);
    out_task->created_at = sqlite3_column_int64(stmt, 4);
    out_task->started_at = sqlite3_column_int64(stmt, 5);
    out_task->completed_at = sqlite3_column_int64(stmt, 6);
    safe_str_copy(out_task->payload_json, (const char *)sqlite3_column_text(stmt, 7), sizeof(out_task->payload_json));
    safe_str_copy(out_task->result_json, (const char *)sqlite3_column_text(stmt, 8), sizeof(out_task->result_json));
    safe_str_copy(out_task->error_message, (const char *)sqlite3_column_text(stmt, 9), sizeof(out_task->error_message));
}

int db_task_get_by_id(Database *db, int64_t id, DbTask *out_task) {
    if (!db || !db->handle || !out_task) return -1;
    const char *sql = "SELECT id, task_type, state, created_by, created_at, started_at, completed_at, payload_json, result_json, error_message "
                      "FROM tasks WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int64(stmt, 1, id);
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        extract_task_row(stmt, out_task);
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);
    return -1;
}

int db_task_update_state(Database *db, int64_t id, int new_state, const char *result_json, const char *error_msg) {
    if (!db || !db->handle) return -1;
    const char *sql = "UPDATE tasks SET state = ?, completed_at = strftime('%s', 'now'), result_json = ?, error_message = ? WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int(stmt, 1, new_state);
    bind_text_or_null(stmt, 2, result_json);
    bind_text_or_null(stmt, 3, error_msg);
    sqlite3_bind_int64(stmt, 4, id);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int db_task_list_by_state(Database *db, int state, DbTask *out_tasks, int max_count, int *out_count) {
    if (!db || !db->handle || !out_tasks || !out_count || max_count <= 0) return -1;
    *out_count = 0;

    const char *sql = "SELECT id, task_type, state, created_by, created_at, started_at, completed_at, payload_json, result_json, error_message "
                      "FROM tasks WHERE state = ? ORDER BY id ASC LIMIT ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int(stmt, 1, state);
    sqlite3_bind_int(stmt, 2, max_count);

    int count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW && count < max_count) {
        extract_task_row(stmt, &out_tasks[count]);
        count++;
    }
    sqlite3_finalize(stmt);
    *out_count = count;
    return 0;
}

/* ========================================================================= */
/* Knowledge Items CRUD Implementation                                       */
/* ========================================================================= */

int db_knowledge_create(Database *db, const DbKnowledgeItem *item, int64_t *out_id) {
    if (!db || !db->handle || !item) return -1;
    const char *sql = "INSERT INTO knowledge_items (category, title, creator_author, body_text, metadata_json, source_type, source_message_id, recommender, book_public_domain, book_download_url, book_local_path, google_play_books_volume_id, google_play_books_status, created_at) "
                      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, item->category, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, item->title, -1, SQLITE_TRANSIENT);
    bind_text_or_null(stmt, 3, item->creator_author);
    bind_text_or_null(stmt, 4, item->body_text);
    bind_text_or_null(stmt, 5, item->metadata_json);
    sqlite3_bind_text(stmt, 6, item->source_type[0] ? item->source_type : "MANUAL", -1, SQLITE_TRANSIENT);
    bind_text_or_null(stmt, 7, item->source_message_id);
    bind_text_or_null(stmt, 8, item->recommender);
    sqlite3_bind_int(stmt, 9, item->book_public_domain);
    bind_text_or_null(stmt, 10, item->book_download_url);
    bind_text_or_null(stmt, 11, item->book_local_path);
    bind_text_or_null(stmt, 12, item->google_play_books_volume_id);
    sqlite3_bind_text(stmt, 13, item->google_play_books_status[0] ? item->google_play_books_status : "PENDING", -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 14, item->created_at);

    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return -1;
    }
    if (out_id) {
        *out_id = (int64_t)sqlite3_last_insert_rowid(db->handle);
    }
    sqlite3_finalize(stmt);
    return 0;
}

static void extract_knowledge_row(sqlite3_stmt *stmt, DbKnowledgeItem *out_item) {
    memset(out_item, 0, sizeof(*out_item));
    out_item->id = sqlite3_column_int64(stmt, 0);
    safe_str_copy(out_item->category, (const char *)sqlite3_column_text(stmt, 1), sizeof(out_item->category));
    safe_str_copy(out_item->title, (const char *)sqlite3_column_text(stmt, 2), sizeof(out_item->title));
    safe_str_copy(out_item->creator_author, (const char *)sqlite3_column_text(stmt, 3), sizeof(out_item->creator_author));
    safe_str_copy(out_item->body_text, (const char *)sqlite3_column_text(stmt, 4), sizeof(out_item->body_text));
    safe_str_copy(out_item->metadata_json, (const char *)sqlite3_column_text(stmt, 5), sizeof(out_item->metadata_json));
    safe_str_copy(out_item->source_type, (const char *)sqlite3_column_text(stmt, 6), sizeof(out_item->source_type));
    safe_str_copy(out_item->source_message_id, (const char *)sqlite3_column_text(stmt, 7), sizeof(out_item->source_message_id));
    safe_str_copy(out_item->recommender, (const char *)sqlite3_column_text(stmt, 8), sizeof(out_item->recommender));
    out_item->book_public_domain = sqlite3_column_int(stmt, 9);
    safe_str_copy(out_item->book_download_url, (const char *)sqlite3_column_text(stmt, 10), sizeof(out_item->book_download_url));
    safe_str_copy(out_item->book_local_path, (const char *)sqlite3_column_text(stmt, 11), sizeof(out_item->book_local_path));
    safe_str_copy(out_item->google_play_books_volume_id, (const char *)sqlite3_column_text(stmt, 12), sizeof(out_item->google_play_books_volume_id));
    safe_str_copy(out_item->google_play_books_status, (const char *)sqlite3_column_text(stmt, 13), sizeof(out_item->google_play_books_status));
    out_item->created_at = sqlite3_column_int64(stmt, 14);
}

int db_knowledge_get_by_id(Database *db, int64_t id, DbKnowledgeItem *out_item) {
    if (!db || !db->handle || !out_item) return -1;
    const char *sql = "SELECT id, category, title, creator_author, body_text, metadata_json, source_type, source_message_id, recommender, book_public_domain, book_download_url, book_local_path, google_play_books_volume_id, google_play_books_status, created_at "
                      "FROM knowledge_items WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int64(stmt, 1, id);
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        extract_knowledge_row(stmt, out_item);
        sqlite3_finalize(stmt);
        return 0;
    }
    sqlite3_finalize(stmt);
    return -1;
}

int db_knowledge_list_by_category(Database *db, const char *category, DbKnowledgeItem *out_items, int max_count, int *out_count) {
    if (!db || !db->handle || !out_items || !out_count || max_count <= 0) return -1;
    *out_count = 0;

    const char *sql = (category && category[0] != '\0')
        ? "SELECT id, category, title, creator_author, body_text, metadata_json, source_type, source_message_id, recommender, book_public_domain, book_download_url, book_local_path, google_play_books_volume_id, google_play_books_status, created_at "
          "FROM knowledge_items WHERE category = ? ORDER BY id DESC LIMIT ?;"
        : "SELECT id, category, title, creator_author, body_text, metadata_json, source_type, source_message_id, recommender, book_public_domain, book_download_url, book_local_path, google_play_books_volume_id, google_play_books_status, created_at "
          "FROM knowledge_items ORDER BY id DESC LIMIT ?;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    if (category && category[0] != '\0') {
        sqlite3_bind_text(stmt, 1, category, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, max_count);
    } else {
        sqlite3_bind_int(stmt, 1, max_count);
    }

    int count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW && count < max_count) {
        extract_knowledge_row(stmt, &out_items[count]);
        count++;
    }
    sqlite3_finalize(stmt);
    *out_count = count;
    return 0;
}

int db_knowledge_update_book_status(Database *db, int64_t id, const char *status, const char *volume_id, const char *local_path) {
    if (!db || !db->handle || !status) return -1;
    const char *sql = "UPDATE knowledge_items SET google_play_books_status = ?, google_play_books_volume_id = COALESCE(?, google_play_books_volume_id), book_local_path = COALESCE(?, book_local_path) WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, status, -1, SQLITE_TRANSIENT);
    bind_text_or_null(stmt, 2, volume_id);
    bind_text_or_null(stmt, 3, local_path);
    sqlite3_bind_int64(stmt, 4, id);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

/* ========================================================================= */
/* Security Audit Log CRUD Implementation                                    */
/* ========================================================================= */

int db_audit_log(Database *db, const DbAuditEntry *entry) {
    if (!db || !db->handle || !entry) return -1;
    const char *sql = "INSERT INTO audit_log (timestamp, user_id, action, target_type, target_id, status, ip_address, details) "
                      "VALUES (?, ?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int64(stmt, 1, entry->timestamp);
    if (entry->user_id > 0) sqlite3_bind_int64(stmt, 2, entry->user_id); else sqlite3_bind_null(stmt, 2);
    sqlite3_bind_text(stmt, 3, entry->action, -1, SQLITE_TRANSIENT);
    bind_text_or_null(stmt, 4, entry->target_type);
    if (entry->target_id > 0) sqlite3_bind_int64(stmt, 5, entry->target_id); else sqlite3_bind_null(stmt, 5);
    sqlite3_bind_text(stmt, 6, entry->status[0] ? entry->status : "ALLOWED", -1, SQLITE_TRANSIENT);
    bind_text_or_null(stmt, 7, entry->ip_address);
    bind_text_or_null(stmt, 8, entry->details);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int db_audit_list_recent(Database *db, int limit, DbAuditEntry *out_entries, int *out_count) {
    if (!db || !db->handle || !out_entries || !out_count || limit <= 0) return -1;
    *out_count = 0;

    const char *sql = "SELECT id, timestamp, user_id, action, target_type, target_id, status, ip_address, details "
                      "FROM audit_log ORDER BY id DESC LIMIT ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->handle, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_int(stmt, 1, limit);

    int count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW && count < limit) {
        memset(&out_entries[count], 0, sizeof(out_entries[count]));
        out_entries[count].id = sqlite3_column_int64(stmt, 0);
        out_entries[count].timestamp = sqlite3_column_int64(stmt, 1);
        out_entries[count].user_id = sqlite3_column_int64(stmt, 2);
        safe_str_copy(out_entries[count].action, (const char *)sqlite3_column_text(stmt, 3), sizeof(out_entries[count].action));
        safe_str_copy(out_entries[count].target_type, (const char *)sqlite3_column_text(stmt, 4), sizeof(out_entries[count].target_type));
        out_entries[count].target_id = sqlite3_column_int64(stmt, 5);
        safe_str_copy(out_entries[count].status, (const char *)sqlite3_column_text(stmt, 6), sizeof(out_entries[count].status));
        safe_str_copy(out_entries[count].ip_address, (const char *)sqlite3_column_text(stmt, 7), sizeof(out_entries[count].ip_address));
        safe_str_copy(out_entries[count].details, (const char *)sqlite3_column_text(stmt, 8), sizeof(out_entries[count].details));
        count++;
    }
    sqlite3_finalize(stmt);
    *out_count = count;
    return 0;
}
