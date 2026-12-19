/**
 * @file db.h
 * @brief SQLite3 WAL Database Engine & Transactional Persistence Subsystem.
 *
 * Implements high-concurrency, crash-resilient SQLite3 database management
 * with WAL mode, foreign key enforcement, schema migrations, and transactional
 * CRUD operations for all system models.
 */

#ifndef DB_H
#define DB_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sqlite3.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Database Database;

/* ========================================================================= */
/* Entity Models                                                             */
/* ========================================================================= */

typedef struct {
    int64_t id;
    char    username[64];
    char    password_hash[128];
    char    salt[64];
    int     role; /* 1 = ROLE_OWNER, 2 = ROLE_FAMILY_MEMBER */
    char    display_name[128];
    int64_t created_at;
} DbUser;

typedef struct {
    char    token[128];
    int64_t user_id;
    int64_t created_at;
    int64_t expires_at;
    char    ip_address[64];
} DbSession;

typedef struct {
    int64_t id;
    char    name[64];
    char    type[32]; /* 'PUBLIC', 'PRIVATE', 'DM' */
    int64_t created_at;
} DbChannel;

typedef struct {
    int64_t id;
    int64_t channel_id;
    int64_t sender_id;
    int64_t recipient_id;
    char    content[4096];
    char    message_type[32]; /* 'TEXT', 'IMAGE', 'DRAFT_CARD', 'TASK_CARD' */
    char    metadata_json[2048];
    int64_t created_at;
} DbMessage;

typedef struct {
    int64_t id;
    char    draft_type[32];   /* 'POST', 'STORY' */
    char    state[32];        /* 'GENERATING', 'PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'PUBLISHING', 'PUBLISHED', 'CANCELLED', 'FAILED' */
    char    aspect_ratio[32]; /* '1:1', '4:5', '9:16' */
    char    caption[2048];
    char    hashtags[512];
    char    media_path[512];
    char    ig_media_id[128];
    char    ig_permalink[256];
    int64_t created_at;
    int64_t approved_at;
    int64_t approved_by_user_id;
    int64_t published_at;
    char    error_message[512];
    int64_t knowledge_item_id;
} DbDraft;

typedef struct {
    int64_t id;
    int     task_type; /* 1: POST_GEN, 2: STORY_GEN, 3: INGEST_BOOK, 4: PROCESS_DM, 5: SYNC */
    int     state;     /* 0: PENDING, 1: RUNNING, 2: COMPLETED, 3: FAILED, 4: CANCELLED */
    int64_t created_by;
    int64_t created_at;
    int64_t started_at;
    int64_t completed_at;
    char    payload_json[2048];
    char    result_json[2048];
    char    error_message[512];
} DbTask;

typedef struct {
    int64_t id;
    char    category[32]; /* 'MOVIE', 'RECIPE', 'QUOTE', 'BOOK' */
    char    title[256];
    char    creator_author[128];
    char    body_text[2048];
    char    metadata_json[2048];
    char    source_type[64]; /* 'INSTAGRAM_DM', 'CHAT_COMMAND', 'MANUAL' */
    char    source_message_id[128];
    char    recommender[128];
    int     book_public_domain;
    char    book_download_url[512];
    char    book_local_path[512];
    char    google_play_books_volume_id[128];
    char    google_play_books_status[64]; /* 'PENDING', 'DOWNLOADED', 'UPLOADED', 'FAILED' */
    int64_t created_at;
} DbKnowledgeItem;

typedef struct {
    int64_t id;
    int64_t timestamp;
    int64_t user_id;
    char    action[64];
    char    target_type[64];
    int64_t target_id;
    char    status[32]; /* 'ALLOWED', 'BLOCKED', 'ERROR' */
    char    ip_address[64];
    char    details[512];
} DbAuditEntry;

/* ========================================================================= */
/* Database Lifecycle & Transactions                                         */
/* ========================================================================= */

/**
 * @brief Open or create SQLite3 database with WAL mode and schema initialization.
 *
 * @param path File system path to SQLite3 DB or ":memory:".
 * @param out_db Output pointer to created Database handle.
 * @return 0 on success, negative error code on failure.
 */
int db_open(const char *path, Database **out_db);

/**
 * @brief Close database connection and release resources.
 *
 * @param db Database handle.
 */
void db_close(Database *db);

/**
 * @brief Begin a transaction (BEGIN IMMEDIATE).
 */
int db_begin(Database *db);

/**
 * @brief Commit an active transaction.
 */
int db_commit(Database *db);

/**
 * @brief Roll back an active transaction.
 */
int db_rollback(Database *db);

/**
 * @brief Return raw sqlite3 pointer.
 */
sqlite3 *db_get_handle(Database *db);

/* ========================================================================= */
/* Users & Sessions CRUD                                                     */
/* ========================================================================= */

int db_user_create(Database *db, const DbUser *user, int64_t *out_id);
int db_user_get_by_id(Database *db, int64_t id, DbUser *out_user);
int db_user_get_by_username(Database *db, const char *username, DbUser *out_user);
int db_user_count(Database *db, int64_t *out_count);

int db_session_create(Database *db, const DbSession *sess);
int db_session_get(Database *db, const char *token, DbSession *out_sess);
int db_session_delete(Database *db, const char *token);
int db_session_delete_expired(Database *db, int64_t current_time);

/* ========================================================================= */
/* Channels & Messages CRUD                                                  */
/* ========================================================================= */

int db_channel_create(Database *db, const char *name, const char *type, int64_t *out_id);
int db_channel_get_by_id(Database *db, int64_t id, DbChannel *out_chan);
int db_channel_get_by_name(Database *db, const char *name, DbChannel *out_chan);

int db_message_create(Database *db, const DbMessage *msg, int64_t *out_id);
int db_message_get_by_id(Database *db, int64_t id, DbMessage *out_msg);
int db_message_list_channel(Database *db, int64_t channel_id, int64_t before_id, int limit, DbMessage *out_msgs, int *out_count);

/* ========================================================================= */
/* Drafts & Approval Gate CRUD                                               */
/* ========================================================================= */

int db_draft_create(Database *db, const DbDraft *draft, int64_t *out_id);
int db_draft_get_by_id(Database *db, int64_t id, DbDraft *out_draft);
int db_draft_get_by_knowledge_item_id(Database *db, int64_t knowledge_item_id, DbDraft *out_draft);
int db_draft_update_state(Database *db, int64_t id, const char *new_state, int64_t approved_by, int64_t timestamp);
int db_draft_update_published(Database *db, int64_t id, const char *ig_media_id, const char *ig_permalink, int64_t timestamp);
int db_draft_list_by_state(Database *db, const char *state, DbDraft *out_drafts, int max_count, int *out_count);

/* ========================================================================= */
/* Tasks CRUD                                                                */
/* ========================================================================= */

int db_task_create(Database *db, const DbTask *task, int64_t *out_id);
int db_task_get_by_id(Database *db, int64_t id, DbTask *out_task);
int db_task_update_state(Database *db, int64_t id, int new_state, const char *result_json, const char *error_msg);
int db_task_list_by_state(Database *db, int state, DbTask *out_tasks, int max_count, int *out_count);

/* ========================================================================= */
/* Knowledge Items CRUD                                                      */
/* ========================================================================= */

int db_knowledge_create(Database *db, const DbKnowledgeItem *item, int64_t *out_id);
int db_knowledge_get_by_id(Database *db, int64_t id, DbKnowledgeItem *out_item);
int db_knowledge_list_by_category(Database *db, const char *category, DbKnowledgeItem *out_items, int max_count, int *out_count);
int db_knowledge_update_book_status(Database *db, int64_t id, const char *status, const char *volume_id, const char *local_path);

/* ========================================================================= */
/* Security Audit Log                                                        */
/* ========================================================================= */

int db_audit_log(Database *db, const DbAuditEntry *entry);
int db_audit_list_recent(Database *db, int limit, DbAuditEntry *out_entries, int *out_count);

#ifdef __cplusplus
}
#endif

#endif /* DB_H */
