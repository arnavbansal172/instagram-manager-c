/**
 * @file test_config_db.c
 * @brief Comprehensive Unit Test Suite for Configuration, SQLite3 WAL Database,
 *        Persistence, Systems Core, and Mock External API Subsystems.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "config.h"
#include "db.h"
#include "sys_core.h"
#include "sys_wal.h"
#include "mock_external_apis.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define TEST_PASS(name) printf("  [PASS] %s\n", (name))
#define TEST_FAIL(name, msg) do { \
    fprintf(stderr, "  [FAIL] %s: %s (line %d)\n", (name), (msg), __LINE__); \
    exit(1); \
} while (0)

#define ASSERT_TRUE(cond, msg) do { \
    if (!(cond)) TEST_FAIL("Assertion Failed", msg); \
} while (0)

/* ========================================================================= */
/* 1. Configuration Unit Tests                                               */
/* ========================================================================= */

static void test_config_defaults(void) {
    AppConfig cfg;
    config_set_defaults(&cfg);

    ASSERT_TRUE(strcmp(cfg.instagram_api_version, "v21.0") == 0, "Default IG API version must be v21.0");
    ASSERT_TRUE(strcmp(cfg.chat_server_host, "0.0.0.0") == 0, "Default chat server host must be 0.0.0.0");
    ASSERT_TRUE(cfg.chat_server_port == 8080, "Default chat server port must be 8080");
    ASSERT_TRUE(cfg.ai_mock_mode == 1, "Default AI mock mode must be enabled (1)");
    ASSERT_TRUE(cfg.mock_external_apis == 1, "Default mock external APIs must be enabled (1)");
    ASSERT_TRUE(strcmp(cfg.database_path, "data/instagram_manager.db") == 0, "Default DB path mismatch");

    TEST_PASS("Configuration Defaults");
}

static void test_config_env_file_parser(void) {
    const char *test_env_path = "/tmp/test_instagram_manager.env";
    const char *content =
        "# Temporary test env file\n"
        "INSTAGRAM_APP_ID=987654321098765\n"
        "INSTAGRAM_APP_SECRET=\"secret_token_with_quotes\"\n"
        "CHAT_SERVER_PORT=9090  \n"
        "AI_MOCK_MODE=0\n"
        "CHAT_OWNER_USERNAME='custom_owner'\n"
        "DATABASE_PATH=/tmp/custom_test.db\n";

    FILE *fp = fopen(test_env_path, "w");
    ASSERT_TRUE(fp != NULL, "Failed to create temp test .env");
    fputs(content, fp);
    fclose(fp);

    AppConfig cfg;
    config_set_defaults(&cfg);
    int rc = config_load_file(&cfg, test_env_path);
    ASSERT_TRUE(rc == 0, "config_load_file failed");

    ASSERT_TRUE(strcmp(cfg.instagram_app_id, "987654321098765") == 0, "App ID parsed incorrectly");
    ASSERT_TRUE(strcmp(cfg.instagram_app_secret, "secret_token_with_quotes") == 0, "App secret quotes not trimmed");
    ASSERT_TRUE(cfg.chat_server_port == 9090, "Port parsed incorrectly");
    ASSERT_TRUE(cfg.ai_mock_mode == 0, "AI mock mode parsed incorrectly");
    ASSERT_TRUE(strcmp(cfg.chat_owner_username, "custom_owner") == 0, "Username single quotes not trimmed");
    ASSERT_TRUE(strcmp(cfg.database_path, "/tmp/custom_test.db") == 0, "Database path parsed incorrectly");

    unlink(test_env_path);
    TEST_PASS("Configuration .env File Parser & Quote Trimming");
}

static void test_config_env_var_override(void) {
    setenv("CHAT_SERVER_PORT", "9999", 1);
    setenv("INSTAGRAM_BUSINESS_ACCOUNT_ID", "17841499999999999", 1);

    AppConfig cfg;
    config_set_defaults(&cfg);
    config_load_env_vars(&cfg);

    ASSERT_TRUE(cfg.chat_server_port == 9999, "Environment variable CHAT_SERVER_PORT override failed");
    ASSERT_TRUE(strcmp(cfg.instagram_business_account_id, "17841499999999999") == 0, "IG business account ID override failed");

    unsetenv("CHAT_SERVER_PORT");
    unsetenv("INSTAGRAM_BUSINESS_ACCOUNT_ID");
    TEST_PASS("Configuration Environment Variable Overrides");
}

/* ========================================================================= */
/* 2. SQLite3 WAL Database & Schema Unit Tests                               */
/* ========================================================================= */

static void test_database_open_and_wal(void) {
    const char *test_db_path = "/tmp/test_instagram_wal.db";
    unlink(test_db_path);

    Database *db = NULL;
    int rc = db_open(test_db_path, &db);
    ASSERT_TRUE(rc == 0, "db_open failed on file path");
    ASSERT_TRUE(db != NULL, "db handle is NULL");

    /* Verify WAL mode */
    sqlite3_stmt *stmt = NULL;
    rc = sqlite3_prepare_v2(db_get_handle(db), "PRAGMA journal_mode;", -1, &stmt, NULL);
    ASSERT_TRUE(rc == SQLITE_OK, "PRAGMA journal_mode query failed");
    rc = sqlite3_step(stmt);
    ASSERT_TRUE(rc == SQLITE_ROW, "PRAGMA journal_mode step failed");
    const char *mode = (const char *)sqlite3_column_text(stmt, 0);
    ASSERT_TRUE(strcasecmp(mode, "wal") == 0, "Journal mode must be WAL");
    sqlite3_finalize(stmt);

    /* Verify foreign keys are enabled */
    rc = sqlite3_prepare_v2(db_get_handle(db), "PRAGMA foreign_keys;", -1, &stmt, NULL);
    ASSERT_TRUE(rc == SQLITE_OK, "PRAGMA foreign_keys query failed");
    rc = sqlite3_step(stmt);
    ASSERT_TRUE(rc == SQLITE_ROW, "PRAGMA foreign_keys step failed");
    int fk = sqlite3_column_int(stmt, 0);
    ASSERT_TRUE(fk == 1, "Foreign keys must be enabled (1)");
    sqlite3_finalize(stmt);

    db_close(db);
    unlink(test_db_path);

    char wal_path[512];
    snprintf(wal_path, sizeof(wal_path), "%s-wal", test_db_path);
    unlink(wal_path);
    char shm_path[512];
    snprintf(shm_path, sizeof(shm_path), "%s-shm", test_db_path);
    unlink(shm_path);

    TEST_PASS("Database Open & SQLite3 WAL Mode Enforcement");
}

/* ========================================================================= */
/* 3. Transactional CRUD Tests                                               */
/* ========================================================================= */

static void test_database_crud(void) {
    Database *db = NULL;
    int rc = db_open(":memory:", &db);
    ASSERT_TRUE(rc == 0 && db != NULL, "db_open failed for in-memory DB");

    /* 3.1 Users */
    DbUser owner = {
        .username = "alice_owner",
        .password_hash = "hash_owner_12345",
        .salt = "salt1",
        .role = 1, /* ROLE_OWNER */
        .display_name = "Alice Owner",
        .created_at = 1700000000
    };
    int64_t owner_id = 0;
    rc = db_user_create(db, &owner, &owner_id);
    ASSERT_TRUE(rc == 0 && owner_id > 0, "db_user_create failed for owner");

    DbUser member = {
        .username = "bob_family",
        .password_hash = "hash_bob_67890",
        .salt = "salt2",
        .role = 2, /* ROLE_FAMILY_MEMBER */
        .display_name = "Bob Member",
        .created_at = 1700000001
    };
    int64_t member_id = 0;
    rc = db_user_create(db, &member, &member_id);
    ASSERT_TRUE(rc == 0 && member_id > 0, "db_user_create failed for member");

    int64_t user_count = 0;
    rc = db_user_count(db, &user_count);
    ASSERT_TRUE(rc == 0 && user_count == 2, "db_user_count should be 2");

    DbUser fetched_user;
    rc = db_user_get_by_username(db, "alice_owner", &fetched_user);
    ASSERT_TRUE(rc == 0 && fetched_user.id == owner_id, "db_user_get_by_username failed");
    ASSERT_TRUE(fetched_user.role == 1, "Role mismatch for owner");

    /* 3.2 Sessions */
    DbSession sess = {
        .token = "tok_session_alice_9876543210",
        .user_id = owner_id,
        .created_at = 1700000000,
        .expires_at = 1700086400,
        .ip_address = "127.0.0.1"
    };
    rc = db_session_create(db, &sess);
    ASSERT_TRUE(rc == 0, "db_session_create failed");

    DbSession fetched_sess;
    rc = db_session_get(db, "tok_session_alice_9876543210", &fetched_sess);
    ASSERT_TRUE(rc == 0 && fetched_sess.user_id == owner_id, "db_session_get failed");

    rc = db_session_delete_expired(db, 1700086401);
    ASSERT_TRUE(rc == 0, "db_session_delete_expired failed");
    rc = db_session_get(db, "tok_session_alice_9876543210", &fetched_sess);
    ASSERT_TRUE(rc != 0, "Expired session should have been deleted");

    /* 3.3 Channels & Messages */
    int64_t chan_id = 0;
    rc = db_channel_create(db, "family", "PUBLIC", &chan_id);
    ASSERT_TRUE(rc == 0 && chan_id > 0, "db_channel_create failed");

    DbChannel chan;
    rc = db_channel_get_by_name(db, "family", &chan);
    ASSERT_TRUE(rc == 0 && chan.id == chan_id, "db_channel_get_by_name failed");

    DbMessage msg1 = {
        .channel_id = chan_id,
        .sender_id = owner_id,
        .recipient_id = 0,
        .content = "Welcome to the family chat!",
        .message_type = "TEXT",
        .metadata_json = "",
        .created_at = 1700000010
    };
    int64_t msg1_id = 0;
    rc = db_message_create(db, &msg1, &msg1_id);
    ASSERT_TRUE(rc == 0 && msg1_id > 0, "db_message_create failed");

    DbMessage msg2 = {
        .channel_id = chan_id,
        .sender_id = member_id,
        .recipient_id = 0,
        .content = "Thanks Alice! Looking forward to our book recommendations.",
        .message_type = "TEXT",
        .metadata_json = "",
        .created_at = 1700000020
    };
    int64_t msg2_id = 0;
    rc = db_message_create(db, &msg2, &msg2_id);
    ASSERT_TRUE(rc == 0 && msg2_id > 0, "db_message_create msg2 failed");

    DbMessage msgs[10];
    int fetched_count = 0;
    rc = db_message_list_channel(db, chan_id, 0, 10, msgs, &fetched_count);
    ASSERT_TRUE(rc == 0 && fetched_count == 2, "db_message_list_channel should return 2 messages");
    ASSERT_TRUE(msgs[0].id == msg2_id, "Messages should be ordered descending (newest first)");

    /* 3.4 Drafts & Approval State Machine */
    DbDraft draft = {
        .draft_type = "POST",
        .state = "PENDING_APPROVAL",
        .aspect_ratio = "1:1",
        .caption = "Exploring gothic literature with Frankenstein. #books #family",
        .hashtags = "#books #family #classics",
        .media_path = "data/media/draft_1.jpg",
        .ig_media_id = "",
        .ig_permalink = "",
        .created_at = 1700000050,
        .approved_at = 0,
        .approved_by_user_id = 0,
        .published_at = 0,
        .error_message = ""
    };
    int64_t draft_id = 0;
    rc = db_draft_create(db, &draft, &draft_id);
    ASSERT_TRUE(rc == 0 && draft_id > 0, "db_draft_create failed");

    DbDraft fetched_draft;
    rc = db_draft_get_by_id(db, draft_id, &fetched_draft);
    ASSERT_TRUE(rc == 0 && strcmp(fetched_draft.state, "PENDING_APPROVAL") == 0, "Draft initial state should be PENDING_APPROVAL");

    /* Transition state to APPROVED */
    rc = db_draft_update_state(db, draft_id, "APPROVED", owner_id, 1700000080);
    ASSERT_TRUE(rc == 0, "db_draft_update_state to APPROVED failed");

    rc = db_draft_get_by_id(db, draft_id, &fetched_draft);
    ASSERT_TRUE(strcmp(fetched_draft.state, "APPROVED") == 0, "Draft state should now be APPROVED");
    ASSERT_TRUE(fetched_draft.approved_by_user_id == owner_id, "Approver ID mismatch");

    /* Transition to PUBLISHED */
    rc = db_draft_update_published(db, draft_id, "17841500000000001", "https://instagram.com/p/mock123", 1700000100);
    ASSERT_TRUE(rc == 0, "db_draft_update_published failed");

    rc = db_draft_get_by_id(db, draft_id, &fetched_draft);
    ASSERT_TRUE(strcmp(fetched_draft.state, "PUBLISHED") == 0, "Draft state should now be PUBLISHED");
    ASSERT_TRUE(strcmp(fetched_draft.ig_media_id, "17841500000000001") == 0, "IG media ID mismatch");

    /* 3.5 Tasks */
    DbTask task = {
        .task_type = 1, /* TASK_TYPE_GENERATE_POST */
        .state = 0,     /* PENDING */
        .created_by = owner_id,
        .created_at = 1700000110,
        .started_at = 0,
        .completed_at = 0,
        .payload_json = "{\"topic\":\"vintage books\"}",
        .result_json = "",
        .error_message = ""
    };
    int64_t task_id = 0;
    rc = db_task_create(db, &task, &task_id);
    ASSERT_TRUE(rc == 0 && task_id > 0, "db_task_create failed");

    rc = db_task_update_state(db, task_id, 2 /* COMPLETED */, "{\"draft_id\":1}", "");
    ASSERT_TRUE(rc == 0, "db_task_update_state failed");

    DbTask fetched_task;
    rc = db_task_get_by_id(db, task_id, &fetched_task);
    ASSERT_TRUE(rc == 0 && fetched_task.state == 2, "Task state should be COMPLETED");

    /* 3.6 Knowledge Items */
    DbKnowledgeItem kitem = {
        .category = "BOOK",
        .title = "Frankenstein",
        .creator_author = "Mary Shelley",
        .body_text = "Brilliant gothic masterpiece exploring humanity.",
        .metadata_json = "{\"year\":1818}",
        .source_type = "INSTAGRAM_DM",
        .source_message_id = "mid_12345",
        .recommender = "IG_User_987",
        .book_public_domain = 1,
        .book_download_url = "http://127.0.0.1:18080/ebooks/84.epub",
        .book_local_path = "data/books/frankenstein.epub",
        .google_play_books_volume_id = "",
        .google_play_books_status = "PENDING",
        .created_at = 1700000120
    };
    int64_t kitem_id = 0;
    rc = db_knowledge_create(db, &kitem, &kitem_id);
    ASSERT_TRUE(rc == 0 && kitem_id > 0, "db_knowledge_create failed");

    rc = db_knowledge_update_book_status(db, kitem_id, "UPLOADED", "mock_vol_12345", "data/books/frankenstein.epub");
    ASSERT_TRUE(rc == 0, "db_knowledge_update_book_status failed");

    DbKnowledgeItem fetched_kitem;
    rc = db_knowledge_get_by_id(db, kitem_id, &fetched_kitem);
    ASSERT_TRUE(rc == 0 && strcmp(fetched_kitem.google_play_books_status, "UPLOADED") == 0, "Knowledge status mismatch");
    ASSERT_TRUE(strcmp(fetched_kitem.google_play_books_volume_id, "mock_vol_12345") == 0, "Volume ID mismatch");

    /* 3.7 Security Audit Log */
    DbAuditEntry audit = {
        .timestamp = 1700000150,
        .user_id = member_id,
        .action = "RBAC_VIOLATION",
        .target_type = "DRAFT",
        .target_id = draft_id,
        .status = "BLOCKED",
        .ip_address = "192.168.1.50",
        .details = "Non-owner user attempted /approve on draft"
    };
    rc = db_audit_log(db, &audit);
    ASSERT_TRUE(rc == 0, "db_audit_log failed");

    DbAuditEntry audit_entries[5];
    int audit_count = 0;
    rc = db_audit_list_recent(db, 5, audit_entries, &audit_count);
    ASSERT_TRUE(rc == 0 && audit_count == 1, "db_audit_list_recent should return 1 entry");
    ASSERT_TRUE(strcmp(audit_entries[0].status, "BLOCKED") == 0, "Audit status mismatch");

    db_close(db);
    TEST_PASS("Database CRUD Operations (Users, Sessions, Channels, Drafts, Tasks, Knowledge, Audit)");
}

/* ========================================================================= */
/* 4. Database Transaction Atomicity & Rollback Unit Tests                   */
/* ========================================================================= */

static void test_database_transactions(void) {
    Database *db = NULL;
    int rc = db_open(":memory:", &db);
    ASSERT_TRUE(rc == 0 && db != NULL, "db_open failed");

    /* Begin transaction and roll back */
    rc = db_begin(db);
    ASSERT_TRUE(rc == 0, "db_begin failed");

    DbUser user = {
        .username = "temp_user",
        .password_hash = "hash",
        .salt = "salt",
        .role = 2,
        .display_name = "Temp User",
        .created_at = 1700000000
    };
    int64_t uid = 0;
    rc = db_user_create(db, &user, &uid);
    ASSERT_TRUE(rc == 0 && uid > 0, "db_user_create failed inside transaction");

    rc = db_rollback(db);
    ASSERT_TRUE(rc == 0, "db_rollback failed");

    DbUser fetched;
    rc = db_user_get_by_id(db, uid, &fetched);
    ASSERT_TRUE(rc != 0, "Rolled-back user should not exist in database");

    /* Begin transaction and commit */
    rc = db_begin(db);
    ASSERT_TRUE(rc == 0, "db_begin failed");

    rc = db_user_create(db, &user, &uid);
    ASSERT_TRUE(rc == 0 && uid > 0, "db_user_create failed inside second transaction");

    rc = db_commit(db);
    ASSERT_TRUE(rc == 0, "db_commit failed");

    rc = db_user_get_by_id(db, uid, &fetched);
    ASSERT_TRUE(rc == 0 && fetched.id == uid, "Committed user must exist in database");

    db_close(db);
    TEST_PASS("Database Transaction Atomicity (Commit & Rollback)");
}

/* ========================================================================= */
/* 5. Systems Core, Arena Allocator & Atomic Write-Rename Unit Tests        */
/* ========================================================================= */

static void test_sys_core_and_persistence(void) {
    /* 5.1 Arena Allocator */
    uint8_t buffer[4096];
    Arena arena;
    arena_init(&arena, buffer, sizeof(buffer));

    void *p1 = arena_alloc(&arena, 128, ARENA_SIMD_ALIGNMENT);
    ASSERT_TRUE(p1 != NULL, "arena_alloc 128 bytes failed");
    ASSERT_TRUE(((uintptr_t)p1 % ARENA_SIMD_ALIGNMENT) == 0, "SIMD 64-byte alignment violated");

    ArenaTemp temp = arena_temp_begin(&arena);
    void *p2 = arena_alloc(&arena, 256, 8);
    ASSERT_TRUE(p2 != NULL, "arena_alloc inside temp scope failed");
    arena_temp_end(temp);

    void *p3 = arena_alloc(&arena, 64, 8);
    ASSERT_TRUE(p3 == p2, "Arena offset not rolled back cleanly after arena_temp_end");

    /* 5.2 ByteSlice */
    ByteSlice s1 = byte_slice_from_cstr("Hello, Pure C Hardened Systems!");
    ASSERT_TRUE(!byte_slice_is_empty(s1), "ByteSlice should not be empty");
    ASSERT_TRUE(byte_slice_starts_with(s1, byte_slice_from_cstr("Hello")), "starts_with failed");
    ASSERT_TRUE(byte_slice_ends_with(s1, byte_slice_from_cstr("Systems!")), "ends_with failed");

    ByteSlice sub;
    int rc = byte_slice_sub(s1, 7, 6, &sub);
    ASSERT_TRUE(rc == SYS_OK, "byte_slice_sub failed");
    ASSERT_TRUE(byte_slice_equals(sub, byte_slice_from_cstr("Pure C")), "Subslice content mismatch");
    ASSERT_TRUE(byte_slice_equals_constant_time(sub, byte_slice_from_cstr("Pure C")), "Constant-time equality failed");

    /* 5.3 Atomic Write-Rename Persistence */
    const char *test_file = "/tmp/test_atomic_persistence.dat";
    unlink(test_file);

    const char *payload = "Crucial system state: power drop test verified.";
    size_t payload_len = strlen(payload);

    rc = atomic_write_file(test_file, payload, payload_len);
    ASSERT_TRUE(rc == 0, "atomic_write_file failed");

    FILE *fp = fopen(test_file, "rb");
    ASSERT_TRUE(fp != NULL, "Failed to open persisted atomic file");
    char readback[128] = {0};
    size_t read_bytes = fread(readback, 1, sizeof(readback) - 1, fp);
    fclose(fp);
    unlink(test_file);

    ASSERT_TRUE(read_bytes == payload_len, "Readback size mismatch");
    ASSERT_TRUE(strcmp(readback, payload) == 0, "Persisted content corrupted");

    TEST_PASS("Systems Core (Arena Allocator, ByteSlice, Atomic Persistence)");
}

/* ========================================================================= */
/* 6. Mock External API Server Integration Unit Tests                       */
/* ========================================================================= */

/* ========================================================================= */
/* 5. Checksummed Write-Ahead Logging (WAL) Engine Tests                     */
/* ========================================================================= */

typedef struct {
    uint64_t count;
    uint64_t last_lsn;
    uint32_t total_payload_bytes;
} WalTestRecoveryCtx;

static int wal_test_recovery_callback(void *user_data, const WalRecordHeader *hdr, const void *payload) {
    WalTestRecoveryCtx *ctx = (WalTestRecoveryCtx *)user_data;
    if (!hdr || !ctx) return -1;
    ctx->count++;
    ctx->last_lsn = hdr->lsn;
    ctx->total_payload_bytes += hdr->payload_len;
    (void)payload;
    return 0;
}

static void test_sys_wal_lifecycle_and_recovery(void) {
    const char *wal_path = "/tmp/test_sys_wal_lifecycle.wal";
    unlink(wal_path);

    /* 1. Create WAL */
    WalConfig cfg = {
        .flags = WAL_FLAG_NONE,
        .auto_sync = true
    };
    Wal *wal = NULL;
    int rc = wal_create(wal_path, &cfg, &wal);
    ASSERT_TRUE(rc == WAL_OK && wal != NULL, "wal_create failed");
    ASSERT_TRUE(wal_get_last_lsn(wal) == 0, "Initial WAL LSN must be 0");
    ASSERT_TRUE(wal_get_checkpoint_lsn(wal) == 0, "Initial checkpoint LSN must be 0");

    /* 2. Append records with CRC-32 and Fletcher-32 */
    uint64_t lsn1 = 0;
    const char *payload1 = "TRANSACTION_PAYLOAD_CRC32_DATA_1";
    rc = wal_append(wal, WAL_REC_DATA, WAL_FLAG_NONE, payload1, (uint32_t)strlen(payload1), &lsn1);
    ASSERT_TRUE(rc == WAL_OK && lsn1 == 1, "wal_append CRC32 record failed");
    ASSERT_TRUE(wal_get_last_lsn(wal) == 1, "WAL current LSN should be 1");

    uint64_t lsn2 = 0;
    const char *payload2 = "TRANSACTION_PAYLOAD_FLETCHER_DATA_2";
    rc = wal_append(wal, WAL_REC_DATA, WAL_FLAG_FLETCHER, payload2, (uint32_t)strlen(payload2), &lsn2);
    ASSERT_TRUE(rc == WAL_OK && lsn2 == 2, "wal_append Fletcher32 record failed");

    uint64_t lsn3 = 0;
    rc = wal_append(wal, WAL_REC_TXN_COMMIT, WAL_FLAG_SYNC, NULL, 0, &lsn3);
    ASSERT_TRUE(rc == WAL_OK && lsn3 == 3, "wal_append commit marker failed");
    ASSERT_TRUE(wal_get_last_lsn(wal) == 3, "WAL current LSN should be 3");

    rc = wal_flush(wal);
    ASSERT_TRUE(rc == WAL_OK, "wal_flush failed");
    rc = wal_close(wal);
    ASSERT_TRUE(rc == WAL_OK, "wal_close failed");

    /* 3. Re-open WAL and append checkpoint */
    rc = wal_open(wal_path, &cfg, &wal);
    ASSERT_TRUE(rc == WAL_OK && wal != NULL, "wal_open failed");
    ASSERT_TRUE(wal_get_last_lsn(wal) == 3, "Re-opened WAL should retain LSN 3");

    uint64_t lsn4 = 0;
    const char *payload4 = "PRE_CHECKPOINT_DATA";
    rc = wal_append(wal, WAL_REC_DATA, WAL_FLAG_NONE, payload4, (uint32_t)strlen(payload4), &lsn4);
    ASSERT_TRUE(rc == WAL_OK && lsn4 == 4, "wal_append record 4 failed");

    /* Checkpoint and truncate at LSN 4 */
    rc = wal_checkpoint_truncate(wal, 4);
    ASSERT_TRUE(rc == WAL_OK, "wal_checkpoint_truncate failed");
    ASSERT_TRUE(wal_get_checkpoint_lsn(wal) == 4, "Checkpoint LSN should now be 4");
    ASSERT_TRUE(wal_get_last_lsn(wal) == 4, "Current LSN after checkpoint should be 4");

    rc = wal_close(wal);
    ASSERT_TRUE(rc == WAL_OK, "wal_close after checkpoint failed");

    /* 4. Recover truncated WAL (should have 0 replay records, last_valid_lsn = 4) */
    WalTestRecoveryCtx rec_ctx = {0};
    WalRecoveryStats stats = {0};
    rc = wal_recover(wal_path, wal_test_recovery_callback, &rec_ctx, &stats);
    ASSERT_TRUE(rc == WAL_OK, "wal_recover on truncated WAL failed");
    ASSERT_TRUE(stats.recovered_cleanly == true, "Recovery should report cleanly recovered");
    ASSERT_TRUE(stats.valid_records_count == 0, "No records expected after checkpoint truncation");
    ASSERT_TRUE(stats.last_valid_lsn == 4, "Last valid LSN should be checkpoint LSN 4");
    ASSERT_TRUE(stats.torn_records_count == 0, "Zero torn records expected on clean WAL");

    /* 5. Append new records and simulate a torn write */
    rc = wal_open(wal_path, &cfg, &wal);
    ASSERT_TRUE(rc == WAL_OK && wal != NULL, "wal_open after checkpoint recovery failed");

    uint64_t lsn5 = 0, lsn6 = 0;
    const char *payload5 = "POST_CHECKPOINT_ITEM_1";
    const char *payload6 = "POST_CHECKPOINT_ITEM_2";
    rc = wal_append(wal, WAL_REC_DATA, WAL_FLAG_NONE, payload5, (uint32_t)strlen(payload5), &lsn5);
    ASSERT_TRUE(rc == WAL_OK && lsn5 == 5, "wal_append record 5 failed");
    rc = wal_append(wal, WAL_REC_DATA, WAL_FLAG_NONE, payload6, (uint32_t)strlen(payload6), &lsn6);
    ASSERT_TRUE(rc == WAL_OK && lsn6 == 6, "wal_append record 6 failed");
    rc = wal_close(wal);
    ASSERT_TRUE(rc == WAL_OK, "wal_close before torn write failed");

    /* Simulate torn write: append 19 garbage bytes to the end of the file */
    int raw_fd = open(wal_path, O_WRONLY | O_APPEND);
    ASSERT_TRUE(raw_fd >= 0, "Failed to open WAL for torn simulation");
    const char *torn_bytes = "TORN_CORRUPT_BYTE_1";
    ssize_t written = write(raw_fd, torn_bytes, 19);
    ASSERT_TRUE(written == 19, "Failed to write torn bytes");
    close(raw_fd);

    /* 6. Execute crash recovery with torn record excision */
    memset(&rec_ctx, 0, sizeof(rec_ctx));
    memset(&stats, 0, sizeof(stats));
    rc = wal_recover(wal_path, wal_test_recovery_callback, &rec_ctx, &stats);
    ASSERT_TRUE(rc == WAL_OK, "wal_recover with torn write failed");
    ASSERT_TRUE(stats.recovered_cleanly == true, "Crash recovery must succeed");
    ASSERT_TRUE(stats.valid_records_count == 2, "Should have recovered exactly 2 records");
    ASSERT_TRUE(stats.last_valid_lsn == 6, "Last valid LSN should be 6");
    ASSERT_TRUE(stats.torn_records_count == 1, "Exactly 1 torn record must be detected");
    ASSERT_TRUE(stats.truncated_bytes == 19, "Exactly 19 torn bytes must be excised");
    ASSERT_TRUE(rec_ctx.count == 2, "Callback invoked for 2 valid records");

    /* 7. Verify WAL continues operating seamlessly post-recovery */
    rc = wal_open(wal_path, &cfg, &wal);
    ASSERT_TRUE(rc == WAL_OK && wal != NULL, "wal_open after torn recovery failed");
    ASSERT_TRUE(wal_get_last_lsn(wal) == 6, "LSN after torn recovery must be 6");

    uint64_t lsn7 = 0;
    const char *payload7 = "SEAMLESS_CONTINUATION_RECORD";
    rc = wal_append(wal, WAL_REC_DATA, WAL_FLAG_NONE, payload7, (uint32_t)strlen(payload7), &lsn7);
    ASSERT_TRUE(rc == WAL_OK && lsn7 == 7, "wal_append after recovery failed");
    ASSERT_TRUE(wal_get_last_lsn(wal) == 7, "LSN should advance to 7");
    rc = wal_close(wal);
    ASSERT_TRUE(rc == WAL_OK, "final wal_close failed");

    unlink(wal_path);
    TEST_PASS("Write-Ahead Logging Engine (WAL Lifecycle, Checkpoints & Crash Recovery)");
}

static void test_mock_external_apis(void) {
    MockServer *server = NULL;
    int rc = mock_server_start(0 /* Ephemeral port */, &server);
    ASSERT_TRUE(rc == 0 && server != NULL, "mock_server_start failed");

    int port = mock_server_get_port(server);
    ASSERT_TRUE(port > 0, "Invalid mock server port");

    /* Connect to mock server via TCP socket and issue GET /health */
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_TRUE(sock >= 0, "Socket creation failed");

    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    saddr.sin_port = htons((uint16_t)port);

    rc = connect(sock, (struct sockaddr *)&saddr, sizeof(saddr));
    ASSERT_TRUE(rc == 0, "Failed to connect to mock server");

    const char *req = "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    ssize_t sent = write(sock, req, strlen(req));
    ASSERT_TRUE(sent == (ssize_t)strlen(req), "Failed to send HTTP request to mock server");

    char resp[2048] = {0};
    size_t total_recvd = 0;
    while (total_recvd < sizeof(resp) - 1) {
        ssize_t n = read(sock, resp + total_recvd, sizeof(resp) - 1 - total_recvd);
        if (n <= 0) break;
        total_recvd += (size_t)n;
    }
    resp[total_recvd] = '\0';
    close(sock);

    ASSERT_TRUE(total_recvd > 0, "No response received from mock server");
    ASSERT_TRUE(strstr(resp, "200 OK") != NULL, "Mock server did not return 200 OK");
    ASSERT_TRUE(strstr(resp, "mock_external_apis") != NULL, "Mock server response payload mismatch");

    /* Connect again and verify EPUB download endpoint returns PK\x03\x04 header */
    sock = socket(AF_INET, SOCK_STREAM, 0);
    rc = connect(sock, (struct sockaddr *)&saddr, sizeof(saddr));
    ASSERT_TRUE(rc == 0, "Failed to connect for EPUB test");

    const char *epub_req = "GET /ebooks/84.epub HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    sent = write(sock, epub_req, strlen(epub_req));
    ASSERT_TRUE(sent == (ssize_t)strlen(epub_req), "Failed to write EPUB request to socket");

    char epub_buf[4096] = {0};
    size_t epub_recvd = 0;
    while (epub_recvd < sizeof(epub_buf) - 1) {
        ssize_t n = read(sock, epub_buf + epub_recvd, sizeof(epub_buf) - 1 - epub_recvd);
        if (n <= 0) break;
        epub_recvd += (size_t)n;
    }
    epub_buf[epub_recvd] = '\0';
    close(sock);

    ASSERT_TRUE(epub_recvd > 0, "No EPUB response received");
    ASSERT_TRUE(strstr(epub_buf, "Content-Type: application/epub+zip") != NULL, "MIME type is not epub");
    const char *body = strstr(epub_buf, "\r\n\r\n");
    ASSERT_TRUE(body != NULL, "No HTTP header delimiter");
    body += 4;
    const uint8_t *ubody = (const uint8_t *)body;
    ASSERT_TRUE(ubody[0] == 0x50 && ubody[1] == 0x4B && ubody[2] == 0x03 && ubody[3] == 0x04, "Invalid EPUB magic bytes (PK\\x03\\x04)");

    /* Deep ZIP archive structure verification */
    uint16_t comp_method = (uint16_t)(ubody[8] | (ubody[9] << 8));
    ASSERT_TRUE(comp_method == 0, "Mimetype must be uncompressed (compression method 0)");
    uint32_t local_crc = (uint32_t)(ubody[14] | (ubody[15] << 8) | (ubody[16] << 16) | (ubody[17] << 24));
    uint32_t expected_crc = wal_crc32(ubody + 38, 20);
    ASSERT_TRUE(expected_crc == 0x2CAB616FU, "Calculated CRC-32 mismatch for application/epub+zip");
    ASSERT_TRUE(local_crc == expected_crc, "Local header CRC-32 mismatch");
    ASSERT_TRUE(memcmp(ubody + 30, "mimetype", 8) == 0, "Missing mimetype filename");
    ASSERT_TRUE(memcmp(ubody + 38, "application/epub+zip", 20) == 0, "Mimetype payload corrupt");

    /* Central Directory: offset 58 (0x3A) */
    const uint8_t *cd = ubody + 58;
    ASSERT_TRUE(cd[0] == 0x50 && cd[1] == 0x4B && cd[2] == 0x01 && cd[3] == 0x02, "Invalid Central Directory signature");
    uint32_t cd_crc = (uint32_t)(cd[16] | (cd[17] << 8) | (cd[18] << 16) | (cd[19] << 24));
    ASSERT_TRUE(cd_crc == expected_crc, "Central directory CRC-32 mismatch");

    /* End of Central Directory: offset 112 (0x70) */
    const uint8_t *eocd = ubody + 112;
    ASSERT_TRUE(eocd[0] == 0x50 && eocd[1] == 0x4B && eocd[2] == 0x05 && eocd[3] == 0x06, "Invalid EOCD signature");
    uint32_t cd_offset = (uint32_t)(eocd[16] | (eocd[17] << 8) | (eocd[18] << 16) | (eocd[19] << 24));
    ASSERT_TRUE(cd_offset == 58, "EOCD central directory offset must be 58 (0x3A)");

    mock_server_stop(server);
    TEST_PASS("Mock External API Server (Socket Ingress, Health & Synthetic EPUB)");
}

/* ========================================================================= */
/* Main Runner                                                               */
/* ========================================================================= */

int main(void) {
    printf("\n============================================================\n");
    printf(" Running Milestone M1 Foundations & Storage Test Suite\n");
    printf("============================================================\n");

    test_config_defaults();
    test_config_env_file_parser();
    test_config_env_var_override();
    test_database_open_and_wal();
    test_database_crud();
    test_database_transactions();
    test_sys_core_and_persistence();
    test_sys_wal_lifecycle_and_recovery();
    test_mock_external_apis();

    printf("\n============================================================\n");
    printf(" [SUCCESS] All Milestone M1 Unit Tests Passed (100%% Green)\n");
    printf("============================================================\n\n");
    return 0;
}
