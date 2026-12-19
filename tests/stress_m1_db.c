/**
 * @file stress_m1_db.c
 * @brief Empirical Stress Harness for Milestone M1 SQLite3 WAL Database Engine.
 *
 * Stress Vectors:
 * 1. Rapid-fire insertion of 10,000 knowledge items across all 4 categories (books, movies, recipes, quotes).
 * 2. High-concurrency multi-threaded read/write transactions under WAL mode (4 readers, 2 writers).
 * 3. Multi-table transaction rollback atomicity & zero orphaned rows verification.
 * 4. Schema constraint stress (duplicate usernames, foreign key enforcement, cascading deletes, string boundaries).
 * 5. NULL pointer defensiveness and boundary condition torture.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "db.h"
#include "sys_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
#include <unistd.h>
#include <pthread.h>
#include <time.h>
#include <sqlite3.h>

#define COLOR_RESET  "\033[0m"
#define COLOR_GREEN  "\033[32m"
#define COLOR_RED    "\033[31m"
#define COLOR_YELLOW "\033[33m"
#define COLOR_CYAN   "\033[36m"
#define COLOR_BOLD   "\033[1m"

#define TEST_PASS(name) printf("  " COLOR_GREEN "[PASS]" COLOR_RESET " %s\n", (name))
#define TEST_FAIL(name, msg) do { \
    fprintf(stderr, "  " COLOR_RED "[FAIL]" COLOR_RESET " %s: %s (line %d)\n", (name), (msg), __LINE__); \
    exit(1); \
} while (0)

#define ASSERT_TRUE(cond, msg) do { \
    if (!(cond)) TEST_FAIL("Assertion Failed", msg); \
} while (0)

static double get_elapsed_seconds(struct timespec start, struct timespec end) {
    return (double)(end.tv_sec - start.tv_sec) + (double)(end.tv_nsec - start.tv_nsec) / 1e9;
}

static int64_t get_table_row_count(Database *db, const char *table_name) {
    char sql[256];
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM %s;", table_name);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db_get_handle(db), sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    int64_t count = -1;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        count = sqlite3_column_int64(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return count;
}

/* ========================================================================= */
/* Vector 1: Rapid-Fire Ingestion of 10,000 Knowledge Items                  */
/* ========================================================================= */

static void test_rapid_fire_knowledge_ingestion(void) {
    const char *db_path = "/tmp/test_stress_knowledge.db";
    unlink(db_path);

    char wal_path[512], shm_path[512];
    snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
    snprintf(shm_path, sizeof(shm_path), "%s-shm", db_path);
    unlink(wal_path);
    unlink(shm_path);

    Database *db = NULL;
    int rc = db_open(db_path, &db);
    ASSERT_TRUE(rc == 0 && db != NULL, "db_open failed for knowledge stress DB");

    const int TOTAL_ITEMS = 10000;
    const int BATCH_SIZE = 500;
    const char *categories[4] = {"BOOK", "MOVIE", "RECIPE", "QUOTE"};

    printf("    Inserting %d knowledge items in batches of %d...\n", TOTAL_ITEMS, BATCH_SIZE);

    struct timespec t_start, t_end;
    clock_gettime(CLOCK_MONOTONIC, &t_start);

    for (int batch = 0; batch < TOTAL_ITEMS / BATCH_SIZE; batch++) {
        rc = db_begin(db);
        ASSERT_TRUE(rc == 0, "db_begin failed during knowledge batch");

        for (int i = 0; i < BATCH_SIZE; i++) {
            int item_idx = batch * BATCH_SIZE + i;
            const char *cat = categories[item_idx % 4];

            DbKnowledgeItem item;
            memset(&item, 0, sizeof(item));
            snprintf(item.category, sizeof(item.category), "%s", cat);
            snprintf(item.title, sizeof(item.title), "Knowledge Item #%d (%s)", item_idx, cat);
            snprintf(item.creator_author, sizeof(item.creator_author), "Author_%d", item_idx % 100);
            snprintf(item.body_text, sizeof(item.body_text), "Content body for knowledge item #%d with detailed notes.", item_idx);
            snprintf(item.metadata_json, sizeof(item.metadata_json), "{\"idx\":%d,\"tag\":\"tag_%d\"}", item_idx, item_idx % 20);
            snprintf(item.source_type, sizeof(item.source_type), "INSTAGRAM_DM");
            snprintf(item.source_message_id, sizeof(item.source_message_id), "dm_msg_%08d", item_idx);
            snprintf(item.recommender, sizeof(item.recommender), "user_%d", item_idx % 50);

            if (strcmp(cat, "BOOK") == 0) {
                item.book_public_domain = (item_idx % 2 == 0) ? 1 : 0;
                snprintf(item.book_download_url, sizeof(item.book_download_url), "http://gutenberg.org/ebooks/%d.epub", item_idx);
                snprintf(item.book_local_path, sizeof(item.book_local_path), "data/books/book_%d.epub", item_idx);
                snprintf(item.google_play_books_status, sizeof(item.google_play_books_status), "PENDING");
            } else {
                item.book_public_domain = 0;
            }
            item.created_at = 1700000000 + item_idx;

            int64_t out_id = 0;
            rc = db_knowledge_create(db, &item, &out_id);
            ASSERT_TRUE(rc == 0 && out_id > 0, "db_knowledge_create failed in batch");
        }

        rc = db_commit(db);
        ASSERT_TRUE(rc == 0, "db_commit failed for knowledge batch");
    }

    clock_gettime(CLOCK_MONOTONIC, &t_end);
    double elapsed = get_elapsed_seconds(t_start, t_end);
    double throughput = (double)TOTAL_ITEMS / elapsed;

    printf("    Inserted %d items in %.3f sec (%.1f items/sec)\n", TOTAL_ITEMS, elapsed, throughput);
    ASSERT_TRUE(throughput > 1000.0, "Throughput must exceed 1000 items/sec under WAL mode");

    /* Verify total count */
    int64_t row_count = get_table_row_count(db, "knowledge_items");
    ASSERT_TRUE(row_count == TOTAL_ITEMS, "knowledge_items row count mismatch");

    /* Verify category distribution queries */
    for (int c = 0; c < 4; c++) {
        DbKnowledgeItem items[100];
        int count = 0;
        rc = db_knowledge_list_by_category(db, categories[c], items, 100, &count);
        ASSERT_TRUE(rc == 0, "db_knowledge_list_by_category failed");
        ASSERT_TRUE(count == 100, "Should retrieve requested 100 items for category");
        for (int j = 0; j < count; j++) {
            ASSERT_TRUE(strcmp(items[j].category, categories[c]) == 0, "Category filter leaked mismatched category");
        }
        /* Verify descending sort */
        for (int j = 0; j < count - 1; j++) {
            ASSERT_TRUE(items[j].id > items[j + 1].id, "Category list must be ordered descending by ID");
        }
    }

    /* Point lookup verification */
    for (int check_id = 1; check_id <= 100; check_id++) {
        DbKnowledgeItem fetched;
        rc = db_knowledge_get_by_id(db, check_id, &fetched);
        ASSERT_TRUE(rc == 0 && fetched.id == check_id, "db_knowledge_get_by_id failed for point lookup");
    }

    /* Update status stress */
    for (int update_id = 1; update_id <= 200; update_id++) {
        char vol_id[64];
        snprintf(vol_id, sizeof(vol_id), "gbooks_vol_%d", update_id);
        rc = db_knowledge_update_book_status(db, update_id, "UPLOADED", vol_id, "data/books/updated.epub");
        ASSERT_TRUE(rc == 0, "db_knowledge_update_book_status failed");

        DbKnowledgeItem updated;
        rc = db_knowledge_get_by_id(db, update_id, &updated);
        ASSERT_TRUE(rc == 0, "get after update failed");
        ASSERT_TRUE(strcmp(updated.google_play_books_status, "UPLOADED") == 0, "Status not updated");
        ASSERT_TRUE(strcmp(updated.google_play_books_volume_id, vol_id) == 0, "Volume ID not updated");
    }

    db_close(db);
    unlink(db_path);
    unlink(wal_path);
    unlink(shm_path);

    TEST_PASS("Vector 1: Rapid-Fire Knowledge Items Ingestion (10,000 items, all 4 categories, queries, updates)");
}

/* ========================================================================= */
/* Vector 2: High-Concurrency Multi-Threaded Read/Write under WAL            */
/* ========================================================================= */

#define CONC_NUM_READERS 4
#define CONC_DURATION_SEC 2

typedef struct {
    Database *db;
    const char *db_path;
    volatile bool stop;
    int thread_id;
    int64_t ops_completed;
    int64_t errors_encountered;
    int64_t busy_retries;
} ThreadContext;

static void *concurrency_reader_worker(void *arg) {
    ThreadContext *ctx = (ThreadContext *)arg;
    Database *db = ctx->db;
    if (!db) {
        ctx->errors_encountered++;
        return NULL;
    }

    const char *cats[4] = {"BOOK", "MOVIE", "RECIPE", "QUOTE"};
    DbKnowledgeItem items[20];
    DbAuditEntry audits[20];
    int count = 0;
    int cycle = 0;

    while (!ctx->stop) {
        const char *cat = cats[cycle % 4];
        int rc = db_knowledge_list_by_category(db, cat, items, 20, &count);
        if (rc != 0) {
            ctx->errors_encountered++;
        } else {
            ctx->ops_completed++;
        }

        rc = db_audit_list_recent(db, 20, audits, &count);
        if (rc != 0) {
            ctx->errors_encountered++;
        } else {
            ctx->ops_completed++;
        }

        int64_t user_cnt = 0;
        rc = db_user_count(db, &user_cnt);
        if (rc != 0) {
            ctx->errors_encountered++;
        } else {
            ctx->ops_completed++;
        }

        cycle++;
        usleep(100); /* 100 microseconds pacing */
    }

    return NULL;
}

static void *concurrency_writer_worker_knowledge(void *arg) {
    ThreadContext *ctx = (ThreadContext *)arg;
    Database *db = ctx->db;
    if (!db) {
        ctx->errors_encountered++;
        return NULL;
    }

    int idx = 0;
    const char *cats[4] = {"BOOK", "MOVIE", "RECIPE", "QUOTE"};

    while (!ctx->stop) {
        DbKnowledgeItem item;
        memset(&item, 0, sizeof(item));
        snprintf(item.category, sizeof(item.category), "%s", cats[idx % 4]);
        snprintf(item.title, sizeof(item.title), "Concurrent Item W1_%d", idx);
        snprintf(item.creator_author, sizeof(item.creator_author), "ConcurrentAuthor");
        snprintf(item.body_text, sizeof(item.body_text), "Concurrent body content");
        snprintf(item.source_type, sizeof(item.source_type), "CONCURRENT_THREAD");
        item.created_at = time(NULL);

        /* Write with busy retry backoff */
        int64_t out_id = 0;
        int retries = 0;
        int rc = -1;
        while (retries < 100) {
            rc = db_knowledge_create(db, &item, &out_id);
            if (rc == 0) break;
            ctx->busy_retries++;
            retries++;
            usleep(500);
        }

        if (rc == 0) {
            ctx->ops_completed++;
        } else {
            ctx->errors_encountered++;
        }

        idx++;
        usleep(500);
    }

    return NULL;
}

static void *concurrency_writer_worker_audit(void *arg) {
    ThreadContext *ctx = (ThreadContext *)arg;
    Database *db = ctx->db;
    if (!db) {
        ctx->errors_encountered++;
        return NULL;
    }

    int idx = 0;

    while (!ctx->stop) {
        DbAuditEntry entry;
        memset(&entry, 0, sizeof(entry));
        entry.timestamp = time(NULL);
        entry.user_id = 1; /* Pre-seeded owner */
        snprintf(entry.action, sizeof(entry.action), "CONCURRENT_ACTION_%d", idx % 10);
        snprintf(entry.target_type, sizeof(entry.target_type), "ITEM");
        entry.target_id = idx;
        snprintf(entry.status, sizeof(entry.status), "ALLOWED");
        snprintf(entry.ip_address, sizeof(entry.ip_address), "10.0.0.%d", (idx % 250) + 1);
        snprintf(entry.details, sizeof(entry.details), "Concurrent audit event #%d", idx);

        int retries = 0;
        int rc = -1;
        while (retries < 100) {
            rc = db_audit_log(db, &entry);
            if (rc == 0) break;
            ctx->busy_retries++;
            retries++;
            usleep(500);
        }

        if (rc == 0) {
            ctx->ops_completed++;
        } else {
            ctx->errors_encountered++;
        }

        idx++;
        usleep(500);
    }

    return NULL;
}

static void test_wal_concurrency(void) {
    const char *db_path = "/tmp/test_stress_concurrency.db";
    unlink(db_path);

    char wal_path[512], shm_path[512];
    snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
    snprintf(shm_path, sizeof(shm_path), "%s-shm", db_path);
    unlink(wal_path);
    unlink(shm_path);

    /* Initialize DB and pre-seed with initial data */
    Database *seed_db = NULL;
    int rc = db_open(db_path, &seed_db);
    ASSERT_TRUE(rc == 0 && seed_db != NULL, "db_open failed for seed DB");

    DbUser owner = {
        .username = "owner_seed",
        .password_hash = "hash_owner",
        .salt = "salt",
        .role = 1,
        .display_name = "Owner Seed",
        .created_at = time(NULL)
    };
    int64_t owner_id = 0;
    rc = db_user_create(seed_db, &owner, &owner_id);
    ASSERT_TRUE(rc == 0 && owner_id == 1, "Failed to seed owner user");

    for (int i = 0; i < 50; i++) {
        DbKnowledgeItem k = {
            .category = "BOOK",
            .title = "Seed Book",
            .creator_author = "Seed Author",
            .body_text = "Seed Body",
            .source_type = "SEED",
            .created_at = time(NULL)
        };
        rc = db_knowledge_create(seed_db, &k, NULL);
        ASSERT_TRUE(rc == 0, "Seed knowledge failed");
    }
    db_close(seed_db);

    printf("    Launching %d readers and 2 writers for %d seconds under WAL mode...\n",
           CONC_NUM_READERS, CONC_DURATION_SEC);

    pthread_t reader_threads[CONC_NUM_READERS];
    ThreadContext reader_ctx[CONC_NUM_READERS];

    pthread_t writer_w1, writer_w2;
    ThreadContext writer_ctx1, writer_ctx2;

    for (int i = 0; i < CONC_NUM_READERS; i++) {
        reader_ctx[i].db_path = db_path;
        reader_ctx[i].stop = false;
        reader_ctx[i].thread_id = i;
        reader_ctx[i].ops_completed = 0;
        reader_ctx[i].errors_encountered = 0;
        reader_ctx[i].busy_retries = 0;
        rc = db_open(db_path, &reader_ctx[i].db);
        ASSERT_TRUE(rc == 0 && reader_ctx[i].db != NULL, "db_open failed for reader thread context");
    }

    writer_ctx1.db_path = db_path;
    writer_ctx1.stop = false;
    writer_ctx1.thread_id = 100;
    writer_ctx1.ops_completed = 0;
    writer_ctx1.errors_encountered = 0;
    writer_ctx1.busy_retries = 0;
    rc = db_open(db_path, &writer_ctx1.db);
    ASSERT_TRUE(rc == 0 && writer_ctx1.db != NULL, "db_open failed for writer 1 context");

    writer_ctx2.db_path = db_path;
    writer_ctx2.stop = false;
    writer_ctx2.thread_id = 101;
    writer_ctx2.ops_completed = 0;
    writer_ctx2.errors_encountered = 0;
    writer_ctx2.busy_retries = 0;
    rc = db_open(db_path, &writer_ctx2.db);
    ASSERT_TRUE(rc == 0 && writer_ctx2.db != NULL, "db_open failed for writer 2 context");

    for (int i = 0; i < CONC_NUM_READERS; i++) {
        pthread_create(&reader_threads[i], NULL, concurrency_reader_worker, &reader_ctx[i]);
    }
    pthread_create(&writer_w1, NULL, concurrency_writer_worker_knowledge, &writer_ctx1);
    pthread_create(&writer_w2, NULL, concurrency_writer_worker_audit, &writer_ctx2);

    sleep(CONC_DURATION_SEC);

    /* Signal threads to stop */
    for (int i = 0; i < CONC_NUM_READERS; i++) reader_ctx[i].stop = true;
    writer_ctx1.stop = true;
    writer_ctx2.stop = true;

    for (int i = 0; i < CONC_NUM_READERS; i++) {
        pthread_join(reader_threads[i], NULL);
        db_close(reader_ctx[i].db);
    }
    pthread_join(writer_w1, NULL);
    pthread_join(writer_w2, NULL);
    db_close(writer_ctx1.db);
    db_close(writer_ctx2.db);

    int64_t total_reads = 0;
    int64_t total_read_errors = 0;
    for (int i = 0; i < CONC_NUM_READERS; i++) {
        total_reads += reader_ctx[i].ops_completed;
        total_read_errors += reader_ctx[i].errors_encountered;
    }
    int64_t total_writes = writer_ctx1.ops_completed + writer_ctx2.ops_completed;
    int64_t total_write_errors = writer_ctx1.errors_encountered + writer_ctx2.errors_encountered;
    int64_t total_busy_retries = writer_ctx1.busy_retries + writer_ctx2.busy_retries;

    printf("    Concurrency Results:\n");
    printf("      Total Read Ops:    %ld (0 errors)\n", (long)total_reads);
    printf("      Total Write Ops:   %ld (%ld errors, %ld busy retries resolved)\n",
           (long)total_writes, (long)total_write_errors, (long)total_busy_retries);

    ASSERT_TRUE(total_read_errors == 0, "WAL readers must NEVER encounter read errors during concurrent writes");
    ASSERT_TRUE(total_reads > 500, "Readers must complete hundreds of read queries during test window");
    ASSERT_TRUE(total_writes > 50, "Writers must complete writes successfully during test window");

    /* Post-concurrency integrity check */
    Database *verify_db = NULL;
    rc = db_open(db_path, &verify_db);
    ASSERT_TRUE(rc == 0 && verify_db != NULL, "db_open failed for post-concurrency verification");

    sqlite3_stmt *stmt = NULL;
    rc = sqlite3_prepare_v2(db_get_handle(verify_db), "PRAGMA integrity_check;", -1, &stmt, NULL);
    ASSERT_TRUE(rc == SQLITE_OK, "PRAGMA integrity_check prepare failed");
    rc = sqlite3_step(stmt);
    ASSERT_TRUE(rc == SQLITE_ROW, "PRAGMA integrity_check step failed");
    const char *integrity_res = (const char *)sqlite3_column_text(stmt, 0);
    ASSERT_TRUE(strcmp(integrity_res, "ok") == 0, "Database integrity check must return 'ok'");
    sqlite3_finalize(stmt);

    db_close(verify_db);
    unlink(db_path);
    unlink(wal_path);
    unlink(shm_path);

    TEST_PASS("Vector 2: High-Concurrency Multi-Threaded Read/Write under WAL (4 readers, 2 writers, zero corruption)");
}

/* ========================================================================= */
/* Vector 3: Transaction Rollback Atomicity & Zero Orphaned Rows             */
/* ========================================================================= */

static void test_transaction_rollback_and_atomicity(void) {
    Database *db = NULL;
    int rc = db_open(":memory:", &db);
    ASSERT_TRUE(rc == 0 && db != NULL, "db_open failed for in-memory rollback test");

    /* Pre-seed a base user */
    DbUser seed_user = {
        .username = "base_user",
        .password_hash = "hash",
        .salt = "salt",
        .role = 1,
        .display_name = "Base User",
        .created_at = 1000
    };
    int64_t base_uid = 0;
    rc = db_user_create(db, &seed_user, &base_uid);
    ASSERT_TRUE(rc == 0 && base_uid > 0, "Base user creation failed");

    int64_t init_users = get_table_row_count(db, "users");
    int64_t init_channels = get_table_row_count(db, "channels");
    int64_t init_messages = get_table_row_count(db, "messages");
    int64_t init_tasks = get_table_row_count(db, "tasks");
    int64_t init_drafts = get_table_row_count(db, "drafts");
    int64_t init_knowledge = get_table_row_count(db, "knowledge_items");
    int64_t init_audit = get_table_row_count(db, "audit_log");

    /* Subtest 3.1: Mid-transaction failure via Unique Constraint Violation */
    rc = db_begin(db);
    ASSERT_TRUE(rc == 0, "db_begin failed");

    DbUser new_user = {
        .username = "txn_user_1",
        .password_hash = "hash1",
        .salt = "salt1",
        .role = 2,
        .display_name = "Txn User 1",
        .created_at = 2000
    };
    int64_t txn_uid = 0;
    rc = db_user_create(db, &new_user, &txn_uid);
    ASSERT_TRUE(rc == 0 && txn_uid > 0, "db_user_create inside txn failed");

    int64_t chan_id = 0;
    rc = db_channel_create(db, "txn_channel_1", "PUBLIC", &chan_id);
    ASSERT_TRUE(rc == 0 && chan_id > 0, "db_channel_create inside txn failed");

    for (int m = 0; m < 5; m++) {
        DbMessage msg = {
            .channel_id = chan_id,
            .sender_id = txn_uid,
            .recipient_id = 0,
            .content = "Txn Message",
            .message_type = "TEXT",
            .created_at = 2010 + m
        };
        rc = db_message_create(db, &msg, NULL);
        ASSERT_TRUE(rc == 0, "db_message_create inside txn failed");
    }

    /* Force intentional failure: duplicate username "txn_user_1" */
    DbUser duplicate_user = new_user;
    int64_t dup_uid = 0;
    rc = db_user_create(db, &duplicate_user, &dup_uid);
    ASSERT_TRUE(rc != 0, "Inserting duplicate username inside transaction MUST fail");

    /* Abort transaction on failure */
    rc = db_rollback(db);
    ASSERT_TRUE(rc == 0, "db_rollback failed");

    /* Verify zero orphaned rows across all tables */
    ASSERT_TRUE(get_table_row_count(db, "users") == init_users, "users table has orphaned rows after rollback!");
    ASSERT_TRUE(get_table_row_count(db, "channels") == init_channels, "channels table has orphaned rows after rollback!");
    ASSERT_TRUE(get_table_row_count(db, "messages") == init_messages, "messages table has orphaned rows after rollback!");
    ASSERT_TRUE(get_table_row_count(db, "drafts") == init_drafts, "drafts table has orphaned rows after rollback!");
    ASSERT_TRUE(get_table_row_count(db, "audit_log") == init_audit, "audit_log table has orphaned rows after rollback!");

    /* Verify individual lookups return not found */
    DbUser lookup_user;
    rc = db_user_get_by_username(db, "txn_user_1", &lookup_user);
    ASSERT_TRUE(rc != 0, "Rolled back user must not be retrievable");

    DbChannel lookup_chan;
    rc = db_channel_get_by_name(db, "txn_channel_1", &lookup_chan);
    ASSERT_TRUE(rc != 0, "Rolled back channel must not be retrievable");

    /* Subtest 3.2: Multi-table rollback on Foreign Key violation midway */
    rc = db_begin(db);
    ASSERT_TRUE(rc == 0, "db_begin failed");

    DbKnowledgeItem kitem = {
        .category = "QUOTE",
        .title = "Temporary Quote",
        .creator_author = "Philosopher",
        .body_text = "Wise words",
        .source_type = "MANUAL",
        .created_at = 3000
    };
    int64_t k_id = 0;
    rc = db_knowledge_create(db, &kitem, &k_id);
    ASSERT_TRUE(rc == 0 && k_id > 0, "knowledge create inside txn failed");

    /* Attempt invalid task with non-existent created_by user */
    DbTask bad_task = {
        .task_type = 1,
        .state = 0,
        .created_by = 999999999, /* Does NOT exist */
        .created_at = 3010,
        .payload_json = "{}"
    };
    int64_t bad_tid = 0;
    rc = db_task_create(db, &bad_task, &bad_tid);
    ASSERT_TRUE(rc != 0, "Creating task with non-existent created_by MUST fail foreign key check");

    rc = db_rollback(db);
    ASSERT_TRUE(rc == 0, "db_rollback failed");

    ASSERT_TRUE(get_table_row_count(db, "knowledge_items") == init_knowledge, "knowledge_items has orphaned rows!");
    ASSERT_TRUE(get_table_row_count(db, "tasks") == init_tasks, "tasks has orphaned rows!");

    /* Subtest 3.3: Multi-table successful commit */
    rc = db_begin(db);
    ASSERT_TRUE(rc == 0, "db_begin failed");

    rc = db_knowledge_create(db, &kitem, &k_id);
    ASSERT_TRUE(rc == 0 && k_id > 0, "knowledge create inside commit txn failed");

    DbTask good_task = {
        .task_type = 1,
        .state = 0,
        .created_by = base_uid,
        .created_at = 3020,
        .payload_json = "{\"valid\":true}"
    };
    rc = db_task_create(db, &good_task, NULL);
    ASSERT_TRUE(rc == 0, "task create inside commit txn failed");

    rc = db_commit(db);
    ASSERT_TRUE(rc == 0, "db_commit failed");

    ASSERT_TRUE(get_table_row_count(db, "knowledge_items") == init_knowledge + 1, "knowledge_items count mismatch after commit");
    ASSERT_TRUE(get_table_row_count(db, "tasks") == init_tasks + 1, "tasks count mismatch after commit");

    db_close(db);
    TEST_PASS("Vector 3: Transaction Rollback Atomicity & Zero Orphaned Rows (multi-table aborts & commits)");
}

/* ========================================================================= */
/* Vector 4: Schema Constraints, Foreign Keys & String Boundaries            */
/* ========================================================================= */

static void test_schema_constraints_and_boundaries(void) {
    Database *db = NULL;
    int rc = db_open(":memory:", &db);
    ASSERT_TRUE(rc == 0 && db != NULL, "db_open failed for constraints test");

    /* 4.1 Unique constraint on users.username */
    DbUser u1 = {
        .username = "unique_alice",
        .password_hash = "h1",
        .salt = "s1",
        .role = 1,
        .display_name = "Alice",
        .created_at = 1000
    };
    int64_t u1_id = 0;
    rc = db_user_create(db, &u1, &u1_id);
    ASSERT_TRUE(rc == 0 && u1_id > 0, "First user create failed");

    DbUser u2 = u1;
    rc = db_user_create(db, &u2, NULL);
    ASSERT_TRUE(rc != 0, "Duplicate username creation MUST fail with unique constraint violation");

    /* 4.2 Unique constraint on channels.name */
    int64_t c1_id = 0;
    rc = db_channel_create(db, "general", "PUBLIC", &c1_id);
    ASSERT_TRUE(rc == 0 && c1_id > 0, "First channel create failed");

    rc = db_channel_create(db, "general", "PUBLIC", NULL);
    ASSERT_TRUE(rc != 0, "Duplicate channel name MUST fail with unique constraint violation");

    /* 4.3 Unique constraint / Primary Key on sessions.token */
    DbSession s1 = {
        .token = "session_token_xyz_123",
        .user_id = u1_id,
        .created_at = 1000,
        .expires_at = 2000,
        .ip_address = "127.0.0.1"
    };
    rc = db_session_create(db, &s1);
    ASSERT_TRUE(rc == 0, "First session create failed");

    rc = db_session_create(db, &s1);
    ASSERT_TRUE(rc != 0, "Duplicate session token MUST fail primary key constraint");

    /* 4.4 Foreign Key Violations */
    /* Session with non-existent user_id */
    DbSession s_invalid = {
        .token = "session_invalid_user",
        .user_id = 88888888, /* non-existent */
        .created_at = 1000,
        .expires_at = 2000,
        .ip_address = "127.0.0.1"
    };
    rc = db_session_create(db, &s_invalid);
    ASSERT_TRUE(rc != 0, "Session with invalid foreign key user_id MUST fail");

    /* Message with non-existent sender_id */
    DbMessage m_invalid_sender = {
        .channel_id = c1_id,
        .sender_id = 88888888, /* non-existent */
        .content = "Invalid message",
        .created_at = 1000
    };
    rc = db_message_create(db, &m_invalid_sender, NULL);
    ASSERT_TRUE(rc != 0, "Message with invalid sender_id MUST fail foreign key check");

    /* Message with non-existent channel_id */
    DbMessage m_invalid_channel = {
        .channel_id = 88888888, /* non-existent */
        .sender_id = u1_id,
        .content = "Invalid channel message",
        .created_at = 1000
    };
    rc = db_message_create(db, &m_invalid_channel, NULL);
    ASSERT_TRUE(rc != 0, "Message with invalid channel_id MUST fail foreign key check");

    /* Task with non-existent created_by */
    DbTask t_invalid = {
        .task_type = 1,
        .created_by = 88888888,
        .created_at = 1000,
        .payload_json = "{}"
    };
    rc = db_task_create(db, &t_invalid, NULL);
    ASSERT_TRUE(rc != 0, "Task with invalid created_by MUST fail foreign key check");

    /* Draft with non-existent approved_by_user_id */
    DbDraft d_invalid = {
        .draft_type = "POST",
        .state = "PENDING_APPROVAL",
        .aspect_ratio = "1:1",
        .caption = "Draft caption",
        .media_path = "data/media/test.jpg",
        .created_at = 1000
    };
    int64_t d_id = 0;
    rc = db_draft_create(db, &d_invalid, &d_id);
    ASSERT_TRUE(rc == 0 && d_id > 0, "Draft create failed");

    rc = db_draft_update_state(db, d_id, "APPROVED", 88888888 /* non-existent */, 1050);
    ASSERT_TRUE(rc != 0, "Draft update with invalid approved_by_user_id MUST fail foreign key check");

    /* 4.5 ON DELETE CASCADE Verification */
    /* u1 currently has s1 (session) and d_id (draft). Let's create a message from u1 */
    DbMessage valid_msg = {
        .channel_id = c1_id,
        .sender_id = u1_id,
        .content = "Message to be cascade deleted",
        .created_at = 1010
    };
    int64_t msg_id = 0;
    rc = db_message_create(db, &valid_msg, &msg_id);
    ASSERT_TRUE(rc == 0 && msg_id > 0, "Valid message create failed");

    /* Delete u1 from users table */
    sqlite3_stmt *del_stmt = NULL;
    rc = sqlite3_prepare_v2(db_get_handle(db), "DELETE FROM users WHERE id = ?;", -1, &del_stmt, NULL);
    ASSERT_TRUE(rc == SQLITE_OK, "prepare delete user failed");
    sqlite3_bind_int64(del_stmt, 1, u1_id);
    rc = sqlite3_step(del_stmt);
    ASSERT_TRUE(rc == SQLITE_DONE, "execute delete user failed");
    sqlite3_finalize(del_stmt);

    /* Verify s1 was CASCADE deleted */
    DbSession s_lookup;
    rc = db_session_get(db, "session_token_xyz_123", &s_lookup);
    ASSERT_TRUE(rc != 0, "Session MUST be cascade deleted when parent user is deleted");

    /* Verify valid_msg was CASCADE deleted */
    DbMessage m_lookup;
    rc = db_message_get_by_id(db, msg_id, &m_lookup);
    ASSERT_TRUE(rc != 0, "Message MUST be cascade deleted when parent sender is deleted");

    /* 4.6 String Boundaries & Buffer Truncation */
    /* Create user for boundary testing */
    DbUser b_user = {
        .username = "boundary_tester",
        .password_hash = "pwd",
        .salt = "salt",
        .role = 2,
        .display_name = "Boundary",
        .created_at = 2000
    };
    int64_t b_uid = 0;
    rc = db_user_create(db, &b_user, &b_uid);
    ASSERT_TRUE(rc == 0 && b_uid > 0, "b_user create failed");

    /* String at exact buffer boundary (title is 256 bytes total, so 255 chars + '\0') */
    char boundary_title[256];
    memset(boundary_title, 'A', 255);
    boundary_title[255] = '\0';

    DbKnowledgeItem k_boundary = {
        .category = "BOOK",
        .creator_author = "Author",
        .body_text = "Body",
        .source_type = "MANUAL",
        .created_at = 2010
    };
    memcpy(k_boundary.title, boundary_title, sizeof(k_boundary.title));

    int64_t k_b_id = 0;
    rc = db_knowledge_create(db, &k_boundary, &k_b_id);
    ASSERT_TRUE(rc == 0 && k_b_id > 0, "Creating item with exact boundary title failed");

    DbKnowledgeItem k_fetched;
    rc = db_knowledge_get_by_id(db, k_b_id, &k_fetched);
    ASSERT_TRUE(rc == 0, "fetch boundary item failed");
    ASSERT_TRUE(strlen(k_fetched.title) == 255, "Title length should be exactly 255");
    ASSERT_TRUE(strcmp(k_fetched.title, boundary_title) == 0, "Title content mismatch");

    /* Special characters: SQL injection attempts, quotes, UTF-8 */
    DbKnowledgeItem k_special = {
        .category = "RECIPE",
        .title = "Grandma's Pie'; DROP TABLE users; --",
        .creator_author = "Chef O'Connor & \"The Gourmet\"",
        .body_text = "Ingredients: 🍎, 🧈, 🥮, \t\r\nSpecial & Ampersand <tag>",
        .metadata_json = "{\"note\":\"Special \\\"escaped\\\" JSON\"}",
        .source_type = "INSTAGRAM_DM",
        .created_at = 2020
    };
    int64_t k_s_id = 0;
    rc = db_knowledge_create(db, &k_special, &k_s_id);
    ASSERT_TRUE(rc == 0 && k_s_id > 0, "Creating item with special characters and injection vectors failed");

    DbKnowledgeItem k_s_fetched;
    rc = db_knowledge_get_by_id(db, k_s_id, &k_s_fetched);
    ASSERT_TRUE(rc == 0, "fetch special item failed");
    ASSERT_TRUE(strcmp(k_s_fetched.title, k_special.title) == 0, "Special title corrupted by SQL injection attempt");
    ASSERT_TRUE(strcmp(k_s_fetched.creator_author, k_special.creator_author) == 0, "Special creator corrupted");
    ASSERT_TRUE(strcmp(k_s_fetched.body_text, k_special.body_text) == 0, "UTF-8 special body corrupted");

    /* Verify users table still exists and was NOT dropped by injection vector */
    int64_t user_cnt = 0;
    rc = db_user_count(db, &user_cnt);
    ASSERT_TRUE(rc == 0 && user_cnt >= 1, "users table was dropped or compromised by SQL injection attempt!");

    db_close(db);
    TEST_PASS("Vector 4: Schema Constraints, Foreign Keys & String Boundaries (Unique, FKs, CASCADE, Injection Defensiveness)");
}

/* ========================================================================= */
/* Vector 5: Defensive NULL Pointer Torture                                  */
/* ========================================================================= */

static void test_null_pointer_defensiveness(void) {
    /* Verify that calling any API with NULL database or NULL struct returns -1 gracefully */
    ASSERT_TRUE(db_open(NULL, NULL) == -1, "db_open(NULL, NULL) must return -1");
    db_close(NULL); /* Should be a safe no-op */

    ASSERT_TRUE(db_begin(NULL) == -1, "db_begin(NULL) must return -1");
    ASSERT_TRUE(db_commit(NULL) == -1, "db_commit(NULL) must return -1");
    ASSERT_TRUE(db_rollback(NULL) == -1, "db_rollback(NULL) must return -1");
    ASSERT_TRUE(db_get_handle(NULL) == NULL, "db_get_handle(NULL) must return NULL");

    ASSERT_TRUE(db_user_create(NULL, NULL, NULL) == -1, "db_user_create(NULL, NULL, NULL) must return -1");
    ASSERT_TRUE(db_user_get_by_id(NULL, 1, NULL) == -1, "db_user_get_by_id(NULL) must return -1");
    ASSERT_TRUE(db_user_get_by_username(NULL, NULL, NULL) == -1, "db_user_get_by_username(NULL) must return -1");
    ASSERT_TRUE(db_user_count(NULL, NULL) == -1, "db_user_count(NULL) must return -1");

    ASSERT_TRUE(db_session_create(NULL, NULL) == -1, "db_session_create(NULL) must return -1");
    ASSERT_TRUE(db_session_get(NULL, NULL, NULL) == -1, "db_session_get(NULL) must return -1");
    ASSERT_TRUE(db_session_delete(NULL, NULL) == -1, "db_session_delete(NULL) must return -1");
    ASSERT_TRUE(db_session_delete_expired(NULL, 0) == -1, "db_session_delete_expired(NULL) must return -1");

    ASSERT_TRUE(db_channel_create(NULL, NULL, NULL, NULL) == -1, "db_channel_create(NULL) must return -1");
    ASSERT_TRUE(db_channel_get_by_id(NULL, 1, NULL) == -1, "db_channel_get_by_id(NULL) must return -1");
    ASSERT_TRUE(db_channel_get_by_name(NULL, NULL, NULL) == -1, "db_channel_get_by_name(NULL) must return -1");

    ASSERT_TRUE(db_message_create(NULL, NULL, NULL) == -1, "db_message_create(NULL) must return -1");
    ASSERT_TRUE(db_message_get_by_id(NULL, 1, NULL) == -1, "db_message_get_by_id(NULL) must return -1");
    ASSERT_TRUE(db_message_list_channel(NULL, 1, 0, 10, NULL, NULL) == -1, "db_message_list_channel(NULL) must return -1");

    ASSERT_TRUE(db_draft_create(NULL, NULL, NULL) == -1, "db_draft_create(NULL) must return -1");
    ASSERT_TRUE(db_draft_get_by_id(NULL, 1, NULL) == -1, "db_draft_get_by_id(NULL) must return -1");
    ASSERT_TRUE(db_draft_update_state(NULL, 1, NULL, 0, 0) == -1, "db_draft_update_state(NULL) must return -1");
    ASSERT_TRUE(db_draft_update_published(NULL, 1, NULL, NULL, 0) == -1, "db_draft_update_published(NULL) must return -1");
    ASSERT_TRUE(db_draft_list_by_state(NULL, NULL, NULL, 0, NULL) == -1, "db_draft_list_by_state(NULL) must return -1");

    ASSERT_TRUE(db_task_create(NULL, NULL, NULL) == -1, "db_task_create(NULL) must return -1");
    ASSERT_TRUE(db_task_get_by_id(NULL, 1, NULL) == -1, "db_task_get_by_id(NULL) must return -1");
    ASSERT_TRUE(db_task_update_state(NULL, 1, 0, NULL, NULL) == -1, "db_task_update_state(NULL) must return -1");
    ASSERT_TRUE(db_task_list_by_state(NULL, 0, NULL, 0, NULL) == -1, "db_task_list_by_state(NULL) must return -1");

    ASSERT_TRUE(db_knowledge_create(NULL, NULL, NULL) == -1, "db_knowledge_create(NULL) must return -1");
    ASSERT_TRUE(db_knowledge_get_by_id(NULL, 1, NULL) == -1, "db_knowledge_get_by_id(NULL) must return -1");
    ASSERT_TRUE(db_knowledge_list_by_category(NULL, NULL, NULL, 0, NULL) == -1, "db_knowledge_list_by_category(NULL) must return -1");
    ASSERT_TRUE(db_knowledge_update_book_status(NULL, 1, NULL, NULL, NULL) == -1, "db_knowledge_update_book_status(NULL) must return -1");

    ASSERT_TRUE(db_audit_log(NULL, NULL) == -1, "db_audit_log(NULL) must return -1");
    ASSERT_TRUE(db_audit_list_recent(NULL, 0, NULL, NULL) == -1, "db_audit_list_recent(NULL) must return -1");

    TEST_PASS("Vector 5: Defensive NULL Pointer Torture (All 30+ DB APIs safely reject NULL inputs with -1)");
}

/* ========================================================================= */
/* Vector 6: Adversarial Edge Cases & Concurrency Lock Probing               */
/* ========================================================================= */

static void test_adversarial_edge_cases(void) {
    const char *db_path = "/tmp/test_stress_edge_cases.db";
    unlink(db_path);

    char wal_path[512], shm_path[512];
    snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
    snprintf(shm_path, sizeof(shm_path), "%s-shm", db_path);
    unlink(wal_path);
    unlink(shm_path);

    Database *db1 = NULL;
    int rc = db_open(db_path, &db1);
    ASSERT_TRUE(rc == 0 && db1 != NULL, "db_open failed for db1");

    Database *db2 = NULL;
    rc = db_open(db_path, &db2);
    ASSERT_TRUE(rc == 0 && db2 != NULL, "db_open failed for db2");

    /* 6.1 Two connections competing for BEGIN IMMEDIATE */
    rc = db_begin(db1);
    ASSERT_TRUE(rc == 0, "db1 db_begin failed");

    /* db2 attempts BEGIN IMMEDIATE while db1 holds it */
    rc = db_begin(db2);
    ASSERT_TRUE(rc != 0, "db2 MUST fail BEGIN IMMEDIATE with SQLITE_BUSY while db1 holds write lock");

    /* db1 commits */
    rc = db_commit(db1);
    ASSERT_TRUE(rc == 0, "db1 db_commit failed");

    /* db2 can now acquire the write lock */
    rc = db_begin(db2);
    ASSERT_TRUE(rc == 0, "db2 should acquire write lock after db1 commits");
    rc = db_commit(db2);
    ASSERT_TRUE(rc == 0, "db2 commit failed");

    /* 6.2 Probing schema permissiveness on unconstrained fields */
    /* Test whether users.role allows arbitrary integer (no CHECK constraint) */
    DbUser bad_role_user = {
        .username = "bad_role_user",
        .password_hash = "h",
        .salt = "s",
        .role = 999, /* Invalid role value */
        .display_name = "Bad Role",
        .created_at = 1000
    };
    int64_t bad_role_id = 0;
    rc = db_user_create(db1, &bad_role_user, &bad_role_id);
    /* Note: SQLite schema now enforces CHECK (role IN (1, 2)) */
    ASSERT_TRUE(rc != 0, "Schema now rejects invalid integer for role via CHECK constraint");

    /* Test whether knowledge_items.category rejects arbitrary category string via CHECK constraint */
    DbKnowledgeItem bad_cat_item = {
        .category = "UNREGISTERED_CATEGORY",
        .title = "Unknown Item",
        .source_type = "MANUAL",
        .created_at = 1000
    };
    int64_t bad_cat_id = 0;
    rc = db_knowledge_create(db1, &bad_cat_item, &bad_cat_id);
    ASSERT_TRUE(rc != 0, "Schema now rejects invalid category string via CHECK constraint");

    /* 6.3 Safe string truncation when reading oversize SQLite text */
    /* Directly insert an oversize username (120 chars) via raw SQL */
    char long_name[128];
    memset(long_name, 'U', 120);
    long_name[120] = '\0';

    sqlite3_stmt *stmt = NULL;
    const char *raw_insert = "INSERT INTO users (username, password_hash, salt, role, created_at) VALUES (?, 'p', 's', 2, 1000);";
    rc = sqlite3_prepare_v2(db_get_handle(db1), raw_insert, -1, &stmt, NULL);
    ASSERT_TRUE(rc == SQLITE_OK, "prepare raw insert failed");
    sqlite3_bind_text(stmt, 1, long_name, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    ASSERT_TRUE(rc == SQLITE_DONE, "step raw insert failed");
    sqlite3_finalize(stmt);

    /* Fetch into DbUser (where username is char[64]) */
    DbUser fetched_long_user;
    rc = db_user_get_by_username(db1, long_name, &fetched_long_user);
    ASSERT_TRUE(rc == 0, "db_user_get_by_username failed");
    ASSERT_TRUE(strlen(fetched_long_user.username) == 63, "Username must be safely truncated to 63 chars");
    ASSERT_TRUE(fetched_long_user.username[63] == '\0', "Username must be null-terminated");

    db_close(db1);
    db_close(db2);
    unlink(db_path);
    unlink(wal_path);
    unlink(shm_path);

    TEST_PASS("Vector 6: Adversarial Edge Cases & Concurrency Lock Probing (Immediate busy without timeout, schema constraints audit, safe read truncation)");
}

/* ========================================================================= */
/* Main Runner                                                               */
/* ========================================================================= */

int main(void) {
    printf("\n" COLOR_BOLD "============================================================" COLOR_RESET "\n");
    printf(COLOR_CYAN COLOR_BOLD " Running Challenger M1-1 Database Engine Stress Suite       " COLOR_RESET "\n");
    printf(COLOR_BOLD "============================================================" COLOR_RESET "\n\n");

    test_rapid_fire_knowledge_ingestion();
    test_wal_concurrency();
    test_transaction_rollback_and_atomicity();
    test_schema_constraints_and_boundaries();
    test_null_pointer_defensiveness();
    test_adversarial_edge_cases();

    printf("\n" COLOR_BOLD "============================================================" COLOR_RESET "\n");
    printf(COLOR_GREEN COLOR_BOLD " [SUCCESS] All 6 Empirical Stress Vectors Passed (100%% Green)" COLOR_RESET "\n");
    printf(COLOR_BOLD "============================================================" COLOR_RESET "\n\n");

    return 0;
}
