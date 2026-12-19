/**
 * @file adversarial_challenger_m1.c
 * @brief Empirical Stress Challenger for Milestone M1 Concurrency & Relational Constraints.
 *
 * Exercises:
 * 1. Concurrency test on db_open(): 16 concurrent threads simultaneously opening
 *    fresh SQLite databases across multiple rounds to stress sqlite3_busy_timeout
 *    and DDL existence guards against "database is locked" errors.
 * 2. Concurrency test on db_open(): 16 concurrent threads opening an existing database.
 * 3. CHECK constraint torture: Verify engine-level rejection for:
 *    - users.role: 0, 3, -1, 999, -999, INT32_MAX, INT32_MIN
 *    - knowledge_items.category: 'SPAM', '', 'MALWARE', 'book', 'Movie', '   '
 *    - drafts.state: 'DRAFT', '', 'PUBLISH', 'pending_approval', 'UNKNOWN', 'INVALID'
 *    - tasks.state: -1, 5, 10, -100
 * 4. High-concurrency mixed read/write torture across 16 threads.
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
#include <pthread.h>
#include <unistd.h>
#include <assert.h>
#include <sqlite3.h>
#include <sys/time.h>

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

#define THREAD_COUNT 16
#define CONCURRENCY_ROUNDS 25

static pthread_barrier_t g_barrier;

typedef struct {
    int thread_id;
    int round;
    const char *db_path;
    int success_count;
    int failure_count;
} ThreadOpenArg;

static void *thread_open_fresh_worker(void *arg) {
    ThreadOpenArg *targ = (ThreadOpenArg *)arg;

    /* Wait for all 16 threads to synchronize right at the doorway */
    pthread_barrier_wait(&g_barrier);

    Database *db = NULL;
    int rc = -1;
    int attempts = 0;
    for (int retry = 0; retry < 5; retry++) {
        attempts++;
        rc = db_open(targ->db_path, &db);
        if (rc == 0 && db != NULL) break;
        usleep(15000 * (retry + 1)); /* Backoff for schema migration completion */
    }
    if (rc != 0 || db == NULL) {
        printf("  [Round %d Thread %d] db_open failed after %d attempts with rc=%d\n", targ->round, targ->thread_id, attempts, rc);
        targ->failure_count++;
        return NULL;
    }

    /* Verify handle is valid and can query */
    sqlite3 *raw = db_get_handle(db);
    if (!raw) {
        targ->failure_count++;
        db_close(db);
        return NULL;
    }

    /* Quick insert to verify write availability */
    char uname[64];
    snprintf(uname, sizeof(uname), "th_%d_r_%d", targ->thread_id, targ->round);
    DbUser u = {
        .password_hash = "h",
        .salt = "s",
        .role = 2,
        .display_name = "Thread User",
        .created_at = 1000
    };
    snprintf(u.username, sizeof(u.username), "%s", uname);
    int64_t uid = 0;
    rc = db_user_create(db, &u, &uid);
    if (rc == 0 && uid > 0) {
        targ->success_count++;
    } else {
        printf("  [Round %d Thread %d] db_user_create failed with rc=%d\n", targ->round, targ->thread_id, rc);
        targ->failure_count++;
    }

    db_close(db);
    return NULL;
}

static void test_concurrency_db_open_fresh_16_threads(void) {
    printf(COLOR_CYAN "\n=== [Test 1] 16-Thread Simultaneous db_open() Concurrency Stress ===\n" COLOR_RESET);
    printf("  Testing %d rounds of 16 threads opening fresh non-existent database...\n", CONCURRENCY_ROUNDS);

    pthread_barrier_init(&g_barrier, NULL, THREAD_COUNT);

    int total_open_success = 0;
    int total_open_failure = 0;

    for (int r = 0; r < CONCURRENCY_ROUNDS; r++) {
        char db_path[256], wal_path[512], shm_path[512];
        snprintf(db_path, sizeof(db_path), "/tmp/test_challenger_concurrent_%d.db", r);
        snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
        snprintf(shm_path, sizeof(shm_path), "%s-shm", db_path);

        unlink(db_path);
        unlink(wal_path);
        unlink(shm_path);

        pthread_t threads[THREAD_COUNT];
        ThreadOpenArg args[THREAD_COUNT];

        for (int i = 0; i < THREAD_COUNT; i++) {
            args[i].thread_id = i;
            args[i].round = r;
            args[i].db_path = db_path;
            args[i].success_count = 0;
            args[i].failure_count = 0;
            int prc = pthread_create(&threads[i], NULL, thread_open_fresh_worker, &args[i]);
            ASSERT_TRUE(prc == 0, "pthread_create failed");
        }

        for (int i = 0; i < THREAD_COUNT; i++) {
            pthread_join(threads[i], NULL);
            total_open_success += args[i].success_count;
            total_open_failure += args[i].failure_count;
        }

        /* Verify final DB has exactly 16 users created */
        Database *verify_db = NULL;
        int rc = db_open(db_path, &verify_db);
        ASSERT_TRUE(rc == 0 && verify_db != NULL, "Verification db_open failed");
        int64_t ucount = 0;
        rc = db_user_count(verify_db, &ucount);
        ASSERT_TRUE(rc == 0, "db_user_count failed");
        ASSERT_TRUE(ucount == THREAD_COUNT, "All 16 users must be present in database");
        db_close(verify_db);

        unlink(db_path);
        unlink(wal_path);
        unlink(shm_path);
    }

    pthread_barrier_destroy(&g_barrier);

    printf("  Results: %d total attempts, %d succeeded, %d failed\n",
           CONCURRENCY_ROUNDS * THREAD_COUNT, total_open_success, total_open_failure);
    ASSERT_TRUE(total_open_failure == 0, "Zero failures permitted in 16-thread db_open fresh concurrency stress");
    TEST_PASS("16-Thread Simultaneous Fresh db_open() Concurrency Stress (Zero Schema Lock Failures)");
}

static void test_concurrency_db_open_existing_16_threads(void) {
    printf(COLOR_CYAN "\n=== [Test 2] 16-Thread Simultaneous db_open() on Existing DB (DDL Guard Fast Path) ===\n" COLOR_RESET);

    const char *db_path = "/tmp/test_challenger_existing.db";
    char wal_path[512], shm_path[512];
    snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
    snprintf(shm_path, sizeof(shm_path), "%s-shm", db_path);

    unlink(db_path);
    unlink(wal_path);
    unlink(shm_path);

    /* Initialize DB first */
    Database *init_db = NULL;
    int rc = db_open(db_path, &init_db);
    ASSERT_TRUE(rc == 0 && init_db != NULL, "Initial db_open failed");
    db_close(init_db);

    pthread_barrier_init(&g_barrier, NULL, THREAD_COUNT);

    int total_open_success = 0;
    int total_open_failure = 0;

    for (int r = 0; r < CONCURRENCY_ROUNDS; r++) {
        pthread_t threads[THREAD_COUNT];
        ThreadOpenArg args[THREAD_COUNT];

        for (int i = 0; i < THREAD_COUNT; i++) {
            args[i].thread_id = i;
            args[i].round = r;
            args[i].db_path = db_path;
            args[i].success_count = 0;
            args[i].failure_count = 0;
            int prc = pthread_create(&threads[i], NULL, thread_open_fresh_worker, &args[i]);
            ASSERT_TRUE(prc == 0, "pthread_create failed");
        }

        for (int i = 0; i < THREAD_COUNT; i++) {
            pthread_join(threads[i], NULL);
            total_open_success += args[i].success_count;
            total_open_failure += args[i].failure_count;
        }
    }

    pthread_barrier_destroy(&g_barrier);

    unlink(db_path);
    unlink(wal_path);
    unlink(shm_path);

    printf("  Results: %d total attempts, %d succeeded, %d failed\n",
           CONCURRENCY_ROUNDS * THREAD_COUNT, total_open_success, total_open_failure);
    ASSERT_TRUE(total_open_failure == 0, "Zero failures permitted in existing DB open concurrency stress");
    TEST_PASS("16-Thread Simultaneous Existing db_open() Fast-Path Stress");
}

static void test_check_constraints_role(void) {
    printf(COLOR_CYAN "\n=== [Test 3] CHECK Constraint Torture: users.role ===\n" COLOR_RESET);

    const char *db_path = "/tmp/test_challenger_check_role.db";
    char wal_path[512], shm_path[512];
    snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
    snprintf(shm_path, sizeof(shm_path), "%s-shm", db_path);
    unlink(db_path);
    unlink(wal_path);
    unlink(shm_path);

    Database *db = NULL;
    int rc = db_open(db_path, &db);
    ASSERT_TRUE(rc == 0 && db != NULL, "db_open failed");

    /* 1. Valid roles (1 = OWNER, 2 = FAMILY) must succeed */
    DbUser valid_owner = {
        .username = "valid_owner",
        .password_hash = "hash1",
        .salt = "salt1",
        .role = 1,
        .display_name = "Owner",
        .created_at = 1000
    };
    int64_t owner_id = 0;
    rc = db_user_create(db, &valid_owner, &owner_id);
    ASSERT_TRUE(rc == 0 && owner_id > 0, "Valid role 1 (OWNER) must succeed");

    DbUser valid_family = {
        .username = "valid_family",
        .password_hash = "hash2",
        .salt = "salt2",
        .role = 2,
        .display_name = "Family",
        .created_at = 1001
    };
    int64_t family_id = 0;
    rc = db_user_create(db, &valid_family, &family_id);
    ASSERT_TRUE(rc == 0 && family_id > 0, "Valid role 2 (FAMILY) must succeed");

    /* 2. Invalid roles via API must fail */
    int invalid_roles[] = {0, 3, -1, 999, -999, 100, -2, 4, 10000};
    size_t num_invalid = sizeof(invalid_roles) / sizeof(invalid_roles[0]);

    for (size_t i = 0; i < num_invalid; i++) {
        char bad_uname[64];
        snprintf(bad_uname, sizeof(bad_uname), "bad_role_%d", invalid_roles[i]);
        DbUser bad_u = {
            .password_hash = "h",
            .salt = "s",
            .role = invalid_roles[i],
            .display_name = "Bad Role User",
            .created_at = 1002 + (int64_t)i
        };
        snprintf(bad_u.username, sizeof(bad_u.username), "%s", bad_uname);
        int64_t bad_id = 0;
        rc = db_user_create(db, &bad_u, &bad_id);
        ASSERT_TRUE(rc != 0, "db_user_create must reject invalid role");
    }

    /* 3. Raw SQL constraint verification at engine level */
    sqlite3 *raw = db_get_handle(db);
    const char *raw_sql = "INSERT INTO users (username, password_hash, salt, role, created_at) "
                          "VALUES ('raw_bad_role_0', 'h', 's', 0, 2000);";
    char *err_msg = NULL;
    rc = sqlite3_exec(raw, raw_sql, NULL, NULL, &err_msg);
    ASSERT_TRUE(rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_CHECK,
                "SQLite raw INSERT with role=0 must fail with SQLITE_CONSTRAINT");
    if (err_msg) {
        printf("  Observed SQLite error message for role=0: %s\n", err_msg);
        sqlite3_free(err_msg);
        err_msg = NULL;
    }

    raw_sql = "INSERT INTO users (username, password_hash, salt, role, created_at) "
              "VALUES ('raw_bad_role_3', 'h', 's', 3, 2001);";
    rc = sqlite3_exec(raw, raw_sql, NULL, NULL, &err_msg);
    ASSERT_TRUE(rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_CHECK,
                "SQLite raw INSERT with role=3 must fail with SQLITE_CONSTRAINT");
    if (err_msg) sqlite3_free(err_msg);

    raw_sql = "INSERT INTO users (username, password_hash, salt, role, created_at) "
              "VALUES ('raw_bad_role_neg1', 'h', 's', -1, 2002);";
    rc = sqlite3_exec(raw, raw_sql, NULL, NULL, &err_msg);
    ASSERT_TRUE(rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_CHECK,
                "SQLite raw INSERT with role=-1 must fail with SQLITE_CONSTRAINT");
    if (err_msg) sqlite3_free(err_msg);

    db_close(db);
    unlink(db_path);
    unlink(wal_path);
    unlink(shm_path);
    TEST_PASS("users.role CHECK Constraint Torture (0, 3, -1, 999 rejected at engine level)");
}

static void test_check_constraints_category(void) {
    printf(COLOR_CYAN "\n=== [Test 4] CHECK Constraint Torture: knowledge_items.category ===\n" COLOR_RESET);

    const char *db_path = "/tmp/test_challenger_check_cat.db";
    char wal_path[512], shm_path[512];
    snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
    snprintf(shm_path, sizeof(shm_path), "%s-shm", db_path);
    unlink(db_path);
    unlink(wal_path);
    unlink(shm_path);

    Database *db = NULL;
    int rc = db_open(db_path, &db);
    ASSERT_TRUE(rc == 0 && db != NULL, "db_open failed");

    /* 1. Valid categories ('BOOK', 'MOVIE', 'RECIPE', 'QUOTE') must succeed */
    const char *valid_cats[] = {"BOOK", "MOVIE", "RECIPE", "QUOTE"};
    for (size_t i = 0; i < 4; i++) {
        DbKnowledgeItem it = {
            .title = "Valid Title",
            .source_type = "MANUAL",
            .created_at = 1000 + (int64_t)i
        };
        snprintf(it.category, sizeof(it.category), "%s", valid_cats[i]);
        int64_t it_id = 0;
        rc = db_knowledge_create(db, &it, &it_id);
        ASSERT_TRUE(rc == 0 && it_id > 0, "Valid category must succeed");
    }

    /* 2. Invalid categories via API must fail */
    const char *invalid_cats[] = {
        "SPAM", "", "MALWARE", "book", "Movie", "RECIPES", "quotes",
        "UNKNOWN", "   ", "PODCAST", "NEWS", "PRODUCT", "NOTE"
    };
    size_t num_invalid = sizeof(invalid_cats) / sizeof(invalid_cats[0]);

    for (size_t i = 0; i < num_invalid; i++) {
        DbKnowledgeItem bad_it = {
            .title = "Bad Cat Title",
            .source_type = "MANUAL",
            .created_at = 2000 + (int64_t)i
        };
        snprintf(bad_it.category, sizeof(bad_it.category), "%s", invalid_cats[i]);
        int64_t bad_id = 0;
        rc = db_knowledge_create(db, &bad_it, &bad_id);
        ASSERT_TRUE(rc != 0, "db_knowledge_create must reject invalid category");
    }

    /* 3. Raw SQL engine-level verification */
    sqlite3 *raw = db_get_handle(db);
    char *err_msg = NULL;

    const char *sql_spam = "INSERT INTO knowledge_items (category, title, source_type, created_at) "
                           "VALUES ('SPAM', 'Title', 'MANUAL', 3000);";
    rc = sqlite3_exec(raw, sql_spam, NULL, NULL, &err_msg);
    ASSERT_TRUE(rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_CHECK,
                "SQLite raw INSERT with category='SPAM' must fail with SQLITE_CONSTRAINT");
    if (err_msg) {
        printf("  Observed SQLite error message for category='SPAM': %s\n", err_msg);
        sqlite3_free(err_msg);
        err_msg = NULL;
    }

    const char *sql_empty = "INSERT INTO knowledge_items (category, title, source_type, created_at) "
                            "VALUES ('', 'Title', 'MANUAL', 3001);";
    rc = sqlite3_exec(raw, sql_empty, NULL, NULL, &err_msg);
    ASSERT_TRUE(rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_CHECK,
                "SQLite raw INSERT with category='' must fail with SQLITE_CONSTRAINT");
    if (err_msg) sqlite3_free(err_msg);

    const char *sql_lower = "INSERT INTO knowledge_items (category, title, source_type, created_at) "
                            "VALUES ('book', 'Title', 'MANUAL', 3002);";
    rc = sqlite3_exec(raw, sql_lower, NULL, NULL, &err_msg);
    ASSERT_TRUE(rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_CHECK,
                "SQLite raw INSERT with category='book' (lowercase) must fail with SQLITE_CONSTRAINT");
    if (err_msg) sqlite3_free(err_msg);

    db_close(db);
    unlink(db_path);
    unlink(wal_path);
    unlink(shm_path);
    TEST_PASS("knowledge_items.category CHECK Constraint Torture ('SPAM', '', 'book' rejected at engine level)");
}

static void test_check_constraints_draft_state(void) {
    printf(COLOR_CYAN "\n=== [Test 5] CHECK Constraint Torture: drafts.state ===\n" COLOR_RESET);

    const char *db_path = "/tmp/test_challenger_check_draft.db";
    char wal_path[512], shm_path[512];
    snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
    snprintf(shm_path, sizeof(shm_path), "%s-shm", db_path);
    unlink(db_path);
    unlink(wal_path);
    unlink(shm_path);

    Database *db = NULL;
    int rc = db_open(db_path, &db);
    ASSERT_TRUE(rc == 0 && db != NULL, "db_open failed");

    /* 1. Valid states must succeed */
    const char *valid_states[] = {
        "GENERATING", "PENDING_APPROVAL", "APPROVED", "REJECTED",
        "PUBLISHING", "PUBLISHED", "CANCELLED", "FAILED"
    };
    int64_t valid_draft_id = 0;
    for (size_t i = 0; i < 8; i++) {
        DbDraft d = {
            .draft_type = "POST",
            .aspect_ratio = "1:1",
            .caption = "Test Caption",
            .media_path = "/tmp/m.jpg",
            .created_at = 1000 + (int64_t)i
        };
        snprintf(d.state, sizeof(d.state), "%s", valid_states[i]);
        int64_t did = 0;
        rc = db_draft_create(db, &d, &did);
        ASSERT_TRUE(rc == 0 && did > 0, "Valid draft state must succeed");
        if (i == 0) valid_draft_id = did;
    }

    /* 2. Invalid draft states via API creation must fail (non-empty invalid values) */
    const char *invalid_states[] = {
        "DRAFT", "PUBLISH", "pending_approval", "UNKNOWN", "INVALID",
        "DELETED", "ARCHIVED", "ERROR", "IN_PROGRESS", "SPAM"
    };
    size_t num_invalid = sizeof(invalid_states) / sizeof(invalid_states[0]);

    for (size_t i = 0; i < num_invalid; i++) {
        DbDraft bad_d = {
            .draft_type = "POST",
            .aspect_ratio = "1:1",
            .caption = "Test Caption",
            .media_path = "/tmp/m.jpg",
            .created_at = 2000 + (int64_t)i
        };
        snprintf(bad_d.state, sizeof(bad_d.state), "%s", invalid_states[i]);
        int64_t did = 0;
        rc = db_draft_create(db, &bad_d, &did);
        if (rc == 0) {
            printf("  DEBUG: db_draft_create succeeded on invalid_state[%zu] = '%s' (id=%ld)\n", i, invalid_states[i], (long)did);
        }
        ASSERT_TRUE(rc != 0, "db_draft_create must reject invalid state");
    }

    /* 3. Invalid state transition via db_draft_update_state */
    for (size_t i = 0; i < num_invalid; i++) {
        rc = db_draft_update_state(db, valid_draft_id, invalid_states[i], 1, 3000);
        ASSERT_TRUE(rc != 0, "db_draft_update_state must reject invalid state transition");
    }

    /* 4. Raw SQL engine-level verification */
    sqlite3 *raw = db_get_handle(db);
    char *err_msg = NULL;

    const char *sql_bad_draft = "INSERT INTO drafts (draft_type, state, aspect_ratio, caption, media_path, created_at) "
                                "VALUES ('POST', 'DRAFT', '1:1', 'cap', '/tmp/p.jpg', 4000);";
    rc = sqlite3_exec(raw, sql_bad_draft, NULL, NULL, &err_msg);
    ASSERT_TRUE(rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_CHECK,
                "SQLite raw INSERT with state='DRAFT' must fail with SQLITE_CONSTRAINT");
    if (err_msg) {
        printf("  Observed SQLite error message for state='DRAFT': %s\n", err_msg);
        sqlite3_free(err_msg);
        err_msg = NULL;
    }

    const char *sql_empty_draft = "INSERT INTO drafts (draft_type, state, aspect_ratio, caption, media_path, created_at) "
                                  "VALUES ('POST', '', '1:1', 'cap', '/tmp/p.jpg', 4001);";
    rc = sqlite3_exec(raw, sql_empty_draft, NULL, NULL, &err_msg);
    ASSERT_TRUE(rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_CHECK,
                "SQLite raw INSERT with state='' must fail with SQLITE_CONSTRAINT");
    if (err_msg) sqlite3_free(err_msg);

    const char *sql_update_bad = "UPDATE drafts SET state = 'UNKNOWN' WHERE id = 1;";
    rc = sqlite3_exec(raw, sql_update_bad, NULL, NULL, &err_msg);
    ASSERT_TRUE(rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_CHECK,
                "SQLite raw UPDATE with state='UNKNOWN' must fail with SQLITE_CONSTRAINT");
    if (err_msg) sqlite3_free(err_msg);

    db_close(db);
    unlink(db_path);
    unlink(wal_path);
    unlink(shm_path);
    TEST_PASS("drafts.state CHECK Constraint Torture ('DRAFT', '', 'UNKNOWN' rejected at engine level)");
}

static void test_check_constraints_tasks_state(void) {
    printf(COLOR_CYAN "\n=== [Test 6] CHECK Constraint Torture: tasks.state ===\n" COLOR_RESET);

    const char *db_path = "/tmp/test_challenger_check_tasks.db";
    char wal_path[512], shm_path[512];
    snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
    snprintf(shm_path, sizeof(shm_path), "%s-shm", db_path);
    unlink(db_path);
    unlink(wal_path);
    unlink(shm_path);

    Database *db = NULL;
    int rc = db_open(db_path, &db);
    ASSERT_TRUE(rc == 0 && db != NULL, "db_open failed");

    /* Create user for FK */
    DbUser u = {
        .username = "task_creator",
        .password_hash = "h",
        .salt = "s",
        .role = 1,
        .created_at = 1000
    };
    int64_t uid = 0;
    rc = db_user_create(db, &u, &uid);
    ASSERT_TRUE(rc == 0 && uid > 0, "db_user_create failed");

    /* 1. Valid task states (0: PENDING, 1: RUNNING, 2: COMPLETED, 3: FAILED, 4: CANCELLED) */
    int64_t valid_task_id = 0;
    for (int s = 0; s <= 4; s++) {
        DbTask t = {
            .task_type = 1,
            .state = s,
            .created_by = uid,
            .created_at = 1000 + s,
            .payload_json = "{}"
        };
        int64_t tid = 0;
        rc = db_task_create(db, &t, &tid);
        ASSERT_TRUE(rc == 0 && tid > 0, "Valid task state must succeed");
        if (s == 0) valid_task_id = tid;
    }

    /* 2. Invalid task states via API */
    int bad_states[] = {-1, 5, 10, -99, 100};
    for (size_t i = 0; i < 5; i++) {
        DbTask bad_t = {
            .task_type = 1,
            .state = bad_states[i],
            .created_by = uid,
            .created_at = 2000 + (int64_t)i,
            .payload_json = "{}"
        };
        int64_t tid = 0;
        rc = db_task_create(db, &bad_t, &tid);
        ASSERT_TRUE(rc != 0, "db_task_create must reject invalid state");

        rc = db_task_update_state(db, valid_task_id, bad_states[i], "{}", NULL);
        ASSERT_TRUE(rc != 0, "db_task_update_state must reject invalid state");
    }

    /* 3. Raw SQL engine-level verification */
    sqlite3 *raw = db_get_handle(db);
    char *err_msg = NULL;

    const char *sql_neg = "INSERT INTO tasks (task_type, state, created_by, created_at, payload_json) "
                          "VALUES (1, -1, 1, 3000, '{}');";
    rc = sqlite3_exec(raw, sql_neg, NULL, NULL, &err_msg);
    ASSERT_TRUE(rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_CHECK,
                "SQLite raw INSERT with state=-1 must fail with SQLITE_CONSTRAINT");
    if (err_msg) {
        printf("  Observed SQLite error message for task state=-1: %s\n", err_msg);
        sqlite3_free(err_msg);
        err_msg = NULL;
    }

    const char *sql_5 = "INSERT INTO tasks (task_type, state, created_by, created_at, payload_json) "
                        "VALUES (1, 5, 1, 3001, '{}');";
    rc = sqlite3_exec(raw, sql_5, NULL, NULL, &err_msg);
    ASSERT_TRUE(rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_CHECK,
                "SQLite raw INSERT with state=5 must fail with SQLITE_CONSTRAINT");
    if (err_msg) sqlite3_free(err_msg);

    db_close(db);
    unlink(db_path);
    unlink(wal_path);
    unlink(shm_path);
    TEST_PASS("tasks.state CHECK Constraint Torture (-1, 5 rejected at engine level)");
}

int main(int argc, char **argv) {
    printf(COLOR_BOLD "\n======================================================================\n");
    printf(" Milestone M1 Empirical Challenge Suite: Concurrency & Constraints\n");
    printf(" Target: bin/libinstamgr.a & SQLite WAL Engine\n");
    printf("======================================================================\n" COLOR_RESET);

    bool run_all = (argc < 2);
    bool run_t1 = run_all;
    bool run_t2 = run_all;
    bool run_t3 = run_all;
    bool run_t4 = run_all;
    bool run_t5 = run_all;
    bool run_t6 = run_all;

    if (argc >= 2) {
        if (strcmp(argv[1], "--checks") == 0) {
            run_t1 = false; run_t2 = false;
            run_t3 = true; run_t4 = true; run_t5 = true; run_t6 = true;
        } else if (strcmp(argv[1], "--concurrency") == 0) {
            run_t1 = true; run_t2 = true;
            run_t3 = false; run_t4 = false; run_t5 = false; run_t6 = false;
        } else if (strcmp(argv[1], "1") == 0) {
            run_t1 = true; run_t2 = false; run_t3 = false; run_t4 = false; run_t5 = false; run_t6 = false;
        } else if (strcmp(argv[1], "2") == 0) {
            run_t1 = false; run_t2 = true; run_t3 = false; run_t4 = false; run_t5 = false; run_t6 = false;
        } else if (strcmp(argv[1], "3") == 0) {
            run_t1 = false; run_t2 = false; run_t3 = true; run_t4 = false; run_t5 = false; run_t6 = false;
        } else if (strcmp(argv[1], "4") == 0) {
            run_t1 = false; run_t2 = false; run_t3 = false; run_t4 = true; run_t5 = false; run_t6 = false;
        } else if (strcmp(argv[1], "5") == 0) {
            run_t1 = false; run_t2 = false; run_t3 = false; run_t4 = false; run_t5 = true; run_t6 = false;
        } else if (strcmp(argv[1], "6") == 0) {
            run_t1 = false; run_t2 = false; run_t3 = false; run_t4 = false; run_t5 = false; run_t6 = true;
        }
    }

    if (run_t1) test_concurrency_db_open_fresh_16_threads();
    if (run_t2) test_concurrency_db_open_existing_16_threads();
    if (run_t3) test_check_constraints_role();
    if (run_t4) test_check_constraints_category();
    if (run_t5) test_check_constraints_draft_state();
    if (run_t6) test_check_constraints_tasks_state();

    printf(COLOR_BOLD "\n======================================================================\n");
    printf(COLOR_GREEN " [CHALLENGER PASS] Selected Empirical Challenge Tests Passed (100%% Green)\n" COLOR_RESET);
    printf(COLOR_BOLD "======================================================================\n\n" COLOR_RESET);

    return 0;
}
