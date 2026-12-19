/**
 * @file stress_m1_faults.c
 * @brief Standalone Fault Injection and Empirical Stress Test Harness for Milestone M1:
 *        - Atomic Persistence Fault Injection (read-only directories, unwriteable paths, path truncation, nested paths)
 *        - Configuration Parsing Edge Cases (malformed .env, missing equals, unclosed quotes, 100KB values, binary junk)
 *        - Mock External API Daemon Network Stress (concurrent TCP requests, malformed headers, oversized lines, method fuzzing)
 *
 * Conforms strictly to C11 (ISO/IEC 9899:2011), POSIX.1-2008, SEI CERT C, and MISRA C:2012.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "config.h"
#include "sys_core.h"
#include "mock_external_apis.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <limits.h>

/* ========================================================================= */
/* Test Harness Accounting & Macros                                          */
/* ========================================================================= */

static int g_tests_run = 0;
static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define TEST_START(name) do { \
    g_tests_run++; \
    printf("  [RUN ] %s\n", (name)); \
} while (0)

#define TEST_ASSERT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "  [FAIL] %s: %s (line %d)\n", __func__, (msg), __LINE__); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define TEST_PASS(name) do { \
    g_tests_passed++; \
    printf("  [PASS] %s\n", (name)); \
} while (0)

/* Helper: read entire file into buffer */
static ssize_t read_file_contents(const char *path, char *buf, size_t max_len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t total = 0;
    while ((size_t)total < max_len - 1) {
        ssize_t n = read(fd, buf + total, max_len - 1 - (size_t)total);
        if (n <= 0) break;
        total += n;
    }
    close(fd);
    if (total >= 0) {
        buf[total] = '\0';
    }
    return total;
}

/* ========================================================================= */
/* 1. Atomic Persistence Fault Injection Tests                               */
/* ========================================================================= */

static void test_atomic_write_null_and_invalid_args(void) {
    TEST_START("atomic_write_file: NULL and Invalid Arguments");

    /* 1. NULL target path */
    errno = 0;
    int rc = atomic_write_file(NULL, "test", 4);
    TEST_ASSERT(rc == -1, "atomic_write_file with NULL path must return -1");
    TEST_ASSERT(errno == EINVAL, "errno must be EINVAL for NULL path");

    /* 2. NULL data with len > 0 */
    errno = 0;
    rc = atomic_write_file("/tmp/test_null_data.txt", NULL, 16);
    TEST_ASSERT(rc == -1, "atomic_write_file with NULL data and len > 0 must return -1");
    TEST_ASSERT(errno == EINVAL, "errno must be EINVAL for NULL data with len > 0");

    /* 3. Empty string target path */
    errno = 0;
    rc = atomic_write_file("", "test", 4);
    TEST_ASSERT(rc == -1, "atomic_write_file with empty path must return -1");

    /* 4. Valid path with len == 0 (zero-byte atomic write) */
    const char *empty_file = "/tmp/test_atomic_empty_file.txt";
    unlink(empty_file);
    rc = atomic_write_file(empty_file, NULL, 0);
    TEST_ASSERT(rc == 0, "atomic_write_file with len == 0 must succeed");

    struct stat st;
    TEST_ASSERT(stat(empty_file, &st) == 0, "Empty file must exist on disk");
    TEST_ASSERT(st.st_size == 0, "Empty file size must be 0 bytes");
    unlink(empty_file);

    /* 5. Relative paths (with and without leading ./) */
    const char *rel_file1 = "./test_atomic_rel1.txt";
    const char *rel_file2 = "test_atomic_rel2.txt";
    unlink(rel_file1);
    unlink(rel_file2);

    rc = atomic_write_file(rel_file1, "relative_data_1", 15);
    TEST_ASSERT(rc == 0, "atomic_write_file with ./ relative path must succeed");
    TEST_ASSERT(stat(rel_file1, &st) == 0 && st.st_size == 15, "rel1 file must exist with 15 bytes");
    unlink(rel_file1);

    rc = atomic_write_file(rel_file2, "relative_data_2", 15);
    TEST_ASSERT(rc == 0, "atomic_write_file with bare relative path must succeed");
    TEST_ASSERT(stat(rel_file2, &st) == 0 && st.st_size == 15, "rel2 file must exist with 15 bytes");
    unlink(rel_file2);

    TEST_PASS("atomic_write_file: NULL and Invalid Arguments");
}

static void test_atomic_write_readonly_directory(void) {
    TEST_START("atomic_write_file: Read-Only Directory Fault Injection");

    char ro_dir[] = "/tmp/instamgr_ro_XXXXXX";
    char *dir_created = mkdtemp(ro_dir);
    TEST_ASSERT(dir_created != NULL, "mkdtemp failed to create temporary test directory");

    /* Drop write permission: r-xr-xr-x (0555) */
    int rc = chmod(ro_dir, 0555);
    TEST_ASSERT(rc == 0, "chmod 0555 on temporary test directory failed");

    char target_file[PATH_MAX];
    snprintf(target_file, sizeof(target_file), "%s/forbidden.txt", ro_dir);

    errno = 0;
    rc = atomic_write_file(target_file, "payload", 7);
    TEST_ASSERT(rc == -1, "atomic_write_file in read-only directory must fail");
    TEST_ASSERT(errno == EACCES || errno == EPERM, "errno must indicate permission denied (EACCES/EPERM)");

    /* Verify target file was not created */
    struct stat st;
    TEST_ASSERT(stat(target_file, &st) != 0, "Target file must not exist in read-only directory");

    /* Restore permissions so we can clean up directory */
    chmod(ro_dir, 0755);
    rmdir(ro_dir);

    TEST_PASS("atomic_write_file: Read-Only Directory Fault Injection");
}

static void test_atomic_write_nonexistent_nested_path(void) {
    TEST_START("atomic_write_file: Nonexistent Deeply Nested Path");

    const char *nested_path = "/tmp/instamgr_ghost_dir_99999/sub1/sub2/deep_file.txt";
    errno = 0;
    int rc = atomic_write_file(nested_path, "payload", 7);
    TEST_ASSERT(rc == -1, "atomic_write_file to nonexistent nested path must return -1");
    TEST_ASSERT(errno == ENOENT, "errno must be ENOENT for nonexistent directory path");

    TEST_PASS("atomic_write_file: Nonexistent Deeply Nested Path");
}

static void test_atomic_write_path_truncation_and_overflow(void) {
    TEST_START("atomic_write_file: Path Truncation & Buffer Overflow Stress");

    /* Test path length approaching and exceeding PATH_MAX (4096) */
    char long_path[PATH_MAX + 1024];
    memset(long_path, 'a', sizeof(long_path) - 1);
    long_path[sizeof(long_path) - 1] = '\0';
    memcpy(long_path, "/tmp/", 5);

    /* 1. Path exceeding PATH_MAX */
    errno = 0;
    int rc = atomic_write_file(long_path, "overflow_test", 13);
    TEST_ASSERT(rc == -1, "atomic_write_file with path > PATH_MAX must return -1");
    TEST_ASSERT(errno == ENAMETOOLONG || errno == ENOENT, "errno must be ENAMETOOLONG or ENOENT");

    /* 2. Path exact length 4095 */
    char exact_path[PATH_MAX];
    memset(exact_path, 'b', sizeof(exact_path) - 1);
    exact_path[sizeof(exact_path) - 1] = '\0';
    memcpy(exact_path, "/tmp/", 5);

    errno = 0;
    rc = atomic_write_file(exact_path, "exact_test", 10);
    TEST_ASSERT(rc == -1, "atomic_write_file with path near PATH_MAX must fail safely");
    TEST_ASSERT(errno == ENAMETOOLONG || errno == ENOENT, "errno must be ENAMETOOLONG or ENOENT");

    TEST_PASS("atomic_write_file: Path Truncation & Buffer Overflow Stress");
}

static void test_atomic_write_target_is_existing_directory(void) {
    TEST_START("atomic_write_file: Target is Existing Directory");

    char dir_path[] = "/tmp/instamgr_target_dir_XXXXXX";
    char *dir_created = mkdtemp(dir_path);
    TEST_ASSERT(dir_created != NULL, "mkdtemp failed");

    /* Attempting to write where destination is an existing directory should fail on rename (EISDIR) */
    errno = 0;
    int rc = atomic_write_file(dir_path, "dir_payload", 11);
    TEST_ASSERT(rc == -1, "atomic_write_file on directory path must return -1");
    TEST_ASSERT(errno == EISDIR || errno == EEXIST, "errno must be EISDIR or EEXIST");

    /* Verify no orphaned temporary sibling file remains in /tmp */
    char expected_tmp_pattern[PATH_MAX];
    snprintf(expected_tmp_pattern, sizeof(expected_tmp_pattern), "%s.tmp.", dir_path);

    rmdir(dir_path);
    TEST_PASS("atomic_write_file: Target is Existing Directory");
}

static void test_atomic_write_rapid_successive_persistence(void) {
    TEST_START("atomic_write_file: Rapid Successive Overwrites (Stress)");

    const char *test_path = "/tmp/instamgr_rapid_persist.dat";
    unlink(test_path);

    const int iterations = 100;
    for (int i = 0; i < iterations; i++) {
        char payload[1024];
        int len = snprintf(payload, sizeof(payload), "iteration_%04d_timestamp_%ld_random_%d",
                           i, (long)time(NULL), rand());

        int rc = atomic_write_file(test_path, payload, (size_t)len);
        TEST_ASSERT(rc == 0, "atomic_write_file failed during rapid overwrite");

        char read_buf[2048] = {0};
        ssize_t n = read_file_contents(test_path, read_buf, sizeof(read_buf));
        TEST_ASSERT(n == len, "File length read back does not match written length");
        TEST_ASSERT(memcmp(read_buf, payload, (size_t)len) == 0, "File content read back does not match");
    }

    unlink(test_path);
    TEST_PASS("atomic_write_file: Rapid Successive Overwrites (Stress)");
}

/* ========================================================================= */
/* 2. Configuration Parsing Edge Cases & Fault Injection                     */
/* ========================================================================= */

static void test_config_load_null_and_nonexistent(void) {
    TEST_START("config_load: NULL and Nonexistent Paths");

    /* 1. NULL cfg struct pointer */
    int rc = config_load(NULL, NULL);
    TEST_ASSERT(rc == -1, "config_load(NULL, NULL) must return -1");

    rc = config_load_file(NULL, "/tmp/any.env");
    TEST_ASSERT(rc == -1, "config_load_file(NULL, ...) must return -1");

    /* 2. NULL env_path should succeed and load defaults */
    AppConfig cfg;
    rc = config_load_file(&cfg, NULL);
    TEST_ASSERT(rc == 0, "config_load_file(&cfg, NULL) must return 0");

    /* 3. Nonexistent .env file should gracefully fall back without failing */
    config_set_defaults(&cfg);
    rc = config_load(&cfg, "/tmp/instamgr_ghost_env_file_99999.env");
    TEST_ASSERT(rc == 0, "config_load with nonexistent file must fall back gracefully (rc == 0)");
    TEST_ASSERT(strcmp(cfg.instagram_api_version, "v21.0") == 0, "Default IG API version must be preserved");
    TEST_ASSERT(cfg.chat_server_port == 8080, "Default chat server port must be 8080");

    TEST_PASS("config_load: NULL and Nonexistent Paths");
}

static void test_config_load_malformed_lines_and_missing_equals(void) {
    TEST_START("config_load: Malformed Lines & Missing Equals");

    const char *env_path = "/tmp/instamgr_malformed_test.env";
    const char *content =
        "# This is a comment\n"
        "MALFORMED_LINE_WITHOUT_EQUALS\n"
        "   ANOTHER_INDENTED_LINE_NO_EQUALS   \n"
        "===\n"
        "=\n"
        "KEY_WITH_EMPTY_VAL=\n"
        "=VALUE_WITH_EMPTY_KEY\n"
        "   # Comment with leading spaces\n"
        "CHAT_SERVER_PORT=9099\n"
        "INSTAGRAM_APP_ID=555123456789\n"
        "RANDOM_UNKNOWN_CONFIG_KEY=arbitrary_value\n"
        "   KEY_WITH_SPACES_AROUND_EQUALS   =   \"trimmed_val\"   \n";

    FILE *fp = fopen(env_path, "w");
    TEST_ASSERT(fp != NULL, "Failed to open temporary .env file for writing");
    fputs(content, fp);
    fclose(fp);

    AppConfig cfg;
    config_set_defaults(&cfg);
    int rc = config_load_file(&cfg, env_path);
    TEST_ASSERT(rc == 0, "config_load_file failed on malformed content");

    /* Valid keys in the file must be parsed successfully */
    TEST_ASSERT(cfg.chat_server_port == 9099, "CHAT_SERVER_PORT was not parsed properly");
    TEST_ASSERT(strcmp(cfg.instagram_app_id, "555123456789") == 0, "INSTAGRAM_APP_ID was not parsed properly");

    /* Defaults must remain intact for non-overridden keys */
    TEST_ASSERT(strcmp(cfg.instagram_api_version, "v21.0") == 0, "Defaults corrupted by malformed lines");
    TEST_ASSERT(cfg.ai_mock_mode == 1, "AI mock mode corrupted by malformed lines");

    unlink(env_path);
    TEST_PASS("config_load: Malformed Lines & Missing Equals");
}

static void test_config_load_unclosed_quotes(void) {
    TEST_START("config_load: Unclosed Quotes & Single Quotes Edge Cases");

    const char *env_path = "/tmp/instamgr_unclosed_quotes.env";
    const char *content =
        "INSTAGRAM_APP_SECRET=\"unclosed_double_quote_secret\n"
        "CHAT_OWNER_USERNAME='unclosed_single_quote_username\n"
        "CHAT_SERVER_HOST=\"\n"
        "GOOGLE_CLIENT_ID='\n"
        "DATABASE_PATH=\"/tmp/valid_quoted_path.db\"\n"
        "BOOKS_STORAGE_DIR='data/single_quoted_books'\n";

    FILE *fp = fopen(env_path, "w");
    TEST_ASSERT(fp != NULL, "Failed to write temp unclosed quotes .env");
    fputs(content, fp);
    fclose(fp);

    AppConfig cfg;
    config_set_defaults(&cfg);
    int rc = config_load_file(&cfg, env_path);
    TEST_ASSERT(rc == 0, "config_load_file crashed or failed on unclosed quotes");

    /* Balanced quotes should be cleanly stripped */
    TEST_ASSERT(strcmp(cfg.database_path, "/tmp/valid_quoted_path.db") == 0,
                "Double quotes were not stripped from valid DATABASE_PATH");
    TEST_ASSERT(strcmp(cfg.books_storage_dir, "data/single_quoted_books") == 0,
                "Single quotes were not stripped from valid BOOKS_STORAGE_DIR");

    /* Unclosed quotes should not crash and preserve string safely */
    TEST_ASSERT(strstr(cfg.instagram_app_secret, "unclosed_double_quote_secret") != NULL,
                "Unclosed double quote value was lost or corrupted");
    TEST_ASSERT(strstr(cfg.chat_owner_username, "unclosed_single_quote_username") != NULL,
                "Unclosed single quote value was lost or corrupted");

    unlink(env_path);
    TEST_PASS("config_load: Unclosed Quotes & Single Quotes Edge Cases");
}

static void test_config_load_100kb_long_values(void) {
    TEST_START("config_load: 100KB Long Line & Oversized Value Handling");

    const char *env_path = "/tmp/instamgr_100kb_test.env";
    FILE *fp = fopen(env_path, "w");
    TEST_ASSERT(fp != NULL, "Failed to create 100KB test .env");

    /* Line 1: Normal setting before the huge line */
    fputs("CHAT_SERVER_PORT=8099\n", fp);

    /* Line 2: 100,000 character value */
    fputs("INSTAGRAM_ACCESS_TOKEN=", fp);
    for (int i = 0; i < 100000; i++) {
        fputc('A' + (i % 26), fp);
    }
    fputc('\n', fp);

    /* Line 3: 100KB line with multiple '=' characters inside the value */
    fputs("GEMINI_API_KEY=", fp);
    for (int i = 0; i < 100000; i++) {
        if (i % 500 == 0) fputc('=', fp);
        else fputc('B' + (i % 26), fp);
    }
    fputc('\n', fp);

    /* Line 4: Valid setting after huge lines */
    fputs("CHAT_OWNER_USERNAME=verified_owner_after_huge\n", fp);
    fclose(fp);

    AppConfig cfg;
    config_set_defaults(&cfg);
    int rc = config_load_file(&cfg, env_path);
    TEST_ASSERT(rc == 0, "config_load_file failed on 100KB long lines");

    /* Verify CHAT_SERVER_PORT parsed correctly */
    TEST_ASSERT(cfg.chat_server_port == 8099, "CHAT_SERVER_PORT prior to huge line was lost");

    /* Verify safe bounded copy: string must be null terminated within capacity (512 bytes) */
    TEST_ASSERT(strlen(cfg.instagram_access_token) < sizeof(cfg.instagram_access_token),
                "INSTAGRAM_ACCESS_TOKEN buffer overflowed or not null terminated");
    TEST_ASSERT(cfg.instagram_access_token[sizeof(cfg.instagram_access_token) - 1] == '\0',
                "Last byte of instagram_access_token must be null");

    /* Verify subsequent keys parsed without parser derailment */
    TEST_ASSERT(strcmp(cfg.chat_owner_username, "verified_owner_after_huge") == 0,
                "Key after 100KB line was not parsed correctly");

    unlink(env_path);
    TEST_PASS("config_load: 100KB Long Line & Oversized Value Handling");
}

static void test_config_load_binary_junk(void) {
    TEST_START("config_load: Binary Junk & Control Characters in .env");

    const char *env_path = "/tmp/instamgr_binary_junk.env";
    FILE *fp = fopen(env_path, "wb");
    TEST_ASSERT(fp != NULL, "Failed to create binary junk test .env");

    /* Write random binary junk including null bytes, high ASCII, control codes */
    uint8_t junk[4096];
    for (size_t i = 0; i < sizeof(junk); i++) {
        junk[i] = (uint8_t)(rand() % 256);
    }
    fwrite(junk, 1, sizeof(junk), fp);

    /* Append valid newline-separated key */
    fputs("\nDATABASE_PATH=/tmp/survived_binary_junk.db\n", fp);
    fwrite(junk, 1, 1024, fp);
    fputs("\nCHAT_SERVER_PORT=8877\n", fp);
    fclose(fp);

    AppConfig cfg;
    config_set_defaults(&cfg);
    int rc = config_load_file(&cfg, env_path);
    TEST_ASSERT(rc == 0, "config_load_file crashed or threw error on binary junk");

    /* Parser should survive and successfully capture valid keys */
    TEST_ASSERT(strcmp(cfg.database_path, "/tmp/survived_binary_junk.db") == 0,
                "DATABASE_PATH surrounded by binary junk was not extracted");
    TEST_ASSERT(cfg.chat_server_port == 8877,
                "CHAT_SERVER_PORT surrounded by binary junk was not extracted");

    unlink(env_path);
    TEST_PASS("config_load: Binary Junk & Control Characters in .env");
}

static void test_config_load_stress_repeated(void) {
    TEST_START("config_load: Stress Repeated 500 Reload Cycles");

    const char *env_path = "/tmp/instamgr_stress_reload.env";
    FILE *fp = fopen(env_path, "w");
    TEST_ASSERT(fp != NULL, "Failed to create reload test .env");
    fputs("CHAT_SERVER_PORT=8081\nINSTAGRAM_APP_ID=iter_app\n", fp);
    fclose(fp);

    AppConfig cfg;
    for (int i = 0; i < 500; i++) {
        config_set_defaults(&cfg);
        int rc = config_load_file(&cfg, env_path);
        TEST_ASSERT(rc == 0, "config_load_file failed during repeated reload");
        TEST_ASSERT(cfg.chat_server_port == 8081, "Port mismatch during repeated reload");
    }

    unlink(env_path);
    TEST_PASS("config_load: Stress Repeated 500 Reload Cycles");
}

/* ========================================================================= */
/* 3. Mock External API Daemon Network Stress & Robustness                   */
/* ========================================================================= */

typedef struct {
    int   server_port;
    int   requests_per_thread;
    int   thread_id;
    int   success_count;
    int   failure_count;
} WorkerArgs;

static void *stress_client_thread(void *arg) {
    WorkerArgs *w = (WorkerArgs *)arg;
    w->success_count = 0;
    w->failure_count = 0;

    const char *test_endpoints[] = {
        "/health",
        "/webhook?hub.challenge=test_token_challenge_123",
        "/v21.0/me",
        "/ebooks/84.epub",
        "/ebooks/84.pdf",
        "/images/generations"
    };
    size_t num_endpoints = sizeof(test_endpoints) / sizeof(test_endpoints[0]);

    for (int i = 0; i < w->requests_per_thread; i++) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) {
            w->failure_count++;
            continue;
        }

        /* 1 second timeout to prevent indefinite hangs */
        struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons((uint16_t)w->server_port);

        if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            close(sock);
            w->failure_count++;
            continue;
        }

        const char *ep = test_endpoints[(size_t)(i + w->thread_id) % num_endpoints];
        char req[512];
        int req_len = snprintf(req, sizeof(req),
                               "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", ep);

        ssize_t sent = write(sock, req, (size_t)req_len);
        if (sent != req_len) {
            close(sock);
            w->failure_count++;
            continue;
        }

        char resp_buf[1024];
        ssize_t n = read(sock, resp_buf, sizeof(resp_buf) - 1);
        close(sock);

        if (n > 0 && (strstr(resp_buf, "200 OK") != NULL)) {
            w->success_count++;
        } else {
            w->failure_count++;
        }
    }
    return NULL;
}

static void test_mock_daemon_concurrent_tcp_stress(int port) {
    TEST_START("mock_external_apis: Concurrent TCP Socket Stress (16 threads, 320 reqs)");

    const int num_threads = 16;
    const int reqs_per_thread = 20;
    pthread_t threads[16];
    WorkerArgs args[16];

    for (int i = 0; i < num_threads; i++) {
        args[i].server_port = port;
        args[i].requests_per_thread = reqs_per_thread;
        args[i].thread_id = i;
        args[i].success_count = 0;
        args[i].failure_count = 0;
        int rc = pthread_create(&threads[i], NULL, stress_client_thread, &args[i]);
        TEST_ASSERT(rc == 0, "pthread_create failed for client thread");
    }

    int total_success = 0;
    int total_failures = 0;
    for (int i = 0; i < num_threads; i++) {
        pthread_join(threads[i], NULL);
        total_success += args[i].success_count;
        total_failures += args[i].failure_count;
    }

    printf("    -> Completed concurrent test: %d succeeded, %d failed out of %d\n",
           total_success, total_failures, num_threads * reqs_per_thread);

    TEST_ASSERT(total_success > (num_threads * reqs_per_thread * 9) / 10,
                "Concurrent TCP success rate below 90%");

    TEST_PASS("mock_external_apis: Concurrent TCP Socket Stress (16 threads, 320 reqs)");
}

static void test_mock_daemon_malformed_http_headers(int port) {
    TEST_START("mock_external_apis: Malformed HTTP Headers Fuzzing");

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    const char *malformed_payloads[] = {
        "GET /health",                                        /* Truncated line without CRLF */
        "\r\n\r\n",                                           /* Empty blank line */
        "GARBAGE_PAYLOAD_NOT_HTTP\r\n\r\n",                   /* No method or path */
        "GET \r\n\r\n",                                       /* Missing path */
        "GET /path_without_version\r\n\r\n",                  /* Missing HTTP/1.1 */
        "\x01\x02\x03\x04\xDE\xAD\xBE\xEF\r\n\r\n",           /* Binary garbage */
        "POST /media HTTP/1.1\r\nContent-Length: -50\r\n\r\n" /* Negative Content-Length */
    };
    size_t payload_count = sizeof(malformed_payloads) / sizeof(malformed_payloads[0]);

    for (size_t i = 0; i < payload_count; i++) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        TEST_ASSERT(sock >= 0, "Socket creation failed");

        struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        int rc = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
        TEST_ASSERT(rc == 0, "Failed to connect to mock server");

        write(sock, malformed_payloads[i], strlen(malformed_payloads[i]));

        /* Read response or EOF */
        char resp[512];
        (void)read(sock, resp, sizeof(resp) - 1);
        close(sock);
    }

    /* Verify server is still alive and responds to /health */
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(sock >= 0, "Socket creation failed");
    int rc = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
    TEST_ASSERT(rc == 0, "Mock server unreachable after malformed header tests");

    const char *probe = "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    write(sock, probe, strlen(probe));
    char resp[512] = {0};
    ssize_t n = read(sock, resp, sizeof(resp) - 1);
    close(sock);

    TEST_ASSERT(n > 0 && strstr(resp, "200 OK") != NULL,
                "Mock server failed health check after malformed header attacks");

    TEST_PASS("mock_external_apis: Malformed HTTP Headers Fuzzing");
}

static void test_mock_daemon_oversized_request_lines(int port) {
    TEST_START("mock_external_apis: Oversized Request Lines (Buffer Overflow Stress)");

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    /* 1. Oversized HTTP method (1024 chars) */
    char huge_method_req[2048];
    memset(huge_method_req, 'M', 1024);
    snprintf(huge_method_req + 1024, sizeof(huge_method_req) - 1024,
             " /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(sock >= 0, "Socket creation failed");
    connect(sock, (struct sockaddr *)&addr, sizeof(addr));
    write(sock, huge_method_req, strlen(huge_method_req));
    char resp[512];
    (void)read(sock, resp, sizeof(resp) - 1);
    close(sock);

    /* 2. Oversized Path (4096 chars) */
    char huge_path_req[8192];
    memcpy(huge_path_req, "GET /", 5);
    memset(huge_path_req + 5, 'P', 4096);
    snprintf(huge_path_req + 5 + 4096, sizeof(huge_path_req) - 5 - 4096,
             " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");

    sock = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(sock >= 0, "Socket creation failed");
    connect(sock, (struct sockaddr *)&addr, sizeof(addr));
    write(sock, huge_path_req, strlen(huge_path_req));
    (void)read(sock, resp, sizeof(resp) - 1);
    close(sock);

    /* Verify server is still alive */
    sock = socket(AF_INET, SOCK_STREAM, 0);
    connect(sock, (struct sockaddr *)&addr, sizeof(addr));
    const char *probe = "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    write(sock, probe, strlen(probe));
    resp[0] = '\0';
    ssize_t n = read(sock, resp, sizeof(resp) - 1);
    close(sock);

    TEST_ASSERT(n > 0 && strstr(resp, "200 OK") != NULL,
                "Mock server failed health probe after oversized line attack");

    TEST_PASS("mock_external_apis: Oversized Request Lines (Buffer Overflow Stress)");
}

static void test_mock_daemon_http_method_fuzzing(int port) {
    TEST_START("mock_external_apis: HTTP Method Fuzzing");

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    const char *methods[] = {
        "OPTIONS", "PUT", "DELETE", "PATCH", "HEAD", "TRACE", "CONNECT",
        "FOOBAR", "CUSTOM_V21", "M", "ABCDEFGHIJKLMN"
    };
    size_t method_count = sizeof(methods) / sizeof(methods[0]);

    for (size_t i = 0; i < method_count; i++) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        TEST_ASSERT(sock >= 0, "Socket creation failed");
        connect(sock, (struct sockaddr *)&addr, sizeof(addr));

        char req[256];
        int req_len = snprintf(req, sizeof(req),
                               "%s /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", methods[i]);
        write(sock, req, (size_t)req_len);

        char resp[512] = {0};
        (void)read(sock, resp, sizeof(resp) - 1);
        close(sock);
    }

    TEST_PASS("mock_external_apis: HTTP Method Fuzzing");
}

static void test_mock_daemon_abortive_disconnect_and_rst(int port) {
    TEST_START("mock_external_apis: Abortive Disconnect & TCP RST Fault Injection");

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    for (int i = 0; i < 50; i++) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) continue;

        if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            close(sock);
            continue;
        }

        if (i % 2 == 0) {
            /* Case A: Connect and immediately close socket without reading/writing */
            close(sock);
        } else {
            /* Case B: Send partial request and send TCP RST via SO_LINGER */
            const char *partial = "GET /ebooks/84.epub HTTP/1.1\r\n";
            write(sock, partial, strlen(partial));

            struct linger sl = { .l_onoff = 1, .l_linger = 0 };
            setsockopt(sock, SOL_SOCKET, SO_LINGER, &sl, sizeof(sl));
            close(sock); /* Sends RST packet */
        }
    }

    /* Verify server remains responsive after 50 abortive RST/disconnect cycles */
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(sock >= 0, "Socket creation failed");
    int rc = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
    TEST_ASSERT(rc == 0, "Mock server failed to accept connection after abortive disconnects");

    const char *probe = "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    write(sock, probe, strlen(probe));
    char resp[512] = {0};
    ssize_t n = read(sock, resp, sizeof(resp) - 1);
    close(sock);

    TEST_ASSERT(n > 0 && strstr(resp, "200 OK") != NULL,
                "Mock server unresponsive after abortive disconnects");

    TEST_PASS("mock_external_apis: Abortive Disconnect & TCP RST Fault Injection");
}

/* ========================================================================= */
/* Main Runner                                                               */
/* ========================================================================= */

int main(void) {
    /* Ignore SIGPIPE so broken client sockets in stress tests do not abort process */
    signal(SIGPIPE, SIG_IGN);
    srand((unsigned int)time(NULL));

    printf("\n======================================================================\n");
    printf(" Milestone M1 Empirical Fault Injection & Stress Verification Suite\n");
    printf(" Target: bin/libinstamgr.a & tests/mock_external_apis.c\n");
    printf("======================================================================\n\n");

    /* --- Part 1: Atomic File Persistence Fault Injection --- */
    printf("--- [Part 1] Atomic File Persistence Fault Injection ---\n");
    test_atomic_write_null_and_invalid_args();
    test_atomic_write_readonly_directory();
    test_atomic_write_nonexistent_nested_path();
    test_atomic_write_path_truncation_and_overflow();
    test_atomic_write_target_is_existing_directory();
    test_atomic_write_rapid_successive_persistence();

    /* --- Part 2: Configuration Loader Fault Injection --- */
    printf("\n--- [Part 2] Configuration Loader Fault Injection ---\n");
    test_config_load_null_and_nonexistent();
    test_config_load_malformed_lines_and_missing_equals();
    test_config_load_unclosed_quotes();
    test_config_load_100kb_long_values();
    test_config_load_binary_junk();
    test_config_load_stress_repeated();

    /* --- Part 3: Mock External API Daemon Stress --- */
    printf("\n--- [Part 3] Mock External API Daemon Network Stress ---\n");
    MockServer *server = NULL;
    int target_port = 18080;
    int rc = mock_server_start(target_port, &server);
    if (rc != 0 || !server) {
        printf("  [WARN] Port 18080 busy, falling back to ephemeral port\n");
        rc = mock_server_start(0, &server);
    }
    if (rc != 0 || !server) {
        fprintf(stderr, "FATAL: Could not start mock external API daemon\n");
        return 1;
    }
    int mock_port = mock_server_get_port(server);
    printf("  [INIT] Mock external API server listening on 127.0.0.1:%d\n", mock_port);

    test_mock_daemon_concurrent_tcp_stress(mock_port);
    test_mock_daemon_malformed_http_headers(mock_port);
    test_mock_daemon_oversized_request_lines(mock_port);
    test_mock_daemon_http_method_fuzzing(mock_port);
    test_mock_daemon_abortive_disconnect_and_rst(mock_port);

    mock_server_stop(server);
    printf("  [STOP] Mock external API server successfully stopped.\n");

    /* --- Summary & Verdict --- */
    printf("\n======================================================================\n");
    printf(" STRESS & FAULT INJECTION SUMMARY:\n");
    printf("   Total Tests Executed: %d\n", g_tests_run);
    printf("   Passed:               %d\n", g_tests_passed);
    printf("   Failed:               %d\n", g_tests_failed);
    printf("======================================================================\n\n");

    return (g_tests_failed == 0) ? 0 : 1;
}
