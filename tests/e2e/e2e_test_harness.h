/**
 * @file e2e_test_harness.h
 * @brief Opaque-Box E2E Test Harness, Assertion Framework & Mock Server Header.
 */

#ifndef E2E_TEST_HARNESS_H
#define E2E_TEST_HARNESS_H

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sqlite3.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Terminal Colors */
#define COLOR_RESET   "\033[0m"
#define COLOR_RED     "\033[1;31m"
#define COLOR_GREEN   "\033[1;32m"
#define COLOR_YELLOW  "\033[1;33m"
#define COLOR_BLUE    "\033[1;34m"
#define COLOR_MAGENTA "\033[1;35m"
#define COLOR_CYAN    "\033[1;36m"
#define COLOR_WHITE   "\033[1;37m"

typedef int (*E2ETestFn)(void);

typedef struct {
    char        id[32];
    char        name[128];
    int         tier;
    E2ETestFn   func;
    int         passed;
    double      duration_ms;
    char        failure_msg[512];
    char        file[128];
    int         line;
} E2ETestCase;

extern char g_e2e_last_error[512];
extern char g_e2e_last_file[128];
extern int  g_e2e_last_line;

/* Assertion helper functions */
int e2e_assert_str_eq_impl(const char *actual, const char *expected,
                           const char *expr_act, const char *expr_exp,
                           const char *file, int line);

int e2e_assert_str_contains_impl(const char *haystack, const char *needle,
                                const char *expr_hay, const char *expr_ndl,
                                const char *file, int line);

int e2e_assert_long_eq_impl(long actual, long expected,
                           const char *expr_act, const char *expr_exp,
                           const char *file, int line);

#define E2E_ASSERT(expr, msg) do { \
    if (!(expr)) { \
        snprintf(g_e2e_last_error, sizeof(g_e2e_last_error), "ASSERTION FAILED: %s (%s)", #expr, msg); \
        snprintf(g_e2e_last_file, sizeof(g_e2e_last_file), "%s", __FILE__); \
        g_e2e_last_line = __LINE__; \
        return 0; \
    } \
} while (0)

#define E2E_ASSERT_EQ(actual, expected, fmt) do { \
    if ((actual) != (expected)) { \
        snprintf(g_e2e_last_error, sizeof(g_e2e_last_error), \
                 "ASSERTION FAILED: %s == %s", #actual, #expected); \
        snprintf(g_e2e_last_file, sizeof(g_e2e_last_file), "%s", __FILE__); \
        g_e2e_last_line = __LINE__; \
        return 0; \
    } \
} while (0)

#define E2E_ASSERT_LONG_EQ(actual, expected) do { \
    if (!e2e_assert_long_eq_impl((long)(actual), (long)(expected), #actual, #expected, __FILE__, __LINE__)) { \
        return 0; \
    } \
} while (0)

#define E2E_ASSERT_STR_EQ(actual, expected) do { \
    if (!e2e_assert_str_eq_impl((const char *)(actual), (const char *)(expected), #actual, #expected, __FILE__, __LINE__)) { \
        return 0; \
    } \
} while (0)

#define E2E_ASSERT_STR_CONTAINS(haystack, needle) do { \
    if (!e2e_assert_str_contains_impl((const char *)(haystack), (const char *)(needle), #haystack, #needle, __FILE__, __LINE__)) { \
        return 0; \
    } \
} while (0)

#define E2E_ASSERT_NOT_NULL(ptr) do { \
    if ((ptr) == NULL) { \
        snprintf(g_e2e_last_error, sizeof(g_e2e_last_error), "ASSERTION FAILED: pointer %s is NULL", #ptr); \
        snprintf(g_e2e_last_file, sizeof(g_e2e_last_file), "%s", __FILE__); \
        g_e2e_last_line = __LINE__; \
        return 0; \
    } \
} while (0)

/* Test Registration & Runner API */
void e2e_register_test(int tier, const char *id, const char *name, E2ETestFn func);
int  e2e_run_suite(int tier_filter, const char *json_report_path);

void register_tier1_feature_tests(void);
void register_tier2_boundary_tests(void);
void register_tier3_combination_tests(void);
void register_tier4_scenario_tests(void);

/* HTTP Client Helpers (libcurl) */
int e2e_http_get(const char *url, const char **headers, int num_headers,
                 char *res_body, size_t max_res, long *status_code);

int e2e_http_post(const char *url, const char **headers, int num_headers,
                  const char *req_body, char *res_body, size_t max_res, long *status_code);

int e2e_http_post_binary(const char *url, const char **headers, int num_headers,
                         const void *req_data, size_t req_len,
                         char *res_body, size_t max_res, long *status_code);

/* Cryptographic Helpers (OpenSSL) */
void e2e_hmac_sha256_hex(const char *key, const char *data, size_t data_len, char *hex_out);
int  e2e_sha256_file(const char *path, char *hex_out);
int  e2e_generate_rs256_jwt(const char *client_email, const char *sub, const char *scope,
                            char *jwt_out, size_t max_len);

/* Embedded Mock External API Server */
#define MOCK_SERVER_DEFAULT_PORT 18080

int  e2e_start_mock_server(int port);
void e2e_stop_mock_server(void);
int  e2e_mock_server_get_port(void);

int  e2e_mock_get_messages_sent_count(void);
int  e2e_mock_get_books_downloaded_count(void);
int  e2e_mock_get_play_books_uploaded_count(void);
int  e2e_mock_get_ai_prompts_count(void);
int  e2e_mock_get_posts_published_count(void);
void e2e_mock_reset_counters(void);
void e2e_mock_set_24h_window_expired(int expired);
void e2e_mock_set_publish_should_fail(int fail_flag);

/* SQLite3 & Persistent State Verification Helpers */
int e2e_db_create_test_schema(const char *db_path, sqlite3 **out_db);
int e2e_db_exec(sqlite3 *db, const char *sql);
int e2e_db_scalar_int(sqlite3 *db, const char *sql, int default_val);
int e2e_db_scalar_str(sqlite3 *db, const char *sql, char *out_buf, size_t max_len);

#ifdef __cplusplus
}
#endif

#endif /* E2E_TEST_HARNESS_H */
