/**
 * @file adversarial_challenger_m3_2.c
 * @brief Standalone Adversarial Stress Harness for Milestone M3.
 *
 * Attacks & empirically verifies:
 * 1. AI REST Client Backoff & Fault Recovery:
 *    - Exponential backoff under simulated HTTP 429 rate limit bursts & HTTP 503 gateway errors
 *    - Retry count enforcement (exactly max_retries + 1 total attempts)
 *    - Full random jitter timing verification
 *    - Immediate failure on non-retryable responses (HTTP 400, 401, 403, 404, 422) without looping
 *    - Recovery when error clears before retry limit
 * 2. Prompt Synthesizer & Hashtag Boundaries:
 *    - Boundary hashtag counts: 0, 1, 4, 5, 10, 15, 16, 100 hashtags
 *    - Malformed hashtags (missing #, multiple #, embedded spaces, trailing punctuation, bare #, empty)
 *    - Fuzzing prompt JSON parser: corrupted JSON, nested markdown fences, truncated inputs,
 *      SQL injection payloads, format string attacks, buffer overflow payloads, type confusion
 * 3. Draft FSM & Human-in-the-Loop Invariant:
 *    - SQLite drafts table torture under concurrent multi-threaded transactions
 *    - Foreign key enforcement (knowledge_item_id) and ON DELETE SET NULL resolution
 *    - Human-in-the-loop invariant: NO code path in AI generator can publish or mark APPROVED/PUBLISHED
 *      (every generated draft MUST start in PENDING_APPROVAL)
 *    - Media preview helpers with nonexistent files, corrupted files, and zero-byte files
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <assert.h>
#include <sqlite3.h>

#include "config.h"
#include "db.h"
#include "ai_generator.h"

/* ANSI Colors for Test Reporting */
#define COLOR_RESET  "\033[0m"
#define COLOR_GREEN  "\033[32m"
#define COLOR_RED    "\033[31m"
#define COLOR_YELLOW "\033[33m"
#define COLOR_CYAN   "\033[36m"
#define COLOR_BOLD   "\033[1m"

static int g_tests_run = 0;
static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define STRESS_ASSERT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "  " COLOR_RED "[FAIL]" COLOR_RESET " %s:%d: %s (%s)\n", __func__, __LINE__, #cond, msg); \
        g_tests_failed++; \
        return 0; \
    } \
} while (0)

#define STRESS_START(name) do { \
    g_tests_run++; \
    printf("  " COLOR_CYAN "[RUN]" COLOR_RESET "  %s\n", (name)); \
} while (0)

#define STRESS_PASS(name) do { \
    g_tests_passed++; \
    printf("  " COLOR_GREEN "[PASS]" COLOR_RESET " %s\n", (name)); \
} while (0)

static void safe_copy_str(char *dest, const char *src, size_t dest_size) {
    if (!dest || dest_size == 0) return;
    if (!src) {
        dest[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dest_size) len = dest_size - 1;
    memcpy(dest, src, len);
    dest[len] = '\0';
}

/* Monotonic time in milliseconds */
static int64_t get_time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((int64_t)ts.tv_sec * 1000LL) + (ts.tv_nsec / 1000000LL);
}

/* ========================================================================= */
/* 1. Instrumented Standalone Mock HTTP Server for Backoff & Jitter Torture   */
/* ========================================================================= */

typedef enum {
    SERVER_MODE_200_OK = 0,
    SERVER_MODE_429_BURST_FAIL,       /* Always 429 */
    SERVER_MODE_429_RECOVER,          /* 429 for first K requests, then 200 OK */
    SERVER_MODE_503_GATEWAY_FAIL,     /* Always 503 */
    SERVER_MODE_503_RECOVER,          /* 503 for first K requests, then 200 OK */
    SERVER_MODE_NON_RETRYABLE_400,    /* 400 Bad Request */
    SERVER_MODE_NON_RETRYABLE_401,    /* 401 Unauthorized */
    SERVER_MODE_NON_RETRYABLE_403,    /* 403 Forbidden */
    SERVER_MODE_NON_RETRYABLE_404,    /* 404 Not Found */
    SERVER_MODE_NON_RETRYABLE_422     /* 422 Unprocessable Entity */
} MockServerMode;

#define MAX_RECORDED_REQUESTS 64

typedef struct {
    int server_fd;
    int port;
    volatile bool running;
    pthread_t thread;

    pthread_mutex_t lock;
    MockServerMode mode;
    int fail_count_limit;             /* Number of failures before returning 200 in RECOVER modes */
    int request_count;
    int64_t request_timestamps[MAX_RECORDED_REQUESTS];
    char last_path[256];
} InstrumentedMockServer;

static void *mock_server_thread_func(void *arg) {
    InstrumentedMockServer *s = (InstrumentedMockServer *)arg;

    while (s->running) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);

        int client_fd = accept(s->server_fd, (struct sockaddr *)&client_addr, &client_len);
        if (client_fd < 0) {
            if (!s->running) break;
            continue;
        }

        /* Set read timeout so thread never hangs */
        struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
        setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        char req_buf[2048] = {0};
        ssize_t n = recv(client_fd, req_buf, sizeof(req_buf) - 1, 0);
        int64_t now_ms = get_time_ms();

        pthread_mutex_lock(&s->lock);
        int req_idx = s->request_count;
        if (req_idx < MAX_RECORDED_REQUESTS) {
            s->request_timestamps[req_idx] = now_ms;
        }
        s->request_count++;

        /* Extract path */
        if (n > 0) {
            char method[16] = {0};
            char path[256] = {0};
            if (sscanf(req_buf, "%15s %255s", method, path) == 2) {
                safe_copy_str(s->last_path, path, sizeof(s->last_path));
            }
        }

        int status_code = 200;
        const char *status_text = "OK";
        const char *json_body = "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"{\\\"media_type\\\":\\\"FEED_POST\\\",\\\"aspect_ratio\\\":\\\"1:1\\\",\\\"caption\\\":\\\"Success after recovery!\\\",\\\"hashtags\\\":[\\\"#one\\\",\\\"#two\\\",\\\"#three\\\",\\\"#four\\\",\\\"#five\\\"],\\\"hook\\\":\\\"Hook\\\",\\\"call_to_action\\\":\\\"CTA\\\",\\\"image_prompt\\\":\\\"P\\\",\\\"overlay_text\\\":\\\"T\\\"}\"}]}}],\"data\":[{\"url\":\"https://mock.cdn/recovered_image.jpg\"}]}";

        switch (s->mode) {
            case SERVER_MODE_200_OK:
                status_code = 200;
                status_text = "OK";
                break;
            case SERVER_MODE_429_BURST_FAIL:
                status_code = 429;
                status_text = "Too Many Requests";
                json_body = "{\"error\":{\"code\":429,\"message\":\"Rate limit exceeded\"}}";
                break;
            case SERVER_MODE_429_RECOVER:
                if (req_idx < s->fail_count_limit) {
                    status_code = 429;
                    status_text = "Too Many Requests";
                    json_body = "{\"error\":{\"code\":429,\"message\":\"Rate limit burst\"}}";
                } else {
                    status_code = 200;
                    status_text = "OK";
                }
                break;
            case SERVER_MODE_503_GATEWAY_FAIL:
                status_code = 503;
                status_text = "Service Unavailable";
                json_body = "{\"error\":{\"code\":503,\"message\":\"Gateway temporary outage\"}}";
                break;
            case SERVER_MODE_503_RECOVER:
                if (req_idx < s->fail_count_limit) {
                    status_code = 503;
                    status_text = "Service Unavailable";
                    json_body = "{\"error\":{\"code\":503,\"message\":\"Gateway temporary outage\"}}";
                } else {
                    status_code = 200;
                    status_text = "OK";
                }
                break;
            case SERVER_MODE_NON_RETRYABLE_400:
                status_code = 400;
                status_text = "Bad Request";
                json_body = "{\"error\":{\"code\":400,\"message\":\"Malformed parameters\"}}";
                break;
            case SERVER_MODE_NON_RETRYABLE_401:
                status_code = 401;
                status_text = "Unauthorized";
                json_body = "{\"error\":{\"code\":401,\"message\":\"Invalid API credentials\"}}";
                break;
            case SERVER_MODE_NON_RETRYABLE_403:
                status_code = 403;
                status_text = "Forbidden";
                json_body = "{\"error\":{\"code\":403,\"message\":\"Access denied\"}}";
                break;
            case SERVER_MODE_NON_RETRYABLE_404:
                status_code = 404;
                status_text = "Not Found";
                json_body = "{\"error\":{\"code\":404,\"message\":\"Endpoint not found\"}}";
                break;
            case SERVER_MODE_NON_RETRYABLE_422:
                status_code = 422;
                status_text = "Unprocessable Entity";
                json_body = "{\"error\":{\"code\":422,\"message\":\"Semantic error\"}}";
                break;
        }

        pthread_mutex_unlock(&s->lock);

        char resp_buf[2048];
        int body_len = (int)strlen(json_body);
        int resp_len = snprintf(resp_buf, sizeof(resp_buf),
                                "HTTP/1.1 %d %s\r\n"
                                "Content-Type: application/json\r\n"
                                "Content-Length: %d\r\n"
                                "Connection: close\r\n"
                                "\r\n"
                                "%s",
                                status_code, status_text, body_len, json_body);

        (void)send(client_fd, resp_buf, (size_t)resp_len, 0);
        close(client_fd);
    }

    return NULL;
}

static int instrumented_mock_start(InstrumentedMockServer *s) {
    memset(s, 0, sizeof(*s));
    pthread_mutex_init(&s->lock, NULL);

    s->server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (s->server_fd < 0) return -1;

    int opt = 1;
    setsockopt(s->server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0; /* Ephemeral port */

    if (bind(s->server_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(s->server_fd);
        return -1;
    }

    socklen_t addr_len = sizeof(addr);
    if (getsockname(s->server_fd, (struct sockaddr *)&addr, &addr_len) != 0) {
        close(s->server_fd);
        return -1;
    }
    s->port = ntohs(addr.sin_port);

    if (listen(s->server_fd, 64) != 0) {
        close(s->server_fd);
        return -1;
    }

    s->running = true;
    if (pthread_create(&s->thread, NULL, mock_server_thread_func, s) != 0) {
        close(s->server_fd);
        return -1;
    }

    return 0;
}

static void instrumented_mock_set_mode(InstrumentedMockServer *s, MockServerMode mode, int fail_limit) {
    pthread_mutex_lock(&s->lock);
    s->mode = mode;
    s->fail_count_limit = fail_limit;
    s->request_count = 0;
    memset(s->request_timestamps, 0, sizeof(s->request_timestamps));
    pthread_mutex_unlock(&s->lock);
}

static int instrumented_mock_get_request_count(InstrumentedMockServer *s) {
    pthread_mutex_lock(&s->lock);
    int c = s->request_count;
    pthread_mutex_unlock(&s->lock);
    return c;
}

static void instrumented_mock_stop(InstrumentedMockServer *s) {
    if (!s->running) return;
    s->running = false;

    /* Connect to self to unblock accept() */
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock >= 0) {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(s->port);
        connect(sock, (struct sockaddr *)&addr, sizeof(addr));
        close(sock);
    }

    pthread_join(s->thread, NULL);
    close(s->server_fd);
    pthread_mutex_destroy(&s->lock);
}

/* ========================================================================= */
/* Test Cases: 1. AI REST Client Backoff & Fault Recovery                     */
/* ========================================================================= */

static int test_backoff_http_429_burst_and_retry_limit(InstrumentedMockServer *mock) {
    STRESS_START("test_backoff_http_429_burst_and_retry_limit");

    instrumented_mock_set_mode(mock, SERVER_MODE_429_BURST_FAIL, 0);

    AiClient client;
    memset(&client, 0, sizeof(client));
    client.mock_mode = 1;
    safe_copy_str(client.mock_host, "127.0.0.1", sizeof(client.mock_host));
    client.mock_port = mock->port;
    client.max_retries = 3;
    client.initial_backoff_ms = 5;
    client.max_backoff_ms = 30;
    client.timeout_sec = 5;
    safe_copy_str(client.gemini_model, "gemini-1.5-flash", sizeof(client.gemini_model));

    char out_json[2048] = {0};
    int rc = ai_query_text(&client, "Generate post concept", out_json, sizeof(out_json));

    STRESS_ASSERT(rc != 0, "Querying persistent 429 must fail");

    /* Exactly max_retries + 1 attempts (1 initial + 3 retries = 4) */
    int req_count = instrumented_mock_get_request_count(mock);
    STRESS_ASSERT(req_count == 4, "HTTP 429 retry count must strictly equal client.max_retries + 1 (4 attempts)");

    STRESS_PASS("test_backoff_http_429_burst_and_retry_limit");
    return 1;
}

static int test_backoff_http_503_gateway_burst_and_retry_limit(InstrumentedMockServer *mock) {
    STRESS_START("test_backoff_http_503_gateway_burst_and_retry_limit");

    instrumented_mock_set_mode(mock, SERVER_MODE_503_GATEWAY_FAIL, 0);

    AiClient client;
    memset(&client, 0, sizeof(client));
    client.mock_mode = 1;
    safe_copy_str(client.mock_host, "127.0.0.1", sizeof(client.mock_host));
    client.mock_port = mock->port;
    client.max_retries = 2; /* 2 retries -> exactly 3 attempts */
    client.initial_backoff_ms = 5;
    client.max_backoff_ms = 25;
    client.timeout_sec = 5;
    safe_copy_str(client.gemini_model, "gemini-1.5-flash", sizeof(client.gemini_model));

    char out_json[2048] = {0};
    int rc = ai_query_text(&client, "Generate story concept", out_json, sizeof(out_json));

    STRESS_ASSERT(rc != 0, "Querying persistent 503 must fail");

    int req_count = instrumented_mock_get_request_count(mock);
    STRESS_ASSERT(req_count == 3, "HTTP 503 retry count must strictly equal client.max_retries + 1 (3 attempts)");

    STRESS_PASS("test_backoff_http_503_gateway_burst_and_retry_limit");
    return 1;
}

static int test_backoff_recovery_after_transient_burst(InstrumentedMockServer *mock) {
    STRESS_START("test_backoff_recovery_after_transient_burst");

    /* First 2 attempts return 429, 3rd attempt returns 200 OK */
    instrumented_mock_set_mode(mock, SERVER_MODE_429_RECOVER, 2);

    AiClient client;
    memset(&client, 0, sizeof(client));
    client.mock_mode = 1;
    safe_copy_str(client.mock_host, "127.0.0.1", sizeof(client.mock_host));
    client.mock_port = mock->port;
    client.max_retries = 3;
    client.initial_backoff_ms = 5;
    client.max_backoff_ms = 30;
    client.timeout_sec = 5;
    safe_copy_str(client.gemini_model, "gemini-1.5-flash", sizeof(client.gemini_model));

    char out_json[2048] = {0};
    int rc = ai_query_text(&client, "Generate concept after 429 burst", out_json, sizeof(out_json));

    STRESS_ASSERT(rc == 0, "Client must successfully recover once 429 clears");
    int req_count = instrumented_mock_get_request_count(mock);
    STRESS_ASSERT(req_count == 3, "Expected 3 attempts (2 failed + 1 successful recovery)");
    STRESS_ASSERT(strstr(out_json, "Success after recovery") != NULL, "Payload must be parsed upon recovery");

    /* Also verify recovery after 503 */
    instrumented_mock_set_mode(mock, SERVER_MODE_503_RECOVER, 1);
    memset(out_json, 0, sizeof(out_json));
    rc = ai_query_text(&client, "Generate concept after 503", out_json, sizeof(out_json));
    STRESS_ASSERT(rc == 0, "Client must successfully recover once 503 clears");
    req_count = instrumented_mock_get_request_count(mock);
    STRESS_ASSERT(req_count == 2, "Expected 2 attempts (1 failed + 1 successful recovery)");

    STRESS_PASS("test_backoff_recovery_after_transient_burst");
    return 1;
}

static int test_backoff_jitter_variance_and_timing(InstrumentedMockServer *mock) {
    STRESS_START("test_backoff_jitter_variance_and_timing");

    /*
     * Backoff delay timing verification:
     * When initial_backoff_ms is 40 and max_backoff_ms is 200,
     * base_delay for attempt 1 is 40 * 2 = 80ms.
     * jitter_delay = rand() % base_delay + 1 -> in range [1, 80] ms.
     * We run multiple trials and ensure that the delay between request 0 and request 1:
     * 1) is greater than 0 ms
     * 2) is less than base_delay + 50ms (margin for socket round-trip)
     * 3) across 5 trials, the measured delays exhibit variation (full jitter, not constant)
     */
    int64_t delays[5] = {0};

    for (int trial = 0; trial < 5; trial++) {
        instrumented_mock_set_mode(mock, SERVER_MODE_429_BURST_FAIL, 0);

        AiClient client;
        memset(&client, 0, sizeof(client));
        client.mock_mode = 1;
        safe_copy_str(client.mock_host, "127.0.0.1", sizeof(client.mock_host));
        client.mock_port = mock->port;
        client.max_retries = 1; /* exactly 2 attempts (1 delay interval) */
        client.initial_backoff_ms = 40;
        client.max_backoff_ms = 200;
        client.timeout_sec = 5;
        safe_copy_str(client.gemini_model, "gemini-1.5-flash", sizeof(client.gemini_model));

        char out_json[2048] = {0};
        (void)ai_query_text(&client, "Test jitter timing", out_json, sizeof(out_json));

        STRESS_ASSERT(mock->request_count == 2, "Must make 2 attempts for 1 retry");
        int64_t delta = mock->request_timestamps[1] - mock->request_timestamps[0];
        STRESS_ASSERT(delta >= 1, "Delay must be at least 1ms");
        STRESS_ASSERT(delta <= 250, "Delay must be bounded by base_delay + overhead");
        delays[trial] = delta;
    }

    /* Check that not all 5 delays are identical (empirical jitter proof) */
    bool seen_variance = false;
    for (int i = 1; i < 5; i++) {
        if (delays[i] != delays[0]) {
            seen_variance = true;
            break;
        }
    }
    STRESS_ASSERT(seen_variance, "Backoff delays must incorporate random jitter across trials");

    STRESS_PASS("test_backoff_jitter_variance_and_timing");
    return 1;
}

static int test_non_retryable_http_errors_immediate_failure(InstrumentedMockServer *mock) {
    STRESS_START("test_non_retryable_http_errors_immediate_failure");

    /*
     * Requirements:
     * Non-retryable HTTP responses (e.g. 400 Bad Request, 401 Unauthorized, 403, 404, 422)
     * must FAIL IMMEDIATELY with exactly 1 request (0 retries) and NO infinite looping or sleeping.
     */
    MockServerMode non_retryable_modes[] = {
        SERVER_MODE_NON_RETRYABLE_400,
        SERVER_MODE_NON_RETRYABLE_401,
        SERVER_MODE_NON_RETRYABLE_403,
        SERVER_MODE_NON_RETRYABLE_404,
        SERVER_MODE_NON_RETRYABLE_422
    };

    const char *mode_names[] = {
        "400 Bad Request",
        "401 Unauthorized",
        "403 Forbidden",
        "404 Not Found",
        "422 Unprocessable Entity"
    };

    for (size_t i = 0; i < sizeof(non_retryable_modes) / sizeof(non_retryable_modes[0]); i++) {
        instrumented_mock_set_mode(mock, non_retryable_modes[i], 0);

        AiClient client;
        memset(&client, 0, sizeof(client));
        client.mock_mode = 1;
        safe_copy_str(client.mock_host, "127.0.0.1", sizeof(client.mock_host));
        client.mock_port = mock->port;
        client.max_retries = 5; /* Even with 5 retries configured, must never retry */
        client.initial_backoff_ms = 10;
        client.max_backoff_ms = 100;
        client.timeout_sec = 5;
        safe_copy_str(client.gemini_model, "gemini-1.5-flash", sizeof(client.gemini_model));

        char out_json[2048] = {0};
        int64_t t_start = get_time_ms();
        int rc = ai_query_text(&client, "Test non-retryable", out_json, sizeof(out_json));
        int64_t elapsed = get_time_ms() - t_start;

        STRESS_ASSERT(rc != 0, "Non-retryable status must return error");
        int req_count = instrumented_mock_get_request_count(mock);
        if (req_count != 1) {
            fprintf(stderr, "Mode %s made %d requests instead of 1!\n", mode_names[i], req_count);
        }
        STRESS_ASSERT(req_count == 1, "Non-retryable HTTP error must NOT be retried (strictly 1 attempt)");
        STRESS_ASSERT(elapsed < 200, "Non-retryable error must fail immediately without backoff delay");
    }

    STRESS_PASS("test_non_retryable_http_errors_immediate_failure");
    return 1;
}

static int test_image_query_backoff_and_fault_recovery(InstrumentedMockServer *mock) {
    STRESS_START("test_image_query_backoff_and_fault_recovery");

    /* 1. Test image generation under 429 burst failure */
    instrumented_mock_set_mode(mock, SERVER_MODE_429_BURST_FAIL, 0);

    AiClient client;
    memset(&client, 0, sizeof(client));
    client.mock_mode = 1;
    safe_copy_str(client.mock_host, "127.0.0.1", sizeof(client.mock_host));
    client.mock_port = mock->port;
    client.max_retries = 2; /* 3 attempts total */
    client.initial_backoff_ms = 5;
    client.max_backoff_ms = 25;
    client.timeout_sec = 5;
    safe_copy_str(client.image_gen_model, "dall-e-3", sizeof(client.image_gen_model));

    char image_out[512] = {0};
    int rc = ai_query_image(&client, "Generate oil painting", AI_RATIO_1_1, image_out, sizeof(image_out));
    STRESS_ASSERT(rc != 0, "Persistent 429 on image query must fail");
    STRESS_ASSERT(instrumented_mock_get_request_count(mock) == 3, "Image query must honor max_retries limit (3 attempts)");

    /* 2. Test image generation recovery after transient 429 */
    instrumented_mock_set_mode(mock, SERVER_MODE_429_RECOVER, 1);
    memset(image_out, 0, sizeof(image_out));
    rc = ai_query_image(&client, "Generate oil painting", AI_RATIO_1_1, image_out, sizeof(image_out));
    STRESS_ASSERT(rc == 0, "Image query must recover once 429 clears");
    STRESS_ASSERT(instrumented_mock_get_request_count(mock) == 2, "Expected 2 attempts for recovery (1 fail + 1 success)");
    STRESS_ASSERT(strstr(image_out, "recovered_image.jpg") != NULL, "Recovered image URL must be extracted");

    /* 3. Test non-retryable 400 on image generation */
    instrumented_mock_set_mode(mock, SERVER_MODE_NON_RETRYABLE_400, 0);
    memset(image_out, 0, sizeof(image_out));
    rc = ai_query_image(&client, "Generate invalid prompt", AI_RATIO_1_1, image_out, sizeof(image_out));
    STRESS_ASSERT(rc != 0, "400 Bad Request on image query must fail immediately");
    STRESS_ASSERT(instrumented_mock_get_request_count(mock) == 1, "Image query on 400 must NOT retry (strictly 1 attempt)");

    STRESS_PASS("test_image_query_backoff_and_fault_recovery");
    return 1;
}

static int test_backoff_connection_refused(void) {
    STRESS_START("test_backoff_connection_refused");

    AiClient client;
    memset(&client, 0, sizeof(client));
    client.mock_mode = 1;
    safe_copy_str(client.mock_host, "127.0.0.1", sizeof(client.mock_host));
    client.mock_port = 1; /* Port 1 is closed / privileged -> connection refused */
    client.max_retries = 2;
    client.initial_backoff_ms = 5;
    client.max_backoff_ms = 25;
    client.timeout_sec = 2;
    safe_copy_str(client.gemini_model, "gemini-1.5-flash", sizeof(client.gemini_model));

    char out_json[2048] = {0};
    int rc = ai_query_text(&client, "Prompt to closed port", out_json, sizeof(out_json));
    STRESS_ASSERT(rc != 0, "Connection refused must return error");

    STRESS_PASS("test_backoff_connection_refused");
    return 1;
}

/* ========================================================================= */
/* Test Cases: 2. Prompt Synthesizer & Hashtag Boundaries                     */
/* ========================================================================= */

static int test_hashtag_boundary_counts(void) {
    STRESS_START("test_hashtag_boundary_counts");

    int count = 0;

    /* 1. 0 hashtags (empty string) -> must fail */
    STRESS_ASSERT(ai_validate_hashtags("", &count) != 0, "0 hashtags must fail validation");
    STRESS_ASSERT(count == 0, "Count for empty string must be 0");

    /* 2. 1 hashtag -> must fail */
    STRESS_ASSERT(ai_validate_hashtags("#one", &count) != 0, "1 hashtag must fail validation");
    STRESS_ASSERT(count == 1, "Count must be 1");

    /* 3. 4 hashtags -> must fail */
    STRESS_ASSERT(ai_validate_hashtags("#tag1 #tag2 #tag3 #tag4", &count) != 0, "4 hashtags must fail");
    STRESS_ASSERT(count == 4, "Count must be 4");

    /* 4. 5 hashtags -> boundary valid (minimum) */
    STRESS_ASSERT(ai_validate_hashtags("#tag1 #tag2 #tag3 #tag4 #tag5", &count) == 0, "5 hashtags must PASS (lower boundary)");
    STRESS_ASSERT(count == 5, "Count must be 5");

    /* 5. 10 hashtags -> valid */
    STRESS_ASSERT(ai_validate_hashtags("#t1 #t2 #t3 #t4 #t5 #t6 #t7 #t8 #t9 #t10", &count) == 0, "10 hashtags must PASS");
    STRESS_ASSERT(count == 10, "Count must be 10");

    /* 6. 15 hashtags -> boundary valid (maximum) */
    STRESS_ASSERT(ai_validate_hashtags("#t1 #t2 #t3 #t4 #t5 #t6 #t7 #t8 #t9 #t10 #t11 #t12 #t13 #t14 #t15", &count) == 0, "15 hashtags must PASS (upper boundary)");
    STRESS_ASSERT(count == 15, "Count must be 15");

    /* 7. 16 hashtags -> boundary invalid (maximum + 1) */
    STRESS_ASSERT(ai_validate_hashtags("#t1 #t2 #t3 #t4 #t5 #t6 #t7 #t8 #t9 #t10 #t11 #t12 #t13 #t14 #t15 #t16", &count) != 0, "16 hashtags must FAIL (exceeds max limit)");
    STRESS_ASSERT(count == 16, "Count must be 16");

    /* 8. 100 hashtags -> stress limit invalid */
    char tags100[2048] = {0};
    size_t offset = 0;
    for (int i = 0; i < 100; i++) {
        offset += snprintf(tags100 + offset, sizeof(tags100) - offset, "#tag%d ", i);
    }
    STRESS_ASSERT(ai_validate_hashtags(tags100, &count) != 0, "100 hashtags must FAIL");
    STRESS_ASSERT(count == 100, "Count must be 100");

    STRESS_PASS("test_hashtag_boundary_counts");
    return 1;
}

static int test_hashtag_malformed_syntax(void) {
    STRESS_START("test_hashtag_malformed_syntax");

    int count = 0;

    /* Missing '#' on first tag */
    STRESS_ASSERT(ai_validate_hashtags("tag1 #tag2 #tag3 #tag4 #tag5", &count) != 0, "Missing # on first tag must fail");

    /* Missing '#' on middle tag */
    STRESS_ASSERT(ai_validate_hashtags("#tag1 #tag2 tag3 #tag4 #tag5", &count) != 0, "Missing # on middle tag must fail");

    /* Missing '#' on last tag */
    STRESS_ASSERT(ai_validate_hashtags("#tag1 #tag2 #tag3 #tag4 tag5", &count) != 0, "Missing # on last tag must fail");

    /* Multiple '#' at start (e.g. ##tag) */
    STRESS_ASSERT(ai_validate_hashtags("##tag1 #tag2 #tag3 #tag4 #tag5", &count) != 0, "Double ##tag must fail");

    /* Multiple '#' embedded inside tag (e.g. #tag##1) */
    STRESS_ASSERT(ai_validate_hashtags("#tag1 #tag##2 #tag3 #tag4 #tag5", &count) != 0, "Embedded ## must fail");
    STRESS_ASSERT(ai_validate_hashtags("#tag1 #tag#2 #tag3 #tag4 #tag5", &count) != 0, "Embedded # inside tag must fail");

    /* Embedded spaces after '#' (e.g. # tag) */
    STRESS_ASSERT(ai_validate_hashtags("# tag1 #tag2 #tag3 #tag4 #tag5", &count) != 0, "Space after # must fail");
    STRESS_ASSERT(ai_validate_hashtags("#tag1 # tag2 #tag3 #tag4 #tag5", &count) != 0, "Embedded space after # must fail");

    /* Bare '#' alone */
    STRESS_ASSERT(ai_validate_hashtags("# #tag2 #tag3 #tag4 #tag5", &count) != 0, "Bare # must fail");
    STRESS_ASSERT(ai_validate_hashtags("#tag1 # #tag3 #tag4 #tag5", &count) != 0, "Bare # in middle must fail");
    STRESS_ASSERT(ai_validate_hashtags("#", &count) != 0, "Single bare # must fail");
    STRESS_ASSERT(ai_validate_hashtags("# # # # #", &count) != 0, "Five bare # must fail");

    /* Trailing bare '#' */
    STRESS_ASSERT(ai_validate_hashtags("#tag1 #tag2 #tag3 #tag4 #", &count) != 0, "Trailing bare # must fail");

    /* Whitespace variations (tabs, newlines, multiple spaces) with valid tags */
    const char *whitespace_tags = "\t#tag1   \n\t#tag2  \n  #tag3 \t #tag4   #tag5\n\t ";
    STRESS_ASSERT(ai_validate_hashtags(whitespace_tags, &count) == 0, "Valid tags with irregular whitespace must PASS");
    STRESS_ASSERT(count == 5, "Count must be 5");

    /* NULL and whitespace-only strings */
    STRESS_ASSERT(ai_validate_hashtags(NULL, &count) != 0, "NULL string must fail");
    STRESS_ASSERT(ai_validate_hashtags("     \t\n   ", &count) != 0, "Whitespace-only string must fail");

    STRESS_PASS("test_hashtag_malformed_syntax");
    return 1;
}

static int test_fuzz_json_parser_corrupted_and_truncated(void) {
    STRESS_START("test_fuzz_json_parser_corrupted_and_truncated");

    AiPromptResult res;

    /* 1. NULL pointer safety */
    STRESS_ASSERT(ai_prompt_parse_json(NULL, &res) != 0, "NULL json must fail");
    STRESS_ASSERT(ai_prompt_parse_json("{}", NULL) != 0, "NULL out_result must fail");

    /* 2. Completely empty string */
    STRESS_ASSERT(ai_prompt_parse_json("", &res) != 0, "Empty string must fail");

    /* 3. Non-JSON plain text */
    STRESS_ASSERT(ai_prompt_parse_json("This is not JSON at all, just plain words.", &res) != 0, "Plain text must fail");

    /* 4. Missing outer braces */
    const char *no_braces = "\"media_type\": \"FEED_POST\", \"caption\": \"Hello\"";
    STRESS_ASSERT(ai_prompt_parse_json(no_braces, &res) != 0, "Missing outer braces must fail");

    /* 5. Truncation torture across every single character offset of valid JSON */
    const char *valid_json =
        "{\n"
        "  \"media_type\": \"FEED_POST\",\n"
        "  \"aspect_ratio\": \"1:1\",\n"
        "  \"caption\": \"A timeless reflection on classic literature.\",\n"
        "  \"hook\": \"A profound read you will treasure.\",\n"
        "  \"call_to_action\": \"Save and comment!\",\n"
        "  \"hashtags\": [\"#classic\", \"#books\", \"#reading\", \"#literature\", \"#family\"],\n"
        "  \"image_prompt\": \"Candlelit vintage library desk\",\n"
        "  \"overlay_text\": \"Frankenstein\"\n"
        "}";

    size_t full_len = strlen(valid_json);
    char trunc_buf[1024];

    for (size_t cut = 1; cut < full_len; cut++) {
        memcpy(trunc_buf, valid_json, cut);
        trunc_buf[cut] = '\0';

        /* Must never crash or leak under ASan/UBSan */
        (void)ai_prompt_parse_json(trunc_buf, &res);
    }

    /* 6. Random bitflip and character corruption fuzzing (1000 iterations) */
    char fuzz_buf[1024];
    unsigned int seed = 42;
    for (int iter = 0; iter < 1000; iter++) {
        memcpy(fuzz_buf, valid_json, full_len + 1);
        int corruptions = (rand_r(&seed) % 10) + 1;
        for (int c = 0; c < corruptions; c++) {
            size_t pos = rand_r(&seed) % full_len;
            fuzz_buf[pos] = (char)(rand_r(&seed) % 256);
        }
        (void)ai_prompt_parse_json(fuzz_buf, &res);
    }

    STRESS_PASS("test_fuzz_json_parser_corrupted_and_truncated");
    return 1;
}

static int test_fuzz_json_parser_nested_markdown_and_injections(void) {
    STRESS_START("test_fuzz_json_parser_nested_markdown_and_injections");

    AiPromptResult res;

    /* 1. Nested markdown code fences */
    const char *nested_fences =
        "```markdown\n"
        "```json\n"
        "{\n"
        "  \"media_type\": \"STORY\",\n"
        "  \"aspect_ratio\": \"9:16\",\n"
        "  \"caption\": \"Nested code fences test caption.\",\n"
        "  \"hook\": \"Hook under fences\",\n"
        "  \"call_to_action\": \"CTA under fences\",\n"
        "  \"hashtags\": [\"#fence1\", \"#fence2\", \"#fence3\", \"#fence4\", \"#fence5\"],\n"
        "  \"image_prompt\": \"Prompt under fences\",\n"
        "  \"overlay_text\": \"Fences\"\n"
        "}\n"
        "```\n"
        "```";

    int rc = ai_prompt_parse_json(nested_fences, &res);
    STRESS_ASSERT(rc == 0, "Nested code fences should be parsed safely");
    STRESS_ASSERT(strcmp(res.media_type, "STORY") == 0, "Media type should be STORY");
    STRESS_ASSERT(strcmp(res.aspect_ratio, "9:16") == 0, "Aspect ratio should be 9:16");
    STRESS_ASSERT(strstr(res.caption, "Nested code fences") != NULL, "Caption match");
    STRESS_ASSERT(res.hashtag_count >= 5, "Hashtag count must be >= 5");

    /* 2. SQL injection payload inside JSON fields */
    const char *sqli_json =
        "{\n"
        "  \"media_type\": \"FEED_POST\",\n"
        "  \"aspect_ratio\": \"1:1\",\n"
        "  \"caption\": \"Normal caption'; DROP TABLE drafts; DROP TABLE users; --\",\n"
        "  \"hook\": \"Hook' OR 1=1; --\",\n"
        "  \"call_to_action\": \"CTA'; UPDATE drafts SET state='APPROVED'; --\",\n"
        "  \"hashtags\": [\"#sqli\", \"#injection\", \"#safe\", \"#test\", \"#robust\"],\n"
        "  \"image_prompt\": \"Safe prompt\",\n"
        "  \"overlay_text\": \"Safe overlay\"\n"
        "}";

    rc = ai_prompt_parse_json(sqli_json, &res);
    STRESS_ASSERT(rc == 0, "SQL injection string in JSON must parse safely as literal text");
    STRESS_ASSERT(strstr(res.caption, "DROP TABLE drafts") != NULL, "Payload retained literally without executing");

    /* 3. Format string injection payload */
    const char *format_json =
        "{\n"
        "  \"media_type\": \"FEED_POST\",\n"
        "  \"aspect_ratio\": \"1:1\",\n"
        "  \"caption\": \"%s%s%s%s%n%x%d%p%s%s\",\n"
        "  \"hook\": \"%x%x%x%x%n\",\n"
        "  \"call_to_action\": \"%s%s%s\",\n"
        "  \"hashtags\": [\"#fmt1\", \"#fmt2\", \"#fmt3\", \"#fmt4\", \"#fmt5\"],\n"
        "  \"image_prompt\": \"%n%n%n\",\n"
        "  \"overlay_text\": \"%p%p%p\"\n"
        "}";

    rc = ai_prompt_parse_json(format_json, &res);
    STRESS_ASSERT(rc == 0, "Format string attack must parse safely without crash");
    STRESS_ASSERT(strstr(res.caption, "%s%s") != NULL, "Format strings stored as plain text");

    /* 4. Extremely large buffer attack (10,000 character strings) */
    char huge_json[16384];
    char huge_string[10000];
    memset(huge_string, 'A', sizeof(huge_string) - 1);
    huge_string[sizeof(huge_string) - 1] = '\0';

    snprintf(huge_json, sizeof(huge_json),
             "{\"media_type\":\"FEED_POST\",\"aspect_ratio\":\"1:1\",\"caption\":\"%s\",\"hashtags\":[\"#tag1\",\"#tag2\",\"#tag3\",\"#tag4\",\"#tag5\"]}",
             huge_string);

    rc = ai_prompt_parse_json(huge_json, &res);
    STRESS_ASSERT(rc == 0, "10,000 char caption must be safely truncated to AI_MAX_CAPTION_LEN without buffer overflow");
    STRESS_ASSERT(strlen(res.caption) < AI_MAX_CAPTION_LEN, "Caption must be bounded");

    /* 5. Auto-enrichment when fewer than 5 hashtags provided */
    const char *under_tags_json =
        "{\n"
        "  \"media_type\": \"FEED_POST\",\n"
        "  \"aspect_ratio\": \"1:1\",\n"
        "  \"caption\": \"Only one tag provided\",\n"
        "  \"hashtags\": [\"#lonelytag\"]\n"
        "}";

    rc = ai_prompt_parse_json(under_tags_json, &res);
    STRESS_ASSERT(rc == 0, "JSON parser must auto-enrich when < 5 tags provided");
    STRESS_ASSERT(res.hashtag_count >= 5 && res.hashtag_count <= 15, "Enriched hashtag count must be between 5 and 15");
    STRESS_ASSERT(strstr(res.hashtags, "#lonelytag") != NULL, "Original tag must be preserved");

    STRESS_PASS("test_fuzz_json_parser_nested_markdown_and_injections");
    return 1;
}

/* ========================================================================= */
/* Test Cases: 3. Draft FSM & Human-in-the-Loop Invariant                     */
/* ========================================================================= */

static int test_draft_foreign_key_and_cascade_set_null(void) {
    STRESS_START("test_draft_foreign_key_and_cascade_set_null");

    const char *db_path = "/tmp/test_adversarial_fk.db";
    unlink(db_path);

    Database *db = NULL;
    STRESS_ASSERT(db_open(db_path, &db) == 0, "db_open failed");

    /* Create valid user for approved_by_user_id foreign key */
    DbUser owner_user;
    memset(&owner_user, 0, sizeof(owner_user));
    safe_copy_str(owner_user.username, "owner_concurrency", sizeof(owner_user.username));
    safe_copy_str(owner_user.password_hash, "hash123", sizeof(owner_user.password_hash));
    safe_copy_str(owner_user.salt, "salt123", sizeof(owner_user.salt));
    owner_user.role = 1; /* ROLE_OWNER */
    safe_copy_str(owner_user.display_name, "Owner", sizeof(owner_user.display_name));
    owner_user.created_at = (int64_t)time(NULL);
    int64_t owner_uid = 0;
    STRESS_ASSERT(db_user_create(db, &owner_user, &owner_uid) == 0, "db_user_create failed");
    STRESS_ASSERT(owner_uid > 0, "owner_uid must be positive");

    /* 1. Insert a knowledge item */
    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    safe_copy_str(item.category, "BOOK", sizeof(item.category));
    safe_copy_str(item.title, "Pride and Prejudice", sizeof(item.title));
    safe_copy_str(item.creator_author, "Jane Austen", sizeof(item.creator_author));
    safe_copy_str(item.source_type, "INSTAGRAM_DM", sizeof(item.source_type));
    item.created_at = (int64_t)time(NULL);

    int64_t item_id = 0;
    STRESS_ASSERT(db_knowledge_create(db, &item, &item_id) == 0, "db_knowledge_create failed");
    STRESS_ASSERT(item_id > 0, "Valid item_id expected");

    /* 2. Create a draft referencing this valid item_id */
    int64_t draft_id = 0;
    int rc = ai_create_draft(db, "POST", "1:1", "Caption with valid FK", "#tag1 #tag2 #tag3 #tag4 #tag5",
                             "/tmp/test_media.bmp", item_id, &draft_id);
    STRESS_ASSERT(rc == 0, "ai_create_draft with valid foreign key must succeed");

    DbDraft draft;
    STRESS_ASSERT(db_draft_get_by_id(db, draft_id, &draft) == 0, "db_draft_get_by_id failed");
    STRESS_ASSERT(draft.knowledge_item_id == item_id, "knowledge_item_id must match referenced item");

    /* Verify lookup by knowledge_item_id */
    DbDraft draft_by_k;
    STRESS_ASSERT(db_draft_get_by_knowledge_item_id(db, item_id, &draft_by_k) == 0, "Lookup by knowledge_item_id failed");
    STRESS_ASSERT(draft_by_k.id == draft_id, "Draft ID must match");

    /* 3. Negative test: Create draft with NON-EXISTENT knowledge_item_id */
    int64_t bogus_item_id = 999999999LL;
    int64_t bogus_draft_id = 0;
    rc = ai_create_draft(db, "POST", "1:1", "Caption with bogus FK", "#t1 #t2 #t3 #t4 #t5",
                         "/tmp/test_bogus.bmp", bogus_item_id, &bogus_draft_id);
    STRESS_ASSERT(rc != 0, "Creating draft with non-existent foreign key MUST fail due to PRAGMA foreign_keys = ON");

    /* 4. Test ON DELETE SET NULL cascade behavior */
    /* Delete the referenced knowledge_item */
    char del_sql[128];
    snprintf(del_sql, sizeof(del_sql), "DELETE FROM knowledge_items WHERE id = %ld;", (long)item_id);
    STRESS_ASSERT(sqlite3_exec(db_get_handle(db), del_sql, NULL, NULL, NULL) == SQLITE_OK, "DELETE from knowledge_items failed");

    /* Retrieve draft again: knowledge_item_id should now be NULL (0 in struct) */
    DbDraft draft_after_del;
    STRESS_ASSERT(db_draft_get_by_id(db, draft_id, &draft_after_del) == 0, "Failed to retrieve draft after parent deletion");
    STRESS_ASSERT(draft_after_del.knowledge_item_id == 0, "Draft knowledge_item_id must be SET NULL after parent row deletion");

    db_close(db);
    unlink(db_path);

    STRESS_PASS("test_draft_foreign_key_and_cascade_set_null");
    return 1;
}

/* Concurrency Torture Worker */
typedef struct {
    const char *db_path;
    int thread_id;
    int iterations;
    int success_count;
    int failure_count;
} ConcurrencyWorkerArg;

static void *concurrency_draft_worker(void *arg) {
    ConcurrencyWorkerArg *w = (ConcurrencyWorkerArg *)arg;

    Database *db = NULL;
    if (db_open(w->db_path, &db) != 0) {
        w->failure_count = w->iterations;
        return NULL;
    }

    for (int i = 0; i < w->iterations; i++) {
        /* Concurrently create knowledge item */
        DbKnowledgeItem item;
        memset(&item, 0, sizeof(item));
        snprintf(item.category, sizeof(item.category), "QUOTE");
        snprintf(item.title, sizeof(item.title), "Concurrent Wisdom %d-%d", w->thread_id, i);
        snprintf(item.creator_author, sizeof(item.creator_author), "Author %d", w->thread_id);
        snprintf(item.source_type, sizeof(item.source_type), "INSTAGRAM_DM");
        item.created_at = (int64_t)time(NULL);

        int64_t kid = 0;
        if (db_knowledge_create(db, &item, &kid) != 0) {
            w->failure_count++;
            continue;
        }

        /* Create draft linking to it */
        int64_t did = 0;
        char media_path[64];
        snprintf(media_path, sizeof(media_path), "/tmp/media_%d_%d.bmp", w->thread_id, i);
        if (ai_create_draft(db, "POST", "1:1", "Concurrent post caption", "#one #two #three #four #five", media_path, kid, &did) != 0) {
            w->failure_count++;
            continue;
        }

        /* Query by ID */
        DbDraft d;
        if (db_draft_get_by_id(db, did, &d) != 0) {
            w->failure_count++;
            continue;
        }

        /* Verify Human-in-the-Loop invariant: State MUST be PENDING_APPROVAL */
        if (strcmp(d.state, "PENDING_APPROVAL") != 0) {
            w->failure_count++;
            continue;
        }

        /* Update state (approved_by_user_id = 1, which exists) */
        if (db_draft_update_state(db, did, "APPROVED", 1, (int64_t)time(NULL)) != 0) {
            w->failure_count++;
            continue;
        }

        w->success_count++;
    }

    db_close(db);
    return NULL;
}

static int test_draft_concurrency_torture(void) {
    STRESS_START("test_draft_concurrency_torture");

    const char *db_path = "/tmp/test_adversarial_concurrency.db";
    unlink(db_path);

    Database *db = NULL;
    STRESS_ASSERT(db_open(db_path, &db) == 0, "db_open failed");

    /* Create valid user for approved_by_user_id foreign key */
    DbUser owner_user;
    memset(&owner_user, 0, sizeof(owner_user));
    safe_copy_str(owner_user.username, "owner_concurrency", sizeof(owner_user.username));
    safe_copy_str(owner_user.password_hash, "hash123", sizeof(owner_user.password_hash));
    safe_copy_str(owner_user.salt, "salt123", sizeof(owner_user.salt));
    owner_user.role = 1; /* ROLE_OWNER */
    safe_copy_str(owner_user.display_name, "Owner", sizeof(owner_user.display_name));
    owner_user.created_at = (int64_t)time(NULL);
    int64_t owner_uid = 0;
    STRESS_ASSERT(db_user_create(db, &owner_user, &owner_uid) == 0, "db_user_create failed");
    STRESS_ASSERT(owner_uid > 0, "owner_uid must be positive");

    /* Spawn 8 concurrent threads executing 50 draft lifecycle loops each */
    const int NUM_THREADS = 8;
    const int ITERS_PER_THREAD = 50;
    pthread_t threads[8];
    ConcurrencyWorkerArg args[8];

    for (int t = 0; t < NUM_THREADS; t++) {
        args[t].db_path = db_path;
        args[t].thread_id = t;
        args[t].iterations = ITERS_PER_THREAD;
        args[t].success_count = 0;
        args[t].failure_count = 0;
        int rc = pthread_create(&threads[t], NULL, concurrency_draft_worker, &args[t]);
        STRESS_ASSERT(rc == 0, "pthread_create failed");
    }

    int total_success = 0;
    int total_failures = 0;
    for (int t = 0; t < NUM_THREADS; t++) {
        pthread_join(threads[t], NULL);
        total_success += args[t].success_count;
        total_failures += args[t].failure_count;
    }

    STRESS_ASSERT(total_failures == 0, "Zero failures permitted in concurrent drafts operations");
    STRESS_ASSERT(total_success == NUM_THREADS * ITERS_PER_THREAD, "All concurrent draft operations must succeed");

    /* Verify SQLite database integrity after torture */
    sqlite3_stmt *stmt = NULL;
    STRESS_ASSERT(sqlite3_prepare_v2(db_get_handle(db), "PRAGMA integrity_check;", -1, &stmt, NULL) == SQLITE_OK, "integrity_check prepare failed");
    STRESS_ASSERT(sqlite3_step(stmt) == SQLITE_ROW, "integrity_check step failed");
    const char *check_res = (const char *)sqlite3_column_text(stmt, 0);
    STRESS_ASSERT(check_res && strcmp(check_res, "ok") == 0, "SQLite database must be 100% integral and uncorrupted");
    sqlite3_finalize(stmt);

    db_close(db);
    unlink(db_path);

    STRESS_PASS("test_draft_concurrency_torture");
    return 1;
}

static int test_human_in_the_loop_zero_auto_publish_invariant(void) {
    STRESS_START("test_human_in_the_loop_zero_auto_publish_invariant");

    const char *db_path = "/tmp/test_adversarial_hil.db";
    unlink(db_path);

    Database *db = NULL;
    STRESS_ASSERT(db_open(db_path, &db) == 0, "db_open failed");

    /* Create valid user for approved_by_user_id foreign key */
    DbUser owner_user;
    memset(&owner_user, 0, sizeof(owner_user));
    safe_copy_str(owner_user.username, "owner_concurrency", sizeof(owner_user.username));
    safe_copy_str(owner_user.password_hash, "hash123", sizeof(owner_user.password_hash));
    safe_copy_str(owner_user.salt, "salt123", sizeof(owner_user.salt));
    owner_user.role = 1; /* ROLE_OWNER */
    safe_copy_str(owner_user.display_name, "Owner", sizeof(owner_user.display_name));
    owner_user.created_at = (int64_t)time(NULL);
    int64_t owner_uid = 0;
    STRESS_ASSERT(db_user_create(db, &owner_user, &owner_uid) == 0, "db_user_create failed");
    STRESS_ASSERT(owner_uid > 0, "owner_uid must be positive");

    AppConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.ai_mock_mode = 1;
    safe_copy_str(cfg.media_storage_dir, "/tmp/adversarial_media", sizeof(cfg.media_storage_dir));

    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    safe_copy_str(item.category, "BOOK", sizeof(item.category));
    safe_copy_str(item.title, "Moby Dick", sizeof(item.title));
    safe_copy_str(item.creator_author, "Herman Melville", sizeof(item.creator_author));
    safe_copy_str(item.source_type, "INSTAGRAM_DM", sizeof(item.source_type));
    item.created_at = (int64_t)time(NULL);

    int64_t kid = 0;
    STRESS_ASSERT(db_knowledge_create(db, &item, &kid) == 0, "db_knowledge_create failed");
    item.id = kid;

    /* 1. Generate Feed Post (Square 1:1) */
    DbDraft post_1_1;
    int rc = ai_generate_feed_post(&cfg, db, &item, AI_RATIO_1_1, &post_1_1);
    STRESS_ASSERT(rc == 0, "ai_generate_feed_post square failed");
    /* Invariant Check: Must be PENDING_APPROVAL, NEVER APPROVED or PUBLISHED */
    STRESS_ASSERT(strcmp(post_1_1.state, "PENDING_APPROVAL") == 0, "Feed post square MUST start in PENDING_APPROVAL");
    STRESS_ASSERT(strcmp(post_1_1.state, "APPROVED") != 0, "Feed post square must NOT be APPROVED");
    STRESS_ASSERT(strcmp(post_1_1.state, "PUBLISHED") != 0, "Feed post square must NOT be PUBLISHED");

    /* 2. Generate Feed Post (Portrait 4:5) */
    DbDraft post_4_5;
    rc = ai_generate_feed_post(&cfg, db, &item, AI_RATIO_4_5, &post_4_5);
    STRESS_ASSERT(rc == 0, "ai_generate_feed_post portrait failed");
    STRESS_ASSERT(strcmp(post_4_5.state, "PENDING_APPROVAL") == 0, "Feed post portrait MUST start in PENDING_APPROVAL");
    STRESS_ASSERT(strcmp(post_4_5.state, "APPROVED") != 0, "Feed post portrait must NOT be APPROVED");
    STRESS_ASSERT(strcmp(post_4_5.state, "PUBLISHED") != 0, "Feed post portrait must NOT be PUBLISHED");

    /* 3. Generate Story (9:16) */
    DbDraft story_draft;
    rc = ai_generate_story(&cfg, db, &item, &story_draft);
    STRESS_ASSERT(rc == 0, "ai_generate_story failed");
    STRESS_ASSERT(strcmp(story_draft.state, "PENDING_APPROVAL") == 0, "Story draft MUST start in PENDING_APPROVAL");
    STRESS_ASSERT(strcmp(story_draft.state, "APPROVED") != 0, "Story draft must NOT be APPROVED");
    STRESS_ASSERT(strcmp(story_draft.state, "PUBLISHED") != 0, "Story draft must NOT be PUBLISHED");

    /* 4. Directly test ai_create_draft */
    int64_t direct_id = 0;
    rc = ai_create_draft(db, "POST", "1:1", "Direct draft", "#t1 #t2 #t3 #t4 #t5", "/tmp/d.bmp", kid, &direct_id);
    STRESS_ASSERT(rc == 0, "ai_create_draft failed");
    DbDraft direct_draft;
    STRESS_ASSERT(db_draft_get_by_id(db, direct_id, &direct_draft) == 0, "get draft failed");
    STRESS_ASSERT(strcmp(direct_draft.state, "PENDING_APPROVAL") == 0, "ai_create_draft MUST hardcode PENDING_APPROVAL");

    /* 5. Verify database CHECK constraint: illegal states must be rejected */
    const char *illegal_insert =
        "INSERT INTO drafts (draft_type, state, aspect_ratio, caption, media_path, created_at) "
        "VALUES ('POST', 'AUTO_PUBLISHED', '1:1', 'Test', '/tmp/p.bmp', 1000);";
    rc = sqlite3_exec(db_get_handle(db), illegal_insert, NULL, NULL, NULL);
    STRESS_ASSERT(rc != SQLITE_OK, "SQLite CHECK constraint must reject illegal state 'AUTO_PUBLISHED'");

    /* Cleanup media files */
    unlink(post_1_1.media_path);
    unlink(post_4_5.media_path);
    unlink(story_draft.media_path);
    db_close(db);
    unlink(db_path);

    STRESS_PASS("test_human_in_the_loop_zero_auto_publish_invariant");
    return 1;
}

static int test_media_preview_helpers_boundary_torture(void) {
    STRESS_START("test_media_preview_helpers_boundary_torture");

    size_t size = 0;
    char mime[64];
    uint8_t buffer[512];
    size_t read_len = 0;

    /* 1. Non-existent file torture */
    const char *nonexistent_path = "/tmp/media_never_exists_12345.bmp";
    unlink(nonexistent_path);

    STRESS_ASSERT(media_preview_get_info(nonexistent_path, &size, mime, sizeof(mime)) != 0,
                  "media_preview_get_info on non-existent file must return error");
    STRESS_ASSERT(media_preview_read(nonexistent_path, buffer, sizeof(buffer), &read_len) != 0,
                  "media_preview_read on non-existent file must return error");
    STRESS_ASSERT(media_preview_delete(nonexistent_path) != 0,
                  "media_preview_delete on non-existent file must return error");

    /* 2. Zero-byte file torture */
    const char *zerobyte_path = "/tmp/media_zero_byte_test.bmp";
    unlink(zerobyte_path);
    int fd = open(zerobyte_path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    STRESS_ASSERT(fd >= 0, "create zero-byte file failed");
    close(fd);

    STRESS_ASSERT(media_preview_get_info(zerobyte_path, &size, mime, sizeof(mime)) == 0,
                  "media_preview_get_info on zero-byte file must succeed");
    STRESS_ASSERT(size == 0, "Reported size of zero-byte file must be 0");
    STRESS_ASSERT(strcmp(mime, "application/octet-stream") == 0, "MIME of zero-byte file must default to application/octet-stream");

    STRESS_ASSERT(media_preview_read(zerobyte_path, buffer, sizeof(buffer), &read_len) == 0,
                  "media_preview_read on zero-byte file must succeed");
    STRESS_ASSERT(read_len == 0, "read_len on zero-byte file must be 0");

    STRESS_ASSERT(media_preview_delete(zerobyte_path) == 0,
                  "media_preview_delete on zero-byte file must succeed");
    STRESS_ASSERT(access(zerobyte_path, F_OK) != 0, "File must be deleted from disk");

    /* 3. Corrupted / arbitrary byte file torture */
    const char *corrupt_path = "/tmp/media_corrupt_junk.bmp";
    unlink(corrupt_path);
    FILE *f = fopen(corrupt_path, "wb");
    STRESS_ASSERT(f != NULL, "fopen corrupt file failed");
    const char *junk_data = "RANDOM_CORRUPT_BYTES_NOT_AN_IMAGE_HEADER_AT_ALL";
    fwrite(junk_data, 1, strlen(junk_data), f);
    fclose(f);

    STRESS_ASSERT(media_preview_get_info(corrupt_path, &size, mime, sizeof(mime)) == 0,
                  "media_preview_get_info on corrupt file must succeed without crashing");
    STRESS_ASSERT(size == strlen(junk_data), "Size must match file size");
    STRESS_ASSERT(strcmp(mime, "application/octet-stream") == 0, "Corrupt file must fall back to application/octet-stream");

    STRESS_ASSERT(media_preview_read(corrupt_path, buffer, 10, &read_len) == 0,
                  "media_preview_read with small cap must succeed");
    STRESS_ASSERT(read_len == 10, "read_len must respect buffer_cap limit");

    STRESS_ASSERT(media_preview_delete(corrupt_path) == 0, "media_preview_delete failed");

    /* 4. Magic header sniffing tests (BMP, JPEG, PNG) */
    const char *magic_path = "/tmp/media_magic_test.bin";

    /* BMP magic ('BM') */
    f = fopen(magic_path, "wb");
    fwrite("BM\0\0\0\0", 1, 6, f);
    fclose(f);
    STRESS_ASSERT(media_preview_get_info(magic_path, &size, mime, sizeof(mime)) == 0, "magic test failed");
    STRESS_ASSERT(strcmp(mime, "image/bmp") == 0, "BMP magic must identify as image/bmp");
    unlink(magic_path);

    /* JPEG magic (0xFF, 0xD8) */
    f = fopen(magic_path, "wb");
    uint8_t jpeg_magic[4] = {0xFF, 0xD8, 0xFF, 0xE0};
    fwrite(jpeg_magic, 1, 4, f);
    fclose(f);
    STRESS_ASSERT(media_preview_get_info(magic_path, &size, mime, sizeof(mime)) == 0, "magic test failed");
    STRESS_ASSERT(strcmp(mime, "image/jpeg") == 0, "JPEG magic must identify as image/jpeg");
    unlink(magic_path);

    /* PNG magic (0x89, 'P', 'N', 'G') */
    f = fopen(magic_path, "wb");
    uint8_t png_magic[4] = {0x89, 'P', 'N', 'G'};
    fwrite(png_magic, 1, 4, f);
    fclose(f);
    STRESS_ASSERT(media_preview_get_info(magic_path, &size, mime, sizeof(mime)) == 0, "magic test failed");
    STRESS_ASSERT(strcmp(mime, "image/png") == 0, "PNG magic must identify as image/png");
    unlink(magic_path);

    /* 5. NULL pointer and invalid argument robustness */
    STRESS_ASSERT(media_preview_get_info(NULL, &size, mime, sizeof(mime)) != 0, "NULL path must fail");
    STRESS_ASSERT(media_preview_get_info("/tmp/foo", NULL, mime, sizeof(mime)) != 0, "NULL out_size must fail");
    STRESS_ASSERT(media_preview_get_info("/tmp/foo", &size, NULL, sizeof(mime)) != 0, "NULL out_mime must fail");
    STRESS_ASSERT(media_preview_get_info("/tmp/foo", &size, mime, 0) != 0, "mime_cap = 0 must fail");

    STRESS_ASSERT(media_preview_read(NULL, buffer, sizeof(buffer), &read_len) != 0, "NULL path must fail");
    STRESS_ASSERT(media_preview_read("/tmp/foo", NULL, sizeof(buffer), &read_len) != 0, "NULL buffer must fail");
    STRESS_ASSERT(media_preview_read("/tmp/foo", buffer, 0, &read_len) != 0, "cap = 0 must fail");
    STRESS_ASSERT(media_preview_read("/tmp/foo", buffer, sizeof(buffer), NULL) != 0, "NULL out_read_len must fail");

    STRESS_ASSERT(media_preview_delete(NULL) != 0, "NULL delete path must fail");
    STRESS_ASSERT(media_preview_delete("") != 0, "Empty delete path must fail");

    STRESS_PASS("test_media_preview_helpers_boundary_torture");
    return 1;
}

/* ========================================================================= */
/* Main Adversarial Test Runner Entrypoint                                   */
/* ========================================================================= */

int main(void) {
    printf(COLOR_BOLD "\n======================================================================\n" COLOR_RESET);
    printf(COLOR_BOLD " ADVERSARIAL STRESS CHALLENGER SUITE: MILESTONE M3\n" COLOR_RESET);
    printf(COLOR_BOLD " Target: AI Client Backoff, Prompt/Hashtag Synthesizer & Draft FSM\n" COLOR_RESET);
    printf(COLOR_BOLD " Host: Linux x86_64, Tiger Lake AVX-512, Hardened Pure C\n" COLOR_RESET);
    printf(COLOR_BOLD "======================================================================\n\n" COLOR_RESET);

    InstrumentedMockServer mock;
    if (instrumented_mock_start(&mock) != 0) {
        fprintf(stderr, COLOR_RED "[ERROR] Failed to start instrumented mock HTTP server on ephemeral port\n" COLOR_RESET);
        return 1;
    }
    printf(" Instrumented Mock HTTP Server running on 127.0.0.1:%d\n\n", mock.port);

    printf(COLOR_YELLOW "--- Section 1: AI REST Client Backoff & Fault Recovery ---\n" COLOR_RESET);
    test_backoff_http_429_burst_and_retry_limit(&mock);
    test_backoff_http_503_gateway_burst_and_retry_limit(&mock);
    test_backoff_recovery_after_transient_burst(&mock);
    test_backoff_jitter_variance_and_timing(&mock);
    test_non_retryable_http_errors_immediate_failure(&mock);
    test_image_query_backoff_and_fault_recovery(&mock);
    test_backoff_connection_refused();

    printf(COLOR_YELLOW "\n--- Section 2: Prompt Synthesizer & Hashtag Boundaries ---\n" COLOR_RESET);
    test_hashtag_boundary_counts();
    test_hashtag_malformed_syntax();
    test_fuzz_json_parser_corrupted_and_truncated();
    test_fuzz_json_parser_nested_markdown_and_injections();

    printf(COLOR_YELLOW "\n--- Section 3: Draft FSM & Human-in-the-Loop Invariants ---\n" COLOR_RESET);
    test_draft_foreign_key_and_cascade_set_null();
    test_draft_concurrency_torture();
    test_human_in_the_loop_zero_auto_publish_invariant();
    test_media_preview_helpers_boundary_torture();

    instrumented_mock_stop(&mock);

    printf(COLOR_BOLD "\n======================================================================\n" COLOR_RESET);
    printf(COLOR_BOLD " ADVERSARIAL CHALLENGE EXECUTION SUMMARY\n" COLOR_RESET);
    printf(" Tests Executed: %d\n", g_tests_run);
    printf(" Passed:         " COLOR_GREEN "%d" COLOR_RESET "\n", g_tests_passed);
    printf(" Failed:         " COLOR_RED "%d" COLOR_RESET "\n", g_tests_failed);
    printf(COLOR_BOLD "======================================================================\n\n" COLOR_RESET);

    if (g_tests_failed > 0) {
        printf(COLOR_RED "[VERDICT: FAIL] Vulnerabilities or contract violations detected!\n" COLOR_RESET);
        return 1;
    } else {
        printf(COLOR_GREEN "[VERDICT: PASS] All adversarial attacks survived! Hardened invariants verified.\n" COLOR_RESET);
        return 0;
    }
}
