/**
 * @file e2e_test_harness.c
 * @brief Implementation of E2E Test Runner, HTTP Client, OpenSSL Crypto & Mock Server.
 */

#define _GNU_SOURCE
#include "e2e_test_harness.h"
#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <errno.h>

char g_e2e_last_error[512] = {0};
char g_e2e_last_file[128] = {0};
int  g_e2e_last_line = 0;

int e2e_assert_str_eq_impl(const char *actual, const char *expected,
                           const char *expr_act, const char *expr_exp,
                           const char *file, int line) {
    (void)expr_act;
    (void)expr_exp;
    if (actual == NULL || expected == NULL || strcmp(actual, expected) != 0) {
        snprintf(g_e2e_last_error, sizeof(g_e2e_last_error),
                 "ASSERTION FAILED: expected \"%s\", got \"%s\"",
                 expected ? expected : "(null)", actual ? actual : "(null)");
        snprintf(g_e2e_last_file, sizeof(g_e2e_last_file), "%s", file);
        g_e2e_last_line = line;
        return 0;
    }
    return 1;
}

int e2e_assert_str_contains_impl(const char *haystack, const char *needle,
                                const char *expr_hay, const char *expr_ndl,
                                const char *file, int line) {
    (void)expr_hay;
    (void)expr_ndl;
    if (haystack == NULL || needle == NULL || strstr(haystack, needle) == NULL) {
        snprintf(g_e2e_last_error, sizeof(g_e2e_last_error),
                 "ASSERTION FAILED: string \"%s\" does not contain \"%s\"",
                 haystack ? haystack : "(null)", needle ? needle : "(null)");
        snprintf(g_e2e_last_file, sizeof(g_e2e_last_file), "%s", file);
        g_e2e_last_line = line;
        return 0;
    }
    return 1;
}

int e2e_assert_long_eq_impl(long actual, long expected,
                           const char *expr_act, const char *expr_exp,
                           const char *file, int line) {
    (void)expr_act;
    (void)expr_exp;
    if (actual != expected) {
        snprintf(g_e2e_last_error, sizeof(g_e2e_last_error),
                 "ASSERTION FAILED: expected %ld, got %ld", expected, actual);
        snprintf(g_e2e_last_file, sizeof(g_e2e_last_file), "%s", file);
        g_e2e_last_line = line;
        return 0;
    }
    return 1;
}

static E2ETestCase g_registry[256];
static int g_registry_count = 0;

/* Mock server state counters and flags */
static volatile int g_mock_messages_sent = 0;
static volatile int g_mock_books_downloaded = 0;
static volatile int g_mock_play_books_uploaded = 0;
static volatile int g_mock_ai_prompts = 0;
static volatile int g_mock_posts_published = 0;
static volatile int g_mock_24h_expired = 0;
static volatile int g_mock_publish_should_fail = 0;

static pthread_t g_mock_thread;
static volatile bool g_mock_running = false;
static int g_mock_server_fd = -1;
static int g_mock_port = MOCK_SERVER_DEFAULT_PORT;

/* ========================================================================= */
/* Test Registry Implementation                                              */
/* ========================================================================= */

void e2e_register_test(int tier, const char *id, const char *name, E2ETestFn func) {
    if (g_registry_count >= 256) return;
    E2ETestCase *tc = &g_registry[g_registry_count++];
    memset(tc, 0, sizeof(*tc));
    snprintf(tc->id, sizeof(tc->id), "%s", id);
    snprintf(tc->name, sizeof(tc->name), "%s", name);
    tc->tier = tier;
    tc->func = func;
    tc->passed = -1;
}

int e2e_run_suite(int tier_filter, const char *json_report_path) {
    int total = 0;
    int passed = 0;
    int failed = 0;

    printf("\n%s================================================================================%s\n", COLOR_CYAN, COLOR_RESET);
    printf("%s         INSTAGRAM MANAGER OPAQUE-BOX E2E VERIFICATION RUNNER                  %s\n", COLOR_WHITE, COLOR_RESET);
    if (tier_filter == 0) {
        printf("%s Running All Tiers (Tier 1: Features, Tier 2: Boundaries, Tier 3: Pairwise, Tier 4: Scenarios)%s\n", COLOR_YELLOW, COLOR_RESET);
    } else {
        printf("%s Running Filtered Tier: Tier %d %s\n", COLOR_YELLOW, tier_filter, COLOR_RESET);
    }
    printf("%s================================================================================%s\n\n", COLOR_CYAN, COLOR_RESET);

    for (int i = 0; i < g_registry_count; ++i) {
        E2ETestCase *tc = &g_registry[i];
        if (tier_filter != 0 && tc->tier != tier_filter) {
            continue;
        }

        total++;
        g_e2e_last_error[0] = '\0';
        g_e2e_last_file[0] = '\0';
        g_e2e_last_line = 0;

        struct timespec start, end;
        clock_gettime(CLOCK_MONOTONIC, &start);

        int res = tc->func();

        clock_gettime(CLOCK_MONOTONIC, &end);
        tc->duration_ms = (end.tv_sec - start.tv_sec) * 1000.0 + (end.tv_nsec - start.tv_nsec) / 1000000.0;
        tc->passed = res;

        if (res == 1) {
            passed++;
            printf("  [%sPASS%s] [Tier %d] %-14s : %s (%.2f ms)\n",
                   COLOR_GREEN, COLOR_RESET, tc->tier, tc->id, tc->name, tc->duration_ms);
        } else {
            failed++;
            snprintf(tc->failure_msg, sizeof(tc->failure_msg), "%s", g_e2e_last_error);
            snprintf(tc->file, sizeof(tc->file), "%s", g_e2e_last_file);
            tc->line = g_e2e_last_line;
            printf("  [%sFAIL%s] [Tier %d] %-14s : %s\n",
                   COLOR_RED, COLOR_RESET, tc->tier, tc->id, tc->name);
            printf("         %s--> %s at %s:%d%s\n",
                   COLOR_RED, tc->failure_msg, tc->file, tc->line, COLOR_RESET);
        }
    }

    printf("\n%s================================================================================%s\n", COLOR_CYAN, COLOR_RESET);
    printf(" Summary: Total: %d | Passed: %s%d%s | Failed: %s%d%s | Pass Rate: %.1f%%\n",
           total,
           (passed == total && total > 0) ? COLOR_GREEN : COLOR_YELLOW, passed, COLOR_RESET,
           (failed > 0) ? COLOR_RED : COLOR_GREEN, failed, COLOR_RESET,
           total > 0 ? ((double)passed / total) * 100.0 : 0.0);
    printf("%s================================================================================%s\n\n", COLOR_CYAN, COLOR_RESET);

    if (json_report_path && strlen(json_report_path) > 0) {
        FILE *fp = fopen(json_report_path, "w");
        if (fp) {
            fprintf(fp, "{\n");
            fprintf(fp, "  \"timestamp\": %ld,\n", (long)time(NULL));
            fprintf(fp, "  \"total\": %d,\n", total);
            fprintf(fp, "  \"passed\": %d,\n", passed);
            fprintf(fp, "  \"failed\": %d,\n", failed);
            fprintf(fp, "  \"pass_rate\": %.2f,\n", total > 0 ? ((double)passed / total) * 100.0 : 0.0);
            fprintf(fp, "  \"test_cases\": [\n");
            int emitted = 0;
            for (int i = 0; i < g_registry_count; ++i) {
                E2ETestCase *tc = &g_registry[i];
                if (tier_filter != 0 && tc->tier != tier_filter) continue;
                if (emitted > 0) fprintf(fp, ",\n");
                fprintf(fp, "    {\n");
                fprintf(fp, "      \"id\": \"%s\",\n", tc->id);
                fprintf(fp, "      \"name\": \"%s\",\n", tc->name);
                fprintf(fp, "      \"tier\": %d,\n", tc->tier);
                fprintf(fp, "      \"status\": \"%s\",\n", tc->passed == 1 ? "PASSED" : "FAILED");
                fprintf(fp, "      \"duration_ms\": %.2f,\n", tc->duration_ms);
                fprintf(fp, "      \"error\": \"%s\",\n", tc->failure_msg);
                fprintf(fp, "      \"file\": \"%s\",\n", tc->file);
                fprintf(fp, "      \"line\": %d\n", tc->line);
                fprintf(fp, "    }");
                emitted++;
            }
            fprintf(fp, "\n  ]\n");
            fprintf(fp, "}\n");
            fclose(fp);
            printf(" Structured JSON report written to: %s\n", json_report_path);
        }
    }

    return (failed == 0 && total > 0) ? 0 : 1;
}

/* ========================================================================= */
/* HTTP Client Helpers (libcurl)                                             */
/* ========================================================================= */

struct HttpResponseBuffer {
    char *data;
    size_t size;
    size_t max;
};

static size_t http_write_callback(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t total = size * nmemb;
    struct HttpResponseBuffer *buf = (struct HttpResponseBuffer *)userp;
    if (buf->size + total >= buf->max) {
        total = buf->max - buf->size - 1;
    }
    if (total > 0) {
        memcpy(buf->data + buf->size, contents, total);
        buf->size += total;
        buf->data[buf->size] = '\0';
    }
    return size * nmemb;
}

int e2e_http_get(const char *url, const char **headers, int num_headers,
                 char *res_body, size_t max_res, long *status_code) {
    CURL *curl = curl_easy_init();
    if (!curl) return -1;

    struct HttpResponseBuffer buf = { res_body, 0, max_res };
    if (res_body && max_res > 0) {
        res_body[0] = '\0';
    }

    struct curl_slist *header_list = NULL;
    for (int i = 0; i < num_headers; ++i) {
        header_list = curl_slist_append(header_list, headers[i]);
    }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, header_list);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

    CURLcode res = curl_easy_perform(curl);
    if (res == CURLE_OK && status_code) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, status_code);
    }

    curl_slist_free_all(header_list);
    curl_easy_cleanup(curl);
    return (res == CURLE_OK) ? 0 : -1;
}

int e2e_http_post(const char *url, const char **headers, int num_headers,
                  const char *req_body, char *res_body, size_t max_res, long *status_code) {
    return e2e_http_post_binary(url, headers, num_headers, req_body, req_body ? strlen(req_body) : 0,
                                res_body, max_res, status_code);
}

int e2e_http_post_binary(const char *url, const char **headers, int num_headers,
                         const void *req_data, size_t req_len,
                         char *res_body, size_t max_res, long *status_code) {
    CURL *curl = curl_easy_init();
    if (!curl) return -1;

    struct HttpResponseBuffer buf = { res_body, 0, max_res };
    if (res_body && max_res > 0) {
        res_body[0] = '\0';
    }

    struct curl_slist *header_list = NULL;
    for (int i = 0; i < num_headers; ++i) {
        header_list = curl_slist_append(header_list, headers[i]);
    }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, req_data);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)req_len);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, header_list);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);

    CURLcode res = curl_easy_perform(curl);
    if (res == CURLE_OK && status_code) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, status_code);
    }

    curl_slist_free_all(header_list);
    curl_easy_cleanup(curl);
    return (res == CURLE_OK) ? 0 : -1;
}

/* ========================================================================= */
/* OpenSSL Cryptographic Utilities                                           */
/* ========================================================================= */

void e2e_hmac_sha256_hex(const char *key, const char *data, size_t data_len, char *hex_out) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;

    HMAC(EVP_sha256(), key, (int)strlen(key),
         (const unsigned char *)data, data_len,
         md, &md_len);

    for (unsigned int i = 0; i < md_len; ++i) {
        sprintf(hex_out + (i * 2), "%02x", md[i]);
    }
    hex_out[md_len * 2] = '\0';
}

int e2e_sha256_file(const char *path, char *hex_out) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) { fclose(fp); return -1; }

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(ctx);
        fclose(fp);
        return -1;
    }

    unsigned char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
        EVP_DigestUpdate(ctx, buf, n);
    }
    fclose(fp);

    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    EVP_DigestFinal_ex(ctx, md, &md_len);
    EVP_MD_CTX_free(ctx);

    for (unsigned int i = 0; i < md_len; ++i) {
        sprintf(hex_out + (i * 2), "%02x", md[i]);
    }
    hex_out[md_len * 2] = '\0';
    return 0;
}

static void base64url_encode(const unsigned char *src, size_t len, char *dst, size_t max_dst) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t b = (src[i] << 16) |
                     ((i + 1 < len ? src[i + 1] : 0) << 8) |
                     (i + 2 < len ? src[i + 2] : 0);

        if (o + 4 >= max_dst) break;
        dst[o++] = tbl[(b >> 18) & 0x3F];
        dst[o++] = tbl[(b >> 12) & 0x3F];
        if (i + 1 < len) dst[o++] = tbl[(b >> 6) & 0x3F];
        if (i + 2 < len) dst[o++] = tbl[b & 0x3F];
    }
    dst[o] = '\0';
}

int e2e_generate_rs256_jwt(const char *client_email, const char *sub, const char *scope,
                            char *jwt_out, size_t max_len) {
    const char *hdr_raw = "{\"alg\":\"RS256\",\"typ\":\"JWT\"}";
    char hdr_b64[128];
    base64url_encode((const unsigned char *)hdr_raw, strlen(hdr_raw), hdr_b64, sizeof(hdr_b64));

    char claims_raw[1024];
    long now = (long)time(NULL);
    snprintf(claims_raw, sizeof(claims_raw),
             "{\"iss\":\"%s\",\"sub\":\"%s\",\"scope\":\"%s\",\"aud\":\"https://oauth2.googleapis.com/token\",\"exp\":%ld,\"iat\":%ld}",
             client_email, sub, scope, now + 3600, now);
    char claims_b64[2048];
    base64url_encode((const unsigned char *)claims_raw, strlen(claims_raw), claims_b64, sizeof(claims_b64));

    char to_sign[3072];
    snprintf(to_sign, sizeof(to_sign), "%s.%s", hdr_b64, claims_b64);

    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (!kctx) return -1;
    EVP_PKEY_keygen_init(kctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048);
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_keygen(kctx, &pkey);
    EVP_PKEY_CTX_free(kctx);

    if (!pkey) return -1;

    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(mdctx, NULL, EVP_sha256(), NULL, pkey);
    EVP_DigestSignUpdate(mdctx, to_sign, strlen(to_sign));

    size_t sig_len = 0;
    EVP_DigestSignFinal(mdctx, NULL, &sig_len);
    unsigned char *sig = malloc(sig_len);
    if (!sig) {
        EVP_MD_CTX_free(mdctx);
        EVP_PKEY_free(pkey);
        return -1;
    }
    EVP_DigestSignFinal(mdctx, sig, &sig_len);
    EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(pkey);

    char sig_b64[1024];
    base64url_encode(sig, sig_len, sig_b64, sizeof(sig_b64));
    free(sig);

    snprintf(jwt_out, max_len, "%s.%s", to_sign, sig_b64);
    return 0;
}

/* ========================================================================= */
/* Embedded Mock External API Server Implementation                          */
/* ========================================================================= */

int  e2e_mock_get_messages_sent_count(void) { return g_mock_messages_sent; }
int  e2e_mock_get_books_downloaded_count(void) { return g_mock_books_downloaded; }
int  e2e_mock_get_play_books_uploaded_count(void) { return g_mock_play_books_uploaded; }
int  e2e_mock_get_ai_prompts_count(void) { return g_mock_ai_prompts; }
int  e2e_mock_get_posts_published_count(void) { return g_mock_posts_published; }

void e2e_mock_reset_counters(void) {
    g_mock_messages_sent = 0;
    g_mock_books_downloaded = 0;
    g_mock_play_books_uploaded = 0;
    g_mock_ai_prompts = 0;
    g_mock_posts_published = 0;
    g_mock_24h_expired = 0;
    g_mock_publish_should_fail = 0;
}

void e2e_mock_set_24h_window_expired(int expired) { g_mock_24h_expired = expired; }
void e2e_mock_set_publish_should_fail(int fail_flag) { g_mock_publish_should_fail = fail_flag; }
int  e2e_mock_server_get_port(void) { return g_mock_port; }

static void handle_mock_client(int client_fd) {
    char req[4096] = {0};
    ssize_t n = recv(client_fd, req, sizeof(req) - 1, 0);
    if (n <= 0) {
        close(client_fd);
        return;
    }

    char method[16] = {0};
    char path[512] = {0};
    sscanf(req, "%15s %511s", method, path);

    char resp[8192] = {0};

    /* 1. Meta Graph API: User account lookup */
    if (strncmp(path, "/v21.0/me", 9) == 0 && strcmp(method, "GET") == 0) {
        const char *body = "{\"id\":\"17841400000000000\",\"name\":\"Mock Business Account\"}";
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                 strlen(body), body);
    }
    /* 2. Meta Graph API: Send Direct Message */
    else if (strstr(path, "/messages") != NULL && strcmp(method, "POST") == 0) {
        if (g_mock_24h_expired) {
            const char *err = "{\"error\":{\"message\":\"Message outside 24h window\",\"type\":\"OAuthException\",\"code\":100,\"error_subcode\":2534037}}";
            snprintf(resp, sizeof(resp),
                     "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                     strlen(err), err);
        } else {
            g_mock_messages_sent++;
            const char *body = "{\"recipient_id\":\"17841400001234567\",\"message_id\":\"m_mid_mock_reply_9988\"}";
            snprintf(resp, sizeof(resp),
                     "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                     strlen(body), body);
        }
    }
    /* 3. Meta Graph API: Create Media Container */
    else if (strstr(path, "/media") != NULL && strcmp(method, "POST") == 0 && strstr(path, "publish") == NULL) {
        const char *body = "{\"id\":\"container_media_9988\"}";
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                 strlen(body), body);
    }
    /* 4. Meta Graph API: Check Media Container Status */
    else if (strstr(path, "/container_media_9988") != NULL && strcmp(method, "GET") == 0) {
        const char *body = "{\"status_code\":\"FINISHED\",\"id\":\"container_media_9988\"}";
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                 strlen(body), body);
    }
    /* 5. Meta Graph API: Publish Media */
    else if (strstr(path, "/media_publish") != NULL && strcmp(method, "POST") == 0) {
        if (g_mock_publish_should_fail) {
            const char *err = "{\"error\":{\"message\":\"Temporary Meta internal error\",\"code\":2}}";
            snprintf(resp, sizeof(resp),
                     "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                     strlen(err), err);
        } else {
            g_mock_posts_published++;
            const char *body = "{\"id\":\"ig_published_112233\",\"permalink\":\"https://instagram.com/p/mock112233\"}";
            snprintf(resp, sizeof(resp),
                     "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                     strlen(body), body);
        }
    }
    /* 6. Project Gutenberg / Gutendex Catalog Search */
    else if (strstr(path, "/books/?search=") != NULL || strstr(path, "/catalog/search") != NULL) {
        const char *body = "{\"count\":1,\"results\":[{\"id\":84,\"title\":\"Frankenstein; Or, The Modern Prometheus\",\"authors\":[{\"name\":\"Shelley, Mary Wollstonecraft\"}],\"formats\":{\"application/epub+zip\":\"http://127.0.0.1:18080/books/84/download.epub\"}}]}";
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                 strlen(body), body);
    }
    /* 7. Project Gutenberg: Valid EPUB Download */
    else if (strcmp(path, "/books/84/download.epub") == 0 && strcmp(method, "GET") == 0) {
        g_mock_books_downloaded++;
        static const unsigned char mock_epub[] = {
            'P', 'K', 0x03, 0x04, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00,
            0x00, 0x00, 'm', 'i', 'm', 'e', 't', 'y', 'p', 'e',
            'a', 'p', 'p', 'l', 'i', 'c', 'a', 't', 'i', 'o',
            'n', '/', 'e', 'p', 'u', 'b', '+', 'z', 'i', 'p'
        };
        char header[256];
        snprintf(header, sizeof(header),
                 "HTTP/1.1 200 OK\r\nContent-Type: application/epub+zip\r\nContent-Length: %zu\r\n\r\n",
                 sizeof(mock_epub));
        send(client_fd, header, strlen(header), 0);
        send(client_fd, mock_epub, sizeof(mock_epub), 0);
        close(client_fd);
        return;
    }
    /* 8. Project Gutenberg: Corrupt Non-EPUB Download */
    else if (strcmp(path, "/books/corrupt/download.epub") == 0) {
        const char *corrupt = "NOT_A_VALID_ZIP_MAGIC_BYTES_CORRUPTED";
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %zu\r\n\r\n%s",
                 strlen(corrupt), corrupt);
    }
    /* 9. Project Gutenberg: 404 Book Not Found */
    else if (strstr(path, "/notfound") != NULL) {
        const char *nf = "{\"detail\":\"Not found\"}";
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                 strlen(nf), nf);
    }
    /* 10. Google Cloud OAuth2 Token Endpoint */
    else if ((strstr(path, "/token") != NULL || strstr(path, "/oauth2") != NULL) && strcmp(method, "POST") == 0) {
        const char *body = "{\"access_token\":\"ya29.mock_google_play_books_token_abcdef123\",\"token_type\":\"Bearer\",\"expires_in\":3600}";
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                 strlen(body), body);
    }
    /* 11. Google Play Books Volume Upload Endpoint */
    else if (strstr(path, "/volumes") != NULL && strcmp(method, "POST") == 0) {
        g_mock_play_books_uploaded++;
        const char *body = "{\"id\":\"mock_gpb_vol_887766\",\"kind\":\"books#volume\",\"volumeInfo\":{\"title\":\"Frankenstein\"}}";
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                 strlen(body), body);
    }
    /* 12. AI Text Generation (Gemini API) */
    else if (strstr(path, "generateContent") != NULL && strcmp(method, "POST") == 0) {
        g_mock_ai_prompts++;
        const char *body = "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"{\\\"media_type\\\":\\\"FEED_POST\\\",\\\"aspect_ratio\\\":\\\"1:1\\\",\\\"caption\\\":\\\"Timeless classic of curiosity and ambition.\\\",\\\"hashtags\\\":[\\\"#books\\\",\\\"#classic\\\",\\\"#frankenstein\\\"],\\\"image_prompt\\\":\\\"Vintage book on dark oak desk\\\",\\\"overlay_text\\\":\\\"\\\"}\"}]}}]}";
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                 strlen(body), body);
    }
    /* 13. AI Image Generation (DALL-E / OpenAI API) */
    else if (strstr(path, "/images/generations") != NULL && strcmp(method, "POST") == 0) {
        g_mock_ai_prompts++;
        const char *body = "{\"data\":[{\"b64_json\":\"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==\",\"url\":\"http://127.0.0.1:18080/media/mock_ai_img.jpg\"}]}";
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                 strlen(body), body);
    }
    /* Default: 404 */
    else {
        const char *nf = "{\"error\":\"Unknown mock endpoint\"}";
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                 strlen(nf), nf);
    }

    send(client_fd, resp, strlen(resp), 0);
    close(client_fd);
}

static void *mock_server_worker(void *arg) {
    (void)arg;
    while (g_mock_running) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int client_fd = accept(g_mock_server_fd, (struct sockaddr *)&client_addr, &client_len);
        if (client_fd < 0) {
            if (!g_mock_running) break;
            usleep(1000);
            continue;
        }
        handle_mock_client(client_fd);
    }
    return NULL;
}

int e2e_start_mock_server(int port) {
    if (g_mock_running) return 0;
    g_mock_port = port;

    g_mock_server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_mock_server_fd < 0) return -1;

    int opt = 1;
    setsockopt(g_mock_server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    addr.sin_port = htons((uint16_t)port);

    if (bind(g_mock_server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(g_mock_server_fd);
        g_mock_server_fd = -1;
        return -1;
    }

    if (listen(g_mock_server_fd, 32) < 0) {
        close(g_mock_server_fd);
        g_mock_server_fd = -1;
        return -1;
    }

    g_mock_running = true;
    e2e_mock_reset_counters();

    if (pthread_create(&g_mock_thread, NULL, mock_server_worker, NULL) != 0) {
        g_mock_running = false;
        close(g_mock_server_fd);
        g_mock_server_fd = -1;
        return -1;
    }

    usleep(20000);
    return 0;
}

void e2e_stop_mock_server(void) {
    if (!g_mock_running) return;
    g_mock_running = false;
    if (g_mock_server_fd >= 0) {
        shutdown(g_mock_server_fd, SHUT_RDWR);
        close(g_mock_server_fd);
        g_mock_server_fd = -1;
    }
    pthread_join(g_mock_thread, NULL);
}

/* ========================================================================= */
/* SQLite3 & Persistent State Verification Helpers                           */
/* ========================================================================= */

int e2e_db_create_test_schema(const char *db_path, sqlite3 **out_db) {
    sqlite3 *db = NULL;
    int rc = sqlite3_open(db_path, &db);
    if (rc != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return -1;
    }

    const char *schema_sql =
        "PRAGMA journal_mode = WAL;\n"
        "PRAGMA synchronous = NORMAL;\n"
        "PRAGMA foreign_keys = ON;\n"
        "\n"
        "CREATE TABLE IF NOT EXISTS users (\n"
        "    id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
        "    username TEXT NOT NULL UNIQUE,\n"
        "    password_hash TEXT NOT NULL,\n"
        "    salt TEXT NOT NULL,\n"
        "    role INTEGER NOT NULL DEFAULT 2,\n"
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
        "\n"
        "CREATE TABLE IF NOT EXISTS drafts (\n"
        "    id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
        "    draft_type TEXT NOT NULL,\n"
        "    state TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',\n"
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
        "    error_message TEXT\n"
        ");\n"
        "\n"
        "CREATE TABLE IF NOT EXISTS tasks (\n"
        "    id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
        "    task_type INTEGER NOT NULL,\n"
        "    state INTEGER NOT NULL DEFAULT 0,\n"
        "    created_by INTEGER NOT NULL REFERENCES users(id),\n"
        "    created_at INTEGER NOT NULL,\n"
        "    started_at INTEGER,\n"
        "    completed_at INTEGER,\n"
        "    payload_json TEXT NOT NULL,\n"
        "    result_json TEXT,\n"
        "    error_message TEXT\n"
        ");\n"
        "\n"
        "CREATE TABLE IF NOT EXISTS knowledge_items (\n"
        "    id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
        "    category TEXT NOT NULL,\n"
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
        ");\n";

    char *errmsg = NULL;
    rc = sqlite3_exec(db, schema_sql, NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) {
        if (errmsg) sqlite3_free(errmsg);
        sqlite3_close(db);
        return -1;
    }

    *out_db = db;
    return 0;
}

int e2e_db_exec(sqlite3 *db, const char *sql) {
    if (!db || !sql) return -1;
    char *errmsg = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
    if (errmsg) sqlite3_free(errmsg);
    return (rc == SQLITE_OK) ? 0 : -1;
}

int e2e_db_scalar_int(sqlite3 *db, const char *sql, int default_val) {
    if (!db || !sql) return default_val;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return default_val;
    }
    int val = default_val;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        val = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return val;
}

int e2e_db_scalar_str(sqlite3 *db, const char *sql, char *out_buf, size_t max_len) {
    if (!db || !sql || !out_buf || max_len == 0) return -1;
    out_buf[0] = '\0';
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    int rc = -1;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char *text = sqlite3_column_text(stmt, 0);
        if (text) {
            snprintf(out_buf, max_len, "%s", (const char *)text);
            rc = 0;
        }
    }
    sqlite3_finalize(stmt);
    return rc;
}
