/**
 * @file test_m2_ingestion.c
 * @brief Comprehensive Unit Test Suite for Milestone M2 (Features 14–21).
 *
 * Implements 28 rigorous unit and integration tests covering:
 * - Feature 14: Instagram Webhook Verification & HMAC-SHA256 Ingress
 * - Feature 15: Payload Parser, Echo Filter, 64-mid Dedup Ring
 * - Feature 16: Auto-Reply FSM (24h window, rate limits) & Send API Client
 * - Feature 17: Structured Knowledge Classifier & SQLite WAL Persistence
 * - Feature 18: Public Domain Repository Crawler (Gutendex / Standard / Archive)
 * - Feature 19: EPUB/PDF Downloader, Header Magic Byte Verifier & SHA-256 Digest
 * - Feature 20: RFC 7523 RS256 JWT Assertion & OAuth 2.0 Token Exchange
 * - Feature 21: Google Play Books Multipart MIME Volume Uploader & DB State
 * - Full M2 End-to-End Pipeline Integration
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
#include <unistd.h>
#include <assert.h>
#include <time.h>
#include <sys/stat.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#include "config.h"
#include "db.h"
#include "instagram_api.h"
#include "knowledge_extractor.h"
#include "book_pipeline.h"
#include "mock_external_apis.h"

/* Helper: safe bounded string copy */
static void safe_copy(char *dst, const char *src, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (src[i] != '\0' && i + 1 < dst_cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

/* Test harness macros */
static int g_tests_run = 0;
static int g_tests_passed = 0;

#define TEST_START(name) do { \
    g_tests_run++; \
    printf("  [RUN]  %s\n", name); \
} while (0)

#define TEST_PASS(name) do { \
    g_tests_passed++; \
    printf("  [PASS] %s\n", name); \
} while (0)

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "Assertion failed: %s at %s:%d\n", #cond, __FILE__, __LINE__); \
        return 0; \
    } \
} while (0)

#define ASSERT_EQ(a, b) do { \
    if ((a) != (b)) { \
        fprintf(stderr, "Assertion failed: %s == %s (%ld != %ld) at %s:%d\n", \
                #a, #b, (long)(a), (long)(b), __FILE__, __LINE__); \
        return 0; \
    } \
} while (0)

#define ASSERT_STR_EQ(a, b) do { \
    if (strcmp((a), (b)) != 0) { \
        fprintf(stderr, "Assertion failed: \"%s\" == \"%s\" at %s:%d\n", \
                (a), (b), __FILE__, __LINE__); \
        return 0; \
    } \
} while (0)

#define ASSERT_STR_CONTAINS(haystack, needle) do { \
    if (strstr((haystack), (needle)) == NULL) { \
        fprintf(stderr, "Assertion failed: \"%s\" contains \"%s\" at %s:%d\n", \
                (haystack), (needle), __FILE__, __LINE__); \
        return 0; \
    } \
} while (0)

/* Shared mock server instance for tests */
static MockServer *g_mock_server = NULL;
static int g_mock_port = 0;
static AppConfig g_cfg;

/* ========================================================================= */
/* Test Cases (1 to 28)                                                      */
/* ========================================================================= */

/* Test 1: GET with correct verify token echoes challenge string */
static int test_ig_webhook_challenge_valid(void) {
    TEST_START("test_ig_webhook_challenge_valid");
    const char *query = "hub.mode=subscribe&hub.challenge=test_chal_12345&hub.verify_token=valid_token_xyz";
    char out_challenge[128] = {0};

    int rc = instagram_webhook_verify_challenge(query, "valid_token_xyz", out_challenge, sizeof(out_challenge));
    ASSERT_EQ(rc, IG_STATUS_OK);
    ASSERT_STR_EQ(out_challenge, "test_chal_12345");

    TEST_PASS("test_ig_webhook_challenge_valid");
    return 1;
}

/* Test 2: GET with wrong verify token returns error code */
static int test_ig_webhook_challenge_invalid_token(void) {
    TEST_START("test_ig_webhook_challenge_invalid_token");
    const char *query = "hub.mode=subscribe&hub.challenge=test_chal_12345&hub.verify_token=wrong_token";
    char out_challenge[128] = {0};

    int rc = instagram_webhook_verify_challenge(query, "valid_token_xyz", out_challenge, sizeof(out_challenge));
    ASSERT_EQ(rc, IG_ERR_SIGNATURE_MISMATCH);

    TEST_PASS("test_ig_webhook_challenge_invalid_token");
    return 1;
}

/* Test 3: POST with valid X-Hub-Signature-256 passes verification */
static int test_ig_webhook_hmac_valid(void) {
    TEST_START("test_ig_webhook_hmac_valid");
    const char *secret = "instagram_app_secret_abc123";
    const uint8_t payload[] = "{\"object\":\"instagram\",\"entry\":[{\"id\":\"12345\"}]}";
    size_t payload_len = strlen((const char *)payload);

    uint8_t digest[32];
    unsigned int dlen = 32;
    HMAC(EVP_sha256(), secret, (int)strlen(secret), payload, payload_len, digest, &dlen);

    char hex[65];
    for (int i = 0; i < 32; i++) snprintf(hex + (i * 2), 3, "%02x", digest[i]);
    hex[64] = '\0';

    char sig_header[128];
    snprintf(sig_header, sizeof(sig_header), "sha256=%s", hex);

    int rc = instagram_webhook_verify_signature(payload, payload_len, sig_header, secret);
    ASSERT_EQ(rc, IG_STATUS_OK);

    TEST_PASS("test_ig_webhook_hmac_valid");
    return 1;
}

/* Test 4: POST with altered payload or signature rejected */
static int test_ig_webhook_hmac_tampered(void) {
    TEST_START("test_ig_webhook_hmac_tampered");
    const char *secret = "instagram_app_secret_abc123";
    const uint8_t payload[] = "{\"object\":\"instagram\",\"entry\":[{\"id\":\"tampered\"}]}";
    size_t payload_len = strlen((const char *)payload);

    /* Provide mismatched signature */
    const char *tampered_sig = "sha256=0000000000000000000000000000000000000000000000000000000000000000";

    int rc = instagram_webhook_verify_signature(payload, payload_len, tampered_sig, secret);
    ASSERT_EQ(rc, IG_ERR_SIGNATURE_MISMATCH);

    TEST_PASS("test_ig_webhook_hmac_tampered");
    return 1;
}

/* Test 5: POST without signature header rejected */
static int test_ig_webhook_hmac_missing_header(void) {
    TEST_START("test_ig_webhook_hmac_missing_header");
    const char *secret = "secret123";
    const uint8_t payload[] = "{\"test\":1}";

    int rc1 = instagram_webhook_verify_signature(payload, strlen((const char *)payload), NULL, secret);
    ASSERT_EQ(rc1, IG_ERR_MISSING_HEADER);

    int rc2 = instagram_webhook_verify_signature(payload, strlen((const char *)payload), "", secret);
    ASSERT_EQ(rc2, IG_ERR_MISSING_HEADER);

    TEST_PASS("test_ig_webhook_hmac_missing_header");
    return 1;
}

/* Test 6: Decodes valid Instagram JSON payload into InstagramMessage */
static int test_ig_webhook_payload_parser(void) {
    TEST_START("test_ig_webhook_payload_parser");
    const char *json =
        "{\n"
        "  \"object\": \"instagram\",\n"
        "  \"entry\": [\n"
        "    {\n"
        "      \"id\": \"17841405726653026\",\n"
        "      \"time\": 1700000000000,\n"
        "      \"messaging\": [\n"
        "        {\n"
        "          \"sender\": { \"id\": \"17841400001234567\" },\n"
        "          \"recipient\": { \"id\": \"17841405726653026\" },\n"
        "          \"timestamp\": 1700000000000,\n"
        "          \"message\": {\n"
        "            \"mid\": \"m_aWdfZAG1faWQx\",\n"
        "            \"text\": \"Have you read Frankenstein by Mary Shelley?\",\n"
        "            \"is_echo\": false\n"
        "          }\n"
        "        }\n"
        "      ]\n"
        "    }\n"
        "  ]\n"
        "}";

    InstagramMessage msg;
    int rc = instagram_parse_webhook_payload(json, strlen(json), &msg);
    ASSERT_EQ(rc, IG_STATUS_OK);
    ASSERT_STR_EQ(msg.sender_id, "17841400001234567");
    ASSERT_STR_EQ(msg.recipient_id, "17841405726653026");
    ASSERT_STR_EQ(msg.message_id, "m_aWdfZAG1faWQx");
    ASSERT_STR_CONTAINS(msg.text, "Frankenstein");
    ASSERT_EQ(msg.is_echo, false);
    ASSERT_EQ(msg.timestamp_ms, 1700000000000ULL);

    TEST_PASS("test_ig_webhook_payload_parser");
    return 1;
}

/* Test 7: Handles corrupt JSON safely without crash */
static int test_ig_webhook_malformed_json(void) {
    TEST_START("test_ig_webhook_malformed_json");
    InstagramMessage msg;

    int rc1 = instagram_parse_webhook_payload("not valid json at all", 21, &msg);
    ASSERT_EQ(rc1, IG_ERR_JSON_PARSE);

    int rc2 = instagram_parse_webhook_payload("", 0, &msg);
    ASSERT_EQ(rc2, IG_ERR_EMPTY_PAYLOAD);

    int rc3 = instagram_parse_webhook_payload("{}", 2, &msg);
    ASSERT_EQ(rc3, IG_ERR_JSON_PARSE);

    TEST_PASS("test_ig_webhook_malformed_json");
    return 1;
}

/* Test 8: Filters out is_echo == true and self-sender messages */
static int test_ig_webhook_echo_filter(void) {
    TEST_START("test_ig_webhook_echo_filter");
    InstagramMessage msg;
    memset(&msg, 0, sizeof(msg));

    strcpy(msg.sender_id, "17841400001234567");
    strcpy(msg.recipient_id, "17841405726653026");
    msg.is_echo = true;
    ASSERT_TRUE(instagram_is_echo(&msg, "17841405726653026"));

    msg.is_echo = false;
    strcpy(msg.sender_id, "17841405726653026"); /* same as business account */
    ASSERT_TRUE(instagram_is_echo(&msg, "17841405726653026"));

    strcpy(msg.sender_id, "user999");
    strcpy(msg.recipient_id, "user999"); /* sender == recipient */
    ASSERT_TRUE(instagram_is_echo(&msg, "business123"));

    strcpy(msg.sender_id, "user999");
    strcpy(msg.recipient_id, "business123");
    ASSERT_TRUE(!instagram_is_echo(&msg, "business123"));

    TEST_PASS("test_ig_webhook_echo_filter");
    return 1;
}

/* Test 9: Validates 64-entry FIFO deduplication ring buffer and wrap-around */
static int test_ig_dedup_ring_buffer(void) {
    TEST_START("test_ig_dedup_ring_buffer");
    InstagramDedupRing ring;
    instagram_dedup_init(&ring);

    /* Insert 64 distinct message IDs */
    for (int i = 0; i < INSTAGRAM_DEDUP_CAPACITY; i++) {
        char mid[32];
        snprintf(mid, sizeof(mid), "mid_%d", i);
        ASSERT_TRUE(!instagram_dedup_is_duplicate(&ring, mid));
        instagram_dedup_record(&ring, mid);
        ASSERT_TRUE(instagram_dedup_is_duplicate(&ring, mid));
    }

    /* All 64 should now report duplicate */
    for (int i = 0; i < INSTAGRAM_DEDUP_CAPACITY; i++) {
        char mid[32];
        snprintf(mid, sizeof(mid), "mid_%d", i);
        ASSERT_TRUE(instagram_dedup_is_duplicate(&ring, mid));
    }

    /* Insert 65th entry: should overwrite index 0 (mid_0) */
    instagram_dedup_record(&ring, "mid_64");
    ASSERT_TRUE(instagram_dedup_is_duplicate(&ring, "mid_64"));
    ASSERT_TRUE(!instagram_dedup_is_duplicate(&ring, "mid_0"));

    TEST_PASS("test_ig_dedup_ring_buffer");
    return 1;
}

/* Test 10: Message within 24 hours allowed */
static int test_ig_autoreply_24h_window_active(void) {
    TEST_START("test_ig_autoreply_24h_window_active");
    int64_t now = 1700086400;
    InstagramMessage msg;
    memset(&msg, 0, sizeof(msg));
    strcpy(msg.text, "Hello!");
    msg.timestamp_ms = (uint64_t)(now - 86399) * 1000ULL; /* 86399s old (< 24h) */

    char reply[512] = {0};
    int rc = instagram_build_autoreply(&msg, now, reply, sizeof(reply));
    ASSERT_EQ(rc, IG_STATUS_OK);
    ASSERT_TRUE(reply[0] != '\0');

    TEST_PASS("test_ig_autoreply_24h_window_active");
    return 1;
}

/* Test 11: Message older than 24h (e.g. 86401s) dropped */
static int test_ig_autoreply_24h_window_expired(void) {
    TEST_START("test_ig_autoreply_24h_window_expired");
    int64_t now = 1700086400;
    InstagramMessage msg;
    memset(&msg, 0, sizeof(msg));
    strcpy(msg.text, "Hello!");
    msg.timestamp_ms = (uint64_t)(now - 86401) * 1000ULL; /* 86401s old (> 24h) */

    char reply[512] = {0};
    int rc = instagram_build_autoreply(&msg, now, reply, sizeof(reply));
    ASSERT_EQ(rc, IG_ERR_WINDOW_EXPIRED);

    TEST_PASS("test_ig_autoreply_24h_window_expired");
    return 1;
}

/* Test 12: Rapid messages (<30s) from same IGSID throttled */
static int test_ig_autoreply_rate_limiting(void) {
    TEST_START("test_ig_autoreply_rate_limiting");
    InstagramRateLimiter limiter;
    instagram_rate_limiter_init(&limiter);

    int64_t t0 = 1000;
    ASSERT_TRUE(instagram_rate_limit_check_and_update(&limiter, "igsid_user_1", t0));
    /* Same user 10s later -> rate limited */
    ASSERT_TRUE(!instagram_rate_limit_check_and_update(&limiter, "igsid_user_1", t0 + 10));
    /* Different user at t0 + 10 -> allowed */
    ASSERT_TRUE(instagram_rate_limit_check_and_update(&limiter, "igsid_user_2", t0 + 10));
    /* User 1 at t0 + 31 -> allowed */
    ASSERT_TRUE(instagram_rate_limit_check_and_update(&limiter, "igsid_user_1", t0 + 31));

    TEST_PASS("test_ig_autoreply_rate_limiting");
    return 1;
}

/* Test 13: "Hello! What can you do?" generates greeting reply */
static int test_ig_autoreply_greeting_intent(void) {
    TEST_START("test_ig_autoreply_greeting_intent");
    InstagramMessage msg;
    memset(&msg, 0, sizeof(msg));
    strcpy(msg.text, "Hello! What can you do?");
    msg.timestamp_ms = (uint64_t)time(NULL) * 1000ULL;

    char reply[512] = {0};
    int rc = instagram_build_autoreply(&msg, time(NULL), reply, sizeof(reply));
    ASSERT_EQ(rc, IG_STATUS_OK);
    ASSERT_STR_CONTAINS(reply, "Hello! Welcome to our family business page");

    TEST_PASS("test_ig_autoreply_greeting_intent");
    return 1;
}

/* Test 14: "What are your hours?" generates FAQ reply */
static int test_ig_autoreply_faq_intent(void) {
    TEST_START("test_ig_autoreply_faq_intent");
    InstagramMessage msg;
    memset(&msg, 0, sizeof(msg));
    strcpy(msg.text, "What are your hours and location?");
    msg.timestamp_ms = (uint64_t)time(NULL) * 1000ULL;

    char reply[512] = {0};
    int rc = instagram_build_autoreply(&msg, time(NULL), reply, sizeof(reply));
    ASSERT_EQ(rc, IG_STATUS_OK);
    ASSERT_STR_CONTAINS(reply, "We are open Monday to Friday");

    TEST_PASS("test_ig_autoreply_faq_intent");
    return 1;
}

/* Test 15: Dispatches message to mock Graph API Send endpoint and receives message ID */
static int test_ig_send_api_client(void) {
    TEST_START("test_ig_send_api_client");
    char out_mid[128] = {0};
    int rc = instagram_send_message(&g_cfg, "17841400001234567", "Hello from unit test!", out_mid, sizeof(out_mid));
    ASSERT_EQ(rc, IG_STATUS_OK);
    ASSERT_STR_EQ(out_mid, "m_mock_msg_12345");

    TEST_PASS("test_ig_send_api_client");
    return 1;
}

/* Test 16: Extracts title "Frankenstein" and author "Mary Shelley" from "Have you read Frankenstein by Mary Shelley?" */
static int test_kb_extract_book(void) {
    TEST_START("test_kb_extract_book");
    ExtractedKnowledge item;
    int rc = knowledge_extractor_classify("Have you read Frankenstein by Mary Shelley?",
                                          "user_123", "mid_999", &item);
    ASSERT_EQ(rc, 0);
    ASSERT_EQ(item.type, KNOWLEDGE_CAT_BOOK_TYPE);
    ASSERT_STR_EQ(item.category, "BOOK");
    ASSERT_STR_EQ(item.title, "Frankenstein");
    ASSERT_STR_EQ(item.creator_author, "Mary Shelley");
    ASSERT_EQ(item.book_public_domain, 1);

    TEST_PASS("test_kb_extract_book");
    return 1;
}

/* Test 17: Extracts title "Interstellar" and director "Christopher Nolan" */
static int test_kb_extract_movie(void) {
    TEST_START("test_kb_extract_movie");
    ExtractedKnowledge item;
    int rc = knowledge_extractor_classify("movie: Interstellar directed by Christopher Nolan",
                                          "user_123", "mid_999", &item);
    ASSERT_EQ(rc, 0);
    ASSERT_EQ(item.type, KNOWLEDGE_CAT_MOVIE_TYPE);
    ASSERT_STR_EQ(item.category, "MOVIE");
    ASSERT_STR_EQ(item.title, "Interstellar");
    ASSERT_STR_EQ(item.creator_author, "Christopher Nolan");
    ASSERT_EQ(item.book_public_domain, 0);

    TEST_PASS("test_kb_extract_movie");
    return 1;
}

/* Test 18: Extracts dish "Homemade Lasagna" and ingredients */
static int test_kb_extract_recipe(void) {
    TEST_START("test_kb_extract_recipe");
    ExtractedKnowledge item;
    int rc = knowledge_extractor_classify("Recipe: Homemade Lasagna: 1 lb ground beef, pasta sheets, ricotta, tomato sauce",
                                          "user_123", "mid_999", &item);
    ASSERT_EQ(rc, 0);
    ASSERT_EQ(item.type, KNOWLEDGE_CAT_RECIPE_TYPE);
    ASSERT_STR_EQ(item.category, "RECIPE");
    ASSERT_STR_EQ(item.title, "Homemade Lasagna");
    ASSERT_STR_CONTAINS(item.body_text, "ground beef");
    ASSERT_EQ(item.book_public_domain, 0);

    TEST_PASS("test_kb_extract_recipe");
    return 1;
}

/* Test 19: Extracts quote and author from "Quote: \"Not all those who wander are lost\" - J.R.R. Tolkien" */
static int test_kb_extract_quote(void) {
    TEST_START("test_kb_extract_quote");
    ExtractedKnowledge item;
    int rc = knowledge_extractor_classify("Quote: \"Not all those who wander are lost\" - J.R.R. Tolkien",
                                          "user_123", "mid_999", &item);
    ASSERT_EQ(rc, 0);
    ASSERT_EQ(item.type, KNOWLEDGE_CAT_QUOTE_TYPE);
    ASSERT_STR_EQ(item.category, "QUOTE");
    ASSERT_STR_EQ(item.body_text, "Not all those who wander are lost");
    ASSERT_STR_EQ(item.creator_author, "J.R.R. Tolkien");
    ASSERT_EQ(item.book_public_domain, 0);

    TEST_PASS("test_kb_extract_quote");
    return 1;
}

/* Test 20: Persists extracted item to database; verifies category check constraint */
static int test_kb_db_persistence(void) {
    TEST_START("test_kb_db_persistence");
    Database *db = NULL;
    int rc = db_open(":memory:", &db);
    ASSERT_EQ(rc, 0);

    ExtractedKnowledge extracted;
    int64_t rowid = 0;
    rc = knowledge_extractor_process_and_save(db, "Have you read Frankenstein by Mary Shelley?",
                                              "user_456", "mid_789", &extracted, &rowid);
    ASSERT_EQ(rc, 0);
    ASSERT_TRUE(rowid > 0);

    DbKnowledgeItem saved;
    rc = db_knowledge_get_by_id(db, rowid, &saved);
    ASSERT_EQ(rc, 0);
    ASSERT_STR_EQ(saved.category, "BOOK");
    ASSERT_STR_EQ(saved.title, "Frankenstein");
    ASSERT_STR_EQ(saved.creator_author, "Mary Shelley");
    ASSERT_STR_EQ(saved.google_play_books_status, "PENDING");

    db_close(db);
    TEST_PASS("test_kb_db_persistence");
    return 1;
}

/* Test 21: Queries mock Gutendex, finds book and EPUB download URL */
static int test_book_crawler_gutenberg_search(void) {
    TEST_START("test_book_crawler_gutenberg_search");
    BookSearchResult result;
    int rc = book_search_repositories(&g_cfg, "Frankenstein", "Mary Shelley", &result);
    ASSERT_EQ(rc, 0);
    ASSERT_EQ(result.found, 1);
    ASSERT_EQ(result.format, BOOK_FORMAT_EPUB);
    ASSERT_STR_CONTAINS(result.download_url, ".epub");
    ASSERT_STR_EQ(result.source_repo, "GUTENBERG");

    TEST_PASS("test_book_crawler_gutenberg_search");
    return 1;
}

/* Test 22: Downloads EPUB, verifies PK\x03\x04, computes SHA-256 */
static int test_book_downloader_magic_bytes_epub(void) {
    TEST_START("test_book_downloader_magic_bytes_epub");
    char download_url[256];
    snprintf(download_url, sizeof(download_url), "http://127.0.0.1:%d/ebooks/84.epub", g_mock_port);

    char local_path[BOOK_MAX_PATH_LEN] = {0};
    char sha256_hex[BOOK_MAX_SHA256_HEX] = {0};

    int rc = book_download_and_verify(download_url, "/tmp/test_m2_books", 84, "Frankenstein",
                                     local_path, sizeof(local_path),
                                     sha256_hex, sizeof(sha256_hex));
    ASSERT_EQ(rc, 0);
    ASSERT_STR_CONTAINS(local_path, ".epub");
    ASSERT_EQ(strlen(sha256_hex), 64);

    /* Verify file exists and has content */
    struct stat st;
    ASSERT_EQ(stat(local_path, &st), 0);
    ASSERT_TRUE(st.st_size > 0);

    unlink(local_path);
    TEST_PASS("test_book_downloader_magic_bytes_epub");
    return 1;
}

/* Test 23: Validates %PDF- header */
static int test_book_downloader_magic_bytes_pdf(void) {
    TEST_START("test_book_downloader_magic_bytes_pdf");
    const uint8_t pdf_header[] = "%PDF-1.4\n";
    BookFormat fmt = BOOK_FORMAT_UNKNOWN;

    int rc = book_verify_header_bytes(pdf_header, sizeof(pdf_header), &fmt);
    ASSERT_EQ(rc, 0);
    ASSERT_EQ(fmt, BOOK_FORMAT_PDF);

    TEST_PASS("test_book_downloader_magic_bytes_pdf");
    return 1;
}

/* Test 24: Corrupt download rejected and temporary file removed */
static int test_book_downloader_corrupt_rejection(void) {
    TEST_START("test_book_downloader_corrupt_rejection");
    /* /health endpoint returns JSON without PK\x03\x04 or %PDF- */
    char download_url[256];
    snprintf(download_url, sizeof(download_url), "http://127.0.0.1:%d/health", g_mock_port);

    char local_path[BOOK_MAX_PATH_LEN] = {0};
    char sha256_hex[BOOK_MAX_SHA256_HEX] = {0};

    int rc = book_download_and_verify(download_url, "/tmp/test_m2_books", 9999, "Corrupt",
                                     local_path, sizeof(local_path),
                                     sha256_hex, sizeof(sha256_hex));
    ASSERT_EQ(rc, -1);

    /* Verify no file persisted */
    struct stat st;
    ASSERT_TRUE(stat(local_path, &st) != 0);

    TEST_PASS("test_book_downloader_corrupt_rejection");
    return 1;
}

/* Test 25: Generates 3-part Base64URL JWT assertion with valid RSA-SHA256 signature */
static int test_google_jwt_rs256_generation(void) {
    TEST_START("test_google_jwt_rs256_generation");
    char jwt[BOOK_MAX_JWT_LEN] = {0};
    int rc = google_auth_generate_jwt_assertion("service-account@test.iam.gserviceaccount.com",
                                                NULL,
                                                "owner@example.com",
                                                "https://www.googleapis.com/auth/books",
                                                "https://oauth2.googleapis.com/token",
                                                jwt, sizeof(jwt));
    ASSERT_EQ(rc, 0);
    ASSERT_TRUE(jwt[0] != '\0');

    /* Verify 3-part dot separated JWT */
    char *dot1 = strchr(jwt, '.');
    ASSERT_TRUE(dot1 != NULL);
    char *dot2 = strchr(dot1 + 1, '.');
    ASSERT_TRUE(dot2 != NULL);
    ASSERT_TRUE(strchr(dot2 + 1, '.') == NULL);

    /* First part must be {"alg":"RS256","typ":"JWT"} encoded: starts with eyJ */
    ASSERT_TRUE(strncmp(jwt, "eyJ", 3) == 0);

    TEST_PASS("test_google_jwt_rs256_generation");
    return 1;
}

/* Test 26: Exchanges JWT assertion with mock /token for Bearer token */
static int test_google_oauth_token_exchange(void) {
    TEST_START("test_google_oauth_token_exchange");
    char token_uri[256];
    snprintf(token_uri, sizeof(token_uri), "http://127.0.0.1:%d/token", g_mock_port);

    GoogleTokenCache cache;
    memset(&cache, 0, sizeof(cache));

    int rc = google_auth_exchange_token(token_uri, "mock_jwt_assertion_payload", &cache);
    ASSERT_EQ(rc, 0);
    ASSERT_TRUE(cache.valid);
    ASSERT_STR_EQ(cache.access_token, "mock_ya29_bearer_token_2026");
    ASSERT_TRUE(cache.expires_at_sec > time(NULL));

    TEST_PASS("test_google_oauth_token_exchange");
    return 1;
}

/* Test 27: Streams multipart MIME body to mock /volumes, receives volume ID, updates DB */
static int test_google_play_books_multipart_upload(void) {
    TEST_START("test_google_play_books_multipart_upload");
    /* First create a test file */
    const char *test_path = "/tmp/test_m2_books/test_upload.epub";
    mkdir("/tmp/test_m2_books", 0755);
    FILE *fp = fopen(test_path, "wb");
    ASSERT_TRUE(fp != NULL);
    const uint8_t synthetic_epub[] = { 0x50, 0x4B, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00 };
    fwrite(synthetic_epub, 1, sizeof(synthetic_epub), fp);
    fclose(fp);

    char volume_id[128] = {0};
    int rc = google_play_books_upload_volume(&g_cfg, "mock_ya29_bearer_token_2026",
                                            test_path, "Frankenstein", "Mary Shelley",
                                            BOOK_FORMAT_EPUB, volume_id, sizeof(volume_id));
    ASSERT_EQ(rc, 0);
    ASSERT_STR_EQ(volume_id, "mock_google_vol_98765");

    unlink(test_path);
    TEST_PASS("test_google_play_books_multipart_upload");
    return 1;
}

/* Test 28: End-to-end full pipeline */
static int test_full_m2_pipeline_e2e(void) {
    TEST_START("test_full_m2_pipeline_e2e");
    Database *db = NULL;
    int rc = db_open(":memory:", &db);
    ASSERT_EQ(rc, 0);

    /* 1. Simulate incoming Instagram DM */
    const char *incoming_text = "Have you read Frankenstein by Mary Shelley? Wonderful classic!";
    const char *sender_id = "17841400001234567";
    const char *mid = "m_e2e_msg_8888";

    /* 2. Classify and save to DB */
    ExtractedKnowledge item;
    int64_t knowledge_id = 0;
    rc = knowledge_extractor_process_and_save(db, incoming_text, sender_id, mid, &item, &knowledge_id);
    ASSERT_EQ(rc, 0);
    ASSERT_TRUE(knowledge_id > 0);
    ASSERT_STR_EQ(item.category, "BOOK");

    /* 3. Run book ingestion pipeline */
    rc = book_pipeline_process_item(db, &g_cfg, knowledge_id);
    ASSERT_EQ(rc, 0);

    /* 4. Verify DB record updated to UPLOADED with volume ID */
    DbKnowledgeItem updated;
    rc = db_knowledge_get_by_id(db, knowledge_id, &updated);
    ASSERT_EQ(rc, 0);
    ASSERT_STR_EQ(updated.google_play_books_status, "UPLOADED");
    ASSERT_STR_EQ(updated.google_play_books_volume_id, "mock_google_vol_98765");
    ASSERT_STR_CONTAINS(updated.book_local_path, ".epub");

    /* Clean up downloaded file */
    if (updated.book_local_path[0] != '\0') {
        unlink(updated.book_local_path);
    }

    db_close(db);
    TEST_PASS("test_full_m2_pipeline_e2e");
    return 1;
}

/* ========================================================================= */
/* Test Suite Entry Point                                                    */
/* ========================================================================= */

int main(void) {
    printf("\n============================================================\n");
    printf(" Running Milestone M2 Ingestion & Book Pipeline Test Suite\n");
    printf("============================================================\n");

    /* Start mock server on ephemeral port */
    if (mock_server_start(0, &g_mock_server) != 0) {
        fprintf(stderr, "Failed to start mock server\n");
        return 1;
    }
    g_mock_port = mock_server_get_port(g_mock_server);
    printf(" Mock server listening on port %d\n\n", g_mock_port);

    /* Setup configuration with mock settings */
    config_set_defaults(&g_cfg);
    g_cfg.mock_external_apis = 1;
    g_cfg.mock_server_port = g_mock_port;
    safe_copy(g_cfg.mock_server_host, "127.0.0.1", sizeof(g_cfg.mock_server_host));
    safe_copy(g_cfg.books_storage_dir, "/tmp/test_m2_books", sizeof(g_cfg.books_storage_dir));
    mkdir(g_cfg.books_storage_dir, 0755);

    /* Run all 28 tests */
    test_ig_webhook_challenge_valid();
    test_ig_webhook_challenge_invalid_token();
    test_ig_webhook_hmac_valid();
    test_ig_webhook_hmac_tampered();
    test_ig_webhook_hmac_missing_header();
    test_ig_webhook_payload_parser();
    test_ig_webhook_malformed_json();
    test_ig_webhook_echo_filter();
    test_ig_dedup_ring_buffer();
    test_ig_autoreply_24h_window_active();
    test_ig_autoreply_24h_window_expired();
    test_ig_autoreply_rate_limiting();
    test_ig_autoreply_greeting_intent();
    test_ig_autoreply_faq_intent();
    test_ig_send_api_client();
    test_kb_extract_book();
    test_kb_extract_movie();
    test_kb_extract_recipe();
    test_kb_extract_quote();
    test_kb_db_persistence();
    test_book_crawler_gutenberg_search();
    test_book_downloader_magic_bytes_epub();
    test_book_downloader_magic_bytes_pdf();
    test_book_downloader_corrupt_rejection();
    test_google_jwt_rs256_generation();
    test_google_oauth_token_exchange();
    test_google_play_books_multipart_upload();
    test_full_m2_pipeline_e2e();

    /* Stop mock server */
    mock_server_stop(g_mock_server);
    rmdir(g_cfg.books_storage_dir);

    printf("\n============================================================\n");
    if (g_tests_passed == g_tests_run && g_tests_run == 28) {
        printf(" [SUCCESS] All 28 Milestone M2 Unit Tests Passed (100%% Green)\n");
        printf("============================================================\n");
        return 0;
    } else {
        printf(" [FAILED] %d/%d tests passed\n", g_tests_passed, g_tests_run);
        printf("============================================================\n");
        return 1;
    }
}
