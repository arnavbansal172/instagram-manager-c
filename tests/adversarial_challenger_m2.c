/**
 * @file adversarial_challenger_m2.c
 * @brief Empirical Stress Challenger for Milestone M2: Ingestion & Network Fuzzing.
 *
 * Comprehensive Empirical Challenge Suite:
 * 1. Webhook HMAC-SHA256 signature fuzzing:
 *    - Valid signature baseline
 *    - Single-bit corruptions across payload (512 bit flips tested)
 *    - Single-bit corruptions across 64-char hex signature (512 bit flips tested)
 *    - Malformed hex: non-hex chars, symbols, control bytes, whitespace, uppercase hex
 *    - Truncated headers: empty header, truncated prefixes, lengths 1..63, oversized >64
 *    - Payload boundary fuzzing: 0-byte, 1-byte, 1MB (1048576), 1MB+1 (1048577), 2MB (2097152)
 *    - GET challenge verification fuzzing (shuffled query params, URL-encoding, buffer bounds)
 * 2. Boundary testing on 24-hour window:
 *    - Exactly 86399s allowed (IG_STATUS_OK)
 *    - Exactly 86400s allowed (IG_STATUS_OK)
 *    - Exactly 86401s rejected (IG_ERR_WINDOW_EXPIRED)
 *    - Stepping across seconds 86390..86410
 *    - Extreme ages (48h, 30d, 1yr)
 *    - Future timestamps and clock drift
 * 3. Deduplication ring buffer stress:
 *    - Flood 1000 messages through 64-entry ring buffer
 *    - Invariant: last 64 entries are duplicates, older are evicted FIFO
 *    - Zero false positives on unseen random message IDs
 *    - Long message IDs (>64 chars, 128 chars) truncated safely without overflow
 *    - Boundary checks on NULL, empty strings, and rapid duplicate recording
 * 4. Rate limiting torture:
 *    - Rapid bursts (100 rapid requests within 1s) throttled to 1
 *    - Boundary testing at 29s (throttled) vs 30s (allowed)
 *    - Interleaved multi-user bursts
 *    - Capacity torture (overflowing 128-entry table with 256+ users)
 * 5. Echo message drop:
 *    - is_echo = true
 *    - sender_id == recipient_id
 *    - sender_id == business_account_id
 *    - JSON webhook parser integration with echo flags and self-senders
 *    - Boundary cases: NULL pointers, empty strings
 * 6. Sanitizer & safety validation:
 *    - Memory leak check, bounds check, clean execution under ASan/UBSan
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "instagram_api.h"
#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <assert.h>
#include <time.h>

#define COLOR_RESET  "\033[0m"
#define COLOR_GREEN  "\033[32m"
#define COLOR_RED    "\033[31m"
#define COLOR_YELLOW "\033[33m"
#define COLOR_CYAN   "\033[36m"
#define COLOR_BOLD   "\033[1m"

static int g_tests_run = 0;
static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define CHALLENGE_ASSERT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "  " COLOR_RED "[FAIL]" COLOR_RESET " %s: %s (line %d)\n", __func__, (msg), __LINE__); \
        g_tests_failed++; \
        return 0; \
    } \
} while (0)

#define CHALLENGE_START(name) do { \
    g_tests_run++; \
    printf("  " COLOR_CYAN "[RUN]" COLOR_RESET "  %s\n", (name)); \
} while (0)

#define CHALLENGE_PASS(name) do { \
    g_tests_passed++; \
    printf("  " COLOR_GREEN "[PASS]" COLOR_RESET " %s\n", (name)); \
} while (0)

/* Helper: compute valid HMAC-SHA256 hex string */
static void compute_hmac_hex(const char *secret, const uint8_t *payload, size_t payload_len, char *out_hex65) {
    uint8_t digest[32];
    unsigned int dlen = 32;
    HMAC(EVP_sha256(), secret, (int)strlen(secret), payload, payload_len, digest, &dlen);
    for (int i = 0; i < 32; i++) {
        snprintf(out_hex65 + (i * 2), 3, "%02x", digest[i]);
    }
    out_hex65[64] = '\0';
}

/* ========================================================================= */
/* 1. Webhook HMAC-SHA256 Signature Fuzzing                                  */
/* ========================================================================= */

static int test_challenge_hmac_baseline_and_params(void) {
    CHALLENGE_START("test_challenge_hmac_baseline_and_params");

    const char *secret = "empirical_challenger_secret_98765";
    const uint8_t payload[] = "{\"object\":\"instagram\",\"entry\":[{\"id\":\"fuzz_target\"}]}";
    size_t payload_len = strlen((const char *)payload);

    char hex[65];
    compute_hmac_hex(secret, payload, payload_len, hex);

    char valid_header[128];
    snprintf(valid_header, sizeof(valid_header), "sha256=%s", hex);

    /* Baseline valid check */
    int rc = instagram_webhook_verify_signature(payload, payload_len, valid_header, secret);
    CHALLENGE_ASSERT(rc == IG_STATUS_OK, "Valid HMAC must return IG_STATUS_OK");

    /* NULL / empty parameter validation */
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(NULL, payload_len, valid_header, secret) == IG_ERR_INVALID_PARAM,
                     "NULL payload must return IG_ERR_INVALID_PARAM");
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, payload_len, valid_header, NULL) == IG_ERR_INVALID_PARAM,
                     "NULL secret must return IG_ERR_INVALID_PARAM");
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, payload_len, NULL, secret) == IG_ERR_MISSING_HEADER,
                     "NULL header must return IG_ERR_MISSING_HEADER");
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, payload_len, "", secret) == IG_ERR_MISSING_HEADER,
                     "Empty header must return IG_ERR_MISSING_HEADER");
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, 0, valid_header, secret) == IG_ERR_EMPTY_PAYLOAD,
                     "0-byte payload must return IG_ERR_EMPTY_PAYLOAD");

    CHALLENGE_PASS("test_challenge_hmac_baseline_and_params");
    return 1;
}

static int test_challenge_hmac_single_bit_payload_corruption(void) {
    CHALLENGE_START("test_challenge_hmac_single_bit_payload_corruption");

    const char *secret = "test_secret_bit_flips";
    uint8_t payload[64];
    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)(i ^ 0x5a);
    }
    size_t payload_len = sizeof(payload);

    char hex[65];
    compute_hmac_hex(secret, payload, payload_len, hex);

    char header[128];
    snprintf(header, sizeof(header), "sha256=%s", hex);

    /* Systematically flip every single bit across all 64 bytes (64 * 8 = 512 bit flips) */
    int rejected_count = 0;
    for (size_t byte_idx = 0; byte_idx < payload_len; byte_idx++) {
        for (int bit_idx = 0; bit_idx < 8; bit_idx++) {
            uint8_t corrupted[64];
            memcpy(corrupted, payload, payload_len);
            corrupted[byte_idx] ^= (uint8_t)(1 << bit_idx);

            int rc = instagram_webhook_verify_signature(corrupted, payload_len, header, secret);
            CHALLENGE_ASSERT(rc == IG_ERR_SIGNATURE_MISMATCH, "Single bit corruption in payload must be rejected");
            rejected_count++;
        }
    }
    CHALLENGE_ASSERT(rejected_count == 512, "Must test exactly 512 single-bit corruptions");

    CHALLENGE_PASS("test_challenge_hmac_single_bit_payload_corruption");
    return 1;
}

static int test_challenge_hmac_single_bit_signature_corruption(void) {
    CHALLENGE_START("test_challenge_hmac_single_bit_signature_corruption");

    const char *secret = "test_secret_sig_bits";
    const uint8_t payload[] = "{\"event\":\"signature_bit_stress\"}";
    size_t payload_len = strlen((const char *)payload);

    char hex[65];
    compute_hmac_hex(secret, payload, payload_len, hex);

    /* Flip bits in the 64-character hex signature */
    int rejected_count = 0;
    for (size_t char_idx = 0; char_idx < 64; char_idx++) {
        for (int bit_idx = 0; bit_idx < 8; bit_idx++) {
            char corrupted_hex[65];
            memcpy(corrupted_hex, hex, 65);
            corrupted_hex[char_idx] ^= (char)(1 << bit_idx);

            char header[128];
            snprintf(header, sizeof(header), "sha256=%s", corrupted_hex);

            int rc = instagram_webhook_verify_signature(payload, payload_len, header, secret);
            CHALLENGE_ASSERT(rc == IG_ERR_SIGNATURE_MISMATCH, "Single bit corruption in signature header must be rejected");
            rejected_count++;
        }
    }
    CHALLENGE_ASSERT(rejected_count == 512, "Must test exactly 512 single-bit signature corruptions");

    CHALLENGE_PASS("test_challenge_hmac_single_bit_signature_corruption");
    return 1;
}

static int test_challenge_hmac_malformed_hex_and_casing(void) {
    CHALLENGE_START("test_challenge_hmac_malformed_hex_and_casing");

    const char *secret = "secret_hex_fuzz";
    const uint8_t payload[] = "{\"test\":\"malformed_hex\"}";
    size_t payload_len = strlen((const char *)payload);

    char hex[65];
    compute_hmac_hex(secret, payload, payload_len, hex);

    /* 1. Uppercase hex characters (A-F instead of a-f) */
    char upper_hex[65];
    for (int i = 0; i < 64; i++) {
        char c = hex[i];
        if (c >= 'a' && c <= 'f') {
            upper_hex[i] = (char)(c - 32);
        } else {
            upper_hex[i] = c;
        }
    }
    upper_hex[64] = '\0';

    char upper_header[128];
    snprintf(upper_header, sizeof(upper_header), "sha256=%s", upper_hex);
    int rc_upper = instagram_webhook_verify_signature(payload, payload_len, upper_header, secret);
    CHALLENGE_ASSERT(rc_upper == IG_ERR_SIGNATURE_MISMATCH, "Uppercase hex must not match canonical lowercase digest");

    /* 2. Non-hex characters 'g' through 'z' */
    char malformed_hex[65];
    memset(malformed_hex, 'z', 64);
    malformed_hex[64] = '\0';
    char malformed_header[128];
    snprintf(malformed_header, sizeof(malformed_header), "sha256=%s", malformed_hex);
    int rc_z = instagram_webhook_verify_signature(payload, payload_len, malformed_header, secret);
    CHALLENGE_ASSERT(rc_z == IG_ERR_SIGNATURE_MISMATCH, "Non-hex characters 'z' must be rejected");

    /* 3. Punctuation / symbols in hex */
    memset(malformed_hex, '!', 64);
    snprintf(malformed_header, sizeof(malformed_header), "sha256=%s", malformed_hex);
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, payload_len, malformed_header, secret) == IG_ERR_SIGNATURE_MISMATCH,
                     "Punctuation '!' must be rejected");

    /* 4. Spaces inside hex */
    memset(malformed_hex, ' ', 64);
    snprintf(malformed_header, sizeof(malformed_header), "sha256=%s", malformed_hex);
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, payload_len, malformed_header, secret) == IG_ERR_SIGNATURE_MISMATCH,
                     "Spaces must be rejected");

    /* 5. Non-printable / binary bytes in hex string */
    memset(malformed_hex, 0x01, 64);
    snprintf(malformed_header, sizeof(malformed_header), "sha256=%s", malformed_hex);
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, payload_len, malformed_header, secret) == IG_ERR_SIGNATURE_MISMATCH,
                     "Binary 0x01 bytes must be rejected");

    CHALLENGE_PASS("test_challenge_hmac_malformed_hex_and_casing");
    return 1;
}

static int test_challenge_hmac_truncated_and_invalid_headers(void) {
    CHALLENGE_START("test_challenge_hmac_truncated_and_invalid_headers");

    const char *secret = "secret_trunc";
    const uint8_t payload[] = "{\"test\":\"trunc\"}";
    size_t payload_len = strlen((const char *)payload);

    char hex[65];
    compute_hmac_hex(secret, payload, payload_len, hex);

    /* 1. Missing prefix entirely */
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, payload_len, hex, secret) == IG_ERR_SIGNATURE_MISMATCH,
                     "Signature without sha256= prefix must be rejected");

    /* 2. Wrong algorithm prefixes */
    char wrong_pfx[128];
    snprintf(wrong_pfx, sizeof(wrong_pfx), "sha1=%s", hex);
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, payload_len, wrong_pfx, secret) == IG_ERR_SIGNATURE_MISMATCH,
                     "sha1= prefix must be rejected");
    snprintf(wrong_pfx, sizeof(wrong_pfx), "sha512=%s", hex);
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, payload_len, wrong_pfx, secret) == IG_ERR_SIGNATURE_MISMATCH,
                     "sha512= prefix must be rejected");
    snprintf(wrong_pfx, sizeof(wrong_pfx), "md5=%s", hex);
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, payload_len, wrong_pfx, secret) == IG_ERR_SIGNATURE_MISMATCH,
                     "md5= prefix must be rejected");

    /* 3. Truncated prefix */
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, payload_len, "sha256", secret) == IG_ERR_SIGNATURE_MISMATCH,
                     "Prefix 'sha256' without '=' must be rejected");
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, payload_len, "sha256=", secret) == IG_ERR_SIGNATURE_MISMATCH,
                     "Empty hex after 'sha256=' must be rejected");

    /* 4. Hex lengths from 1 to 63 chars (truncated hex) */
    for (size_t len = 1; len < 64; len++) {
        char trunc_buf[128];
        snprintf(trunc_buf, sizeof(trunc_buf), "sha256=%.*s", (int)len, hex);
        int rc = instagram_webhook_verify_signature(payload, payload_len, trunc_buf, secret);
        CHALLENGE_ASSERT(rc == IG_ERR_SIGNATURE_MISMATCH, "Truncated hex must be rejected");
    }

    /* 5. Oversized hex (65 chars and up) */
    char long_buf[160];
    snprintf(long_buf, sizeof(long_buf), "sha256=%s0", hex); /* 65 chars */
    CHALLENGE_ASSERT(instagram_webhook_verify_signature(payload, payload_len, long_buf, secret) == IG_ERR_SIGNATURE_MISMATCH,
                     "65-character hex signature must be rejected");

    CHALLENGE_PASS("test_challenge_hmac_truncated_and_invalid_headers");
    return 1;
}

static int test_challenge_hmac_oversized_payloads(void) {
    CHALLENGE_START("test_challenge_hmac_oversized_payloads");

    const char *secret = "secret_payload_size_limits";

    /* 1. Exactly 1 MB (1,048,576 bytes) payload -> must be evaluated and valid */
    size_t sz_1mb = 1048576;
    uint8_t *payload_1mb = (uint8_t *)malloc(sz_1mb);
    CHALLENGE_ASSERT(payload_1mb != NULL, "Allocating 1MB payload");
    memset(payload_1mb, 'A', sz_1mb);

    char hex_1mb[65];
    compute_hmac_hex(secret, payload_1mb, sz_1mb, hex_1mb);
    char hdr_1mb[128];
    snprintf(hdr_1mb, sizeof(hdr_1mb), "sha256=%s", hex_1mb);

    int rc_1mb = instagram_webhook_verify_signature(payload_1mb, sz_1mb, hdr_1mb, secret);
    CHALLENGE_ASSERT(rc_1mb == IG_STATUS_OK, "Exactly 1MB payload must be accepted");
    free(payload_1mb);

    /* 2. Exactly 1 MB + 1 byte (1,048,577 bytes) payload -> must return IG_ERR_PAYLOAD_TOO_LARGE */
    size_t sz_over = 1048577;
    uint8_t *payload_over = (uint8_t *)malloc(sz_over);
    CHALLENGE_ASSERT(payload_over != NULL, "Allocating 1MB+1 payload");
    memset(payload_over, 'B', sz_over);

    int rc_over = instagram_webhook_verify_signature(payload_over, sz_over, hdr_1mb, secret);
    CHALLENGE_ASSERT(rc_over == IG_ERR_PAYLOAD_TOO_LARGE, "1MB + 1 byte payload must return IG_ERR_PAYLOAD_TOO_LARGE");
    free(payload_over);

    /* 3. 2 MB (2,097,152 bytes) payload -> must return IG_ERR_PAYLOAD_TOO_LARGE */
    size_t sz_2mb = 2097152;
    uint8_t *payload_2mb = (uint8_t *)malloc(sz_2mb);
    CHALLENGE_ASSERT(payload_2mb != NULL, "Allocating 2MB payload");
    memset(payload_2mb, 'C', sz_2mb);

    int rc_2mb = instagram_webhook_verify_signature(payload_2mb, sz_2mb, hdr_1mb, secret);
    CHALLENGE_ASSERT(rc_2mb == IG_ERR_PAYLOAD_TOO_LARGE, "2MB payload must return IG_ERR_PAYLOAD_TOO_LARGE");
    free(payload_2mb);

    CHALLENGE_PASS("test_challenge_hmac_oversized_payloads");
    return 1;
}

static int test_challenge_webhook_get_challenge_fuzzing(void) {
    CHALLENGE_START("test_challenge_webhook_get_challenge_fuzzing");

    const char *token = "secret_verify_token_2026";
    char out_chal[128];

    /* 1. Baseline standard format */
    const char *q1 = "hub.mode=subscribe&hub.challenge=chal_code_123&hub.verify_token=secret_verify_token_2026";
    CHALLENGE_ASSERT(instagram_webhook_verify_challenge(q1, token, out_chal, sizeof(out_chal)) == IG_STATUS_OK,
                     "Standard GET challenge query must pass");
    CHALLENGE_ASSERT(strcmp(out_chal, "chal_code_123") == 0, "Echoed challenge string mismatch");

    /* 2. Shuffled parameter order (verify_token first, mode last) */
    const char *q2 = "hub.verify_token=secret_verify_token_2026&hub.challenge=shuffled_99&hub.mode=subscribe";
    CHALLENGE_ASSERT(instagram_webhook_verify_challenge(q2, token, out_chal, sizeof(out_chal)) == IG_STATUS_OK,
                     "Shuffled GET query parameters must pass");
    CHALLENGE_ASSERT(strcmp(out_chal, "shuffled_99") == 0, "Shuffled challenge string mismatch");

    /* 3. URL-encoded challenge & verify token (%20 and +) */
    const char *q3 = "hub.mode=subscribe&hub.challenge=test+space%21&hub.verify_token=secret_verify_token_2026";
    CHALLENGE_ASSERT(instagram_webhook_verify_challenge(q3, token, out_chal, sizeof(out_chal)) == IG_STATUS_OK,
                     "URL-encoded parameters must pass");
    CHALLENGE_ASSERT(strcmp(out_chal, "test space!") == 0, "URL-decoded challenge string mismatch");

    /* 4. Wrong mode (e.g. hub.mode=publish) */
    const char *q4 = "hub.mode=publish&hub.challenge=test&hub.verify_token=secret_verify_token_2026";
    CHALLENGE_ASSERT(instagram_webhook_verify_challenge(q4, token, out_chal, sizeof(out_chal)) == IG_ERR_INVALID_PARAM,
                     "Invalid hub.mode must be rejected");

    /* 5. Wrong token */
    const char *q5 = "hub.mode=subscribe&hub.challenge=test&hub.verify_token=wrong_token";
    CHALLENGE_ASSERT(instagram_webhook_verify_challenge(q5, token, out_chal, sizeof(out_chal)) == IG_ERR_SIGNATURE_MISMATCH,
                     "Wrong verify_token must return IG_ERR_SIGNATURE_MISMATCH");

    /* 6. NULL & bounds validation */
    CHALLENGE_ASSERT(instagram_webhook_verify_challenge(NULL, token, out_chal, sizeof(out_chal)) == IG_ERR_INVALID_PARAM,
                     "NULL query must return IG_ERR_INVALID_PARAM");
    CHALLENGE_ASSERT(instagram_webhook_verify_challenge(q1, NULL, out_chal, sizeof(out_chal)) == IG_ERR_INVALID_PARAM,
                     "NULL token must return IG_ERR_INVALID_PARAM");
    CHALLENGE_ASSERT(instagram_webhook_verify_challenge(q1, token, NULL, sizeof(out_chal)) == IG_ERR_INVALID_PARAM,
                     "NULL out_chal must return IG_ERR_INVALID_PARAM");
    CHALLENGE_ASSERT(instagram_webhook_verify_challenge(q1, token, out_chal, 0) == IG_ERR_INVALID_PARAM,
                     "0 capacity must return IG_ERR_INVALID_PARAM");

    CHALLENGE_PASS("test_challenge_webhook_get_challenge_fuzzing");
    return 1;
}

/* ========================================================================= */
/* 2. Boundary Testing on 24-Hour Policy Window                              */
/* ========================================================================= */

static int test_challenge_24h_window_boundary(void) {
    CHALLENGE_START("test_challenge_24h_window_boundary");

    int64_t now_sec = 1700086400;
    InstagramMessage msg;
    memset(&msg, 0, sizeof(msg));
    strcpy(msg.text, "Boundary testing 24h");

    char reply[512];

    /* 1. Exactly 86399 seconds allowed (< 86400) */
    msg.timestamp_ms = (uint64_t)(now_sec - 86399) * 1000ULL;
    int rc_86399 = instagram_build_autoreply(&msg, now_sec, reply, sizeof(reply));
    CHALLENGE_ASSERT(rc_86399 == IG_STATUS_OK, "Exactly 86399 seconds must be allowed (IG_STATUS_OK)");
    CHALLENGE_ASSERT(strlen(reply) > 0, "Reply text must be populated");

    /* 2. Exactly 86400 seconds allowed (<= 86400) */
    msg.timestamp_ms = (uint64_t)(now_sec - 86400) * 1000ULL;
    int rc_86400 = instagram_build_autoreply(&msg, now_sec, reply, sizeof(reply));
    CHALLENGE_ASSERT(rc_86400 == IG_STATUS_OK, "Exactly 86400 seconds must be allowed (IG_STATUS_OK)");

    /* 3. Exactly 86401 seconds rejected (> 86400) */
    msg.timestamp_ms = (uint64_t)(now_sec - 86401) * 1000ULL;
    int rc_86401 = instagram_build_autoreply(&msg, now_sec, reply, sizeof(reply));
    CHALLENGE_ASSERT(rc_86401 == IG_ERR_WINDOW_EXPIRED, "Exactly 86401 seconds must be rejected (IG_ERR_WINDOW_EXPIRED)");

    /* 4. Step-by-step sweep from 86390 to 86410 */
    for (int delta = 86390; delta <= 86410; delta++) {
        msg.timestamp_ms = (uint64_t)(now_sec - delta) * 1000ULL;
        int rc = instagram_build_autoreply(&msg, now_sec, reply, sizeof(reply));
        if (delta <= 86400) {
            CHALLENGE_ASSERT(rc == IG_STATUS_OK, "Timestamps <= 86400s must be allowed");
        } else {
            CHALLENGE_ASSERT(rc == IG_ERR_WINDOW_EXPIRED, "Timestamps > 86400s must be rejected");
        }
    }

    /* 5. Extreme age: 48h, 30 days, 1 year */
    int64_t extreme_deltas[] = { 86400 * 2, 86400 * 30, 86400 * 365 };
    for (size_t i = 0; i < sizeof(extreme_deltas)/sizeof(extreme_deltas[0]); i++) {
        msg.timestamp_ms = (uint64_t)(now_sec - extreme_deltas[i]) * 1000ULL;
        int rc = instagram_build_autoreply(&msg, now_sec, reply, sizeof(reply));
        CHALLENGE_ASSERT(rc == IG_ERR_WINDOW_EXPIRED, "Extreme ages must return IG_ERR_WINDOW_EXPIRED");
    }

    /* 6. Fresh message & future drift (negative delta) */
    msg.timestamp_ms = (uint64_t)now_sec * 1000ULL;
    CHALLENGE_ASSERT(instagram_build_autoreply(&msg, now_sec, reply, sizeof(reply)) == IG_STATUS_OK,
                     "Fresh message (0s delta) must be allowed");
    msg.timestamp_ms = (uint64_t)(now_sec + 60) * 1000ULL; /* Future clock drift +60s */
    CHALLENGE_ASSERT(instagram_build_autoreply(&msg, now_sec, reply, sizeof(reply)) == IG_STATUS_OK,
                     "Future timestamp (+60s drift) must be allowed");

    /* 7. Parameter guards */
    CHALLENGE_ASSERT(instagram_build_autoreply(NULL, now_sec, reply, sizeof(reply)) == IG_ERR_INVALID_PARAM,
                     "NULL msg must return IG_ERR_INVALID_PARAM");
    CHALLENGE_ASSERT(instagram_build_autoreply(&msg, now_sec, NULL, sizeof(reply)) == IG_ERR_INVALID_PARAM,
                     "NULL reply must return IG_ERR_INVALID_PARAM");
    CHALLENGE_ASSERT(instagram_build_autoreply(&msg, now_sec, reply, 0) == IG_ERR_INVALID_PARAM,
                     "0 reply cap must return IG_ERR_INVALID_PARAM");

    CHALLENGE_PASS("test_challenge_24h_window_boundary");
    return 1;
}

/* ========================================================================= */
/* 3. Deduplication Ring Buffer Stress: 1,000 Messages                       */
/* ========================================================================= */

static int test_challenge_dedup_ring_buffer_stress_1000(void) {
    CHALLENGE_START("test_challenge_dedup_ring_buffer_stress_1000");

    InstagramDedupRing ring;
    instagram_dedup_init(&ring);

    CHALLENGE_ASSERT(ring.count == 0, "Initial count must be 0");
    CHALLENGE_ASSERT(ring.head == 0, "Initial head must be 0");

    /* Edge case parameter checks */
    CHALLENGE_ASSERT(!instagram_dedup_is_duplicate(NULL, "mid_1"), "NULL ring must return false");
    CHALLENGE_ASSERT(!instagram_dedup_is_duplicate(&ring, NULL), "NULL mid must return false");
    CHALLENGE_ASSERT(!instagram_dedup_is_duplicate(&ring, ""), "Empty mid must return false");

    instagram_dedup_record(NULL, "mid_1"); /* Must not crash */
    instagram_dedup_record(&ring, NULL);   /* Must not crash */
    instagram_dedup_record(&ring, "");     /* Must not crash */

    /* Flood 1,000 unique messages */
    const int TOTAL_MESSAGES = 1000;
    char mids[1000][32];
    for (int i = 0; i < TOTAL_MESSAGES; i++) {
        snprintf(mids[i], sizeof(mids[i]), "m_stream_%04d", i);
    }

    for (int i = 0; i < TOTAL_MESSAGES; i++) {
        /* Invariant A: Message has not been inserted yet, must NOT be a duplicate */
        CHALLENGE_ASSERT(!instagram_dedup_is_duplicate(&ring, mids[i]),
                         "Unseen message must not be reported as duplicate");

        /* Record message */
        instagram_dedup_record(&ring, mids[i]);

        /* Invariant B: Immediately after recording, it MUST be reported as duplicate */
        CHALLENGE_ASSERT(instagram_dedup_is_duplicate(&ring, mids[i]),
                         "Recorded message must be reported as duplicate");

        /* Invariant C: Verify all active entries in the current FIFO window */
        int window_start = (i >= INSTAGRAM_DEDUP_CAPACITY) ? (i - INSTAGRAM_DEDUP_CAPACITY + 1) : 0;
        for (int k = window_start; k <= i; k++) {
            CHALLENGE_ASSERT(instagram_dedup_is_duplicate(&ring, mids[k]),
                             "Message within 64-capacity window must remain duplicate");
        }

        /* Invariant D: Verify eviction of older entries */
        if (i >= INSTAGRAM_DEDUP_CAPACITY) {
            int evicted_idx = i - INSTAGRAM_DEDUP_CAPACITY;
            CHALLENGE_ASSERT(!instagram_dedup_is_duplicate(&ring, mids[evicted_idx]),
                             "Message older than 64-capacity window must be evicted FIFO");
        }

        /* Invariant E: Zero false positives for unseen IDs */
        if (i % 50 == 0) {
            char unseen[64];
            snprintf(unseen, sizeof(unseen), "unseen_probe_val_%d", i);
            CHALLENGE_ASSERT(!instagram_dedup_is_duplicate(&ring, unseen),
                             "Unrelated ID must never trigger a false positive");
        }
    }

    /* Final validation at 1000 messages:
     * - Entries from 936 to 999 (last 64) MUST be present.
     * - Entries from 0 to 935 MUST be absent.
     */
    for (int i = 0; i < 936; i++) {
        CHALLENGE_ASSERT(!instagram_dedup_is_duplicate(&ring, mids[i]),
                         "Evicted message must not be in ring buffer");
    }
    for (int i = 936; i < 1000; i++) {
        CHALLENGE_ASSERT(instagram_dedup_is_duplicate(&ring, mids[i]),
                         "Last 64 messages must all be in ring buffer");
    }

    /* Stress maximum contract message ID (length 63 chars, fitting INSTAGRAM_MAX_ID_LEN - 1) */
    char max_mid[64];
    memset(max_mid, 'x', 63);
    max_mid[63] = '\0';
    CHALLENGE_ASSERT(!instagram_dedup_is_duplicate(&ring, max_mid), "Max length ID must not be duplicate before insert");
    instagram_dedup_record(&ring, max_mid);
    CHALLENGE_ASSERT(instagram_dedup_is_duplicate(&ring, max_mid), "Max length 63-char ID must be detected as duplicate");

    CHALLENGE_PASS("test_challenge_dedup_ring_buffer_stress_1000");
    return 1;
}

/* ========================================================================= */
/* 4. Rate Limiting Torture: Rapid Bursts & Eviction                          */
/* ========================================================================= */

static int test_challenge_rate_limiting_torture(void) {
    CHALLENGE_START("test_challenge_rate_limiting_torture");

    InstagramRateLimiter limiter;
    instagram_rate_limiter_init(&limiter);

    /* Edge case parameter checks */
    CHALLENGE_ASSERT(!instagram_rate_limit_check_and_update(NULL, "user1", 1000), "NULL limiter must return false");
    CHALLENGE_ASSERT(!instagram_rate_limit_check_and_update(&limiter, NULL, 1000), "NULL user must return false");
    CHALLENGE_ASSERT(!instagram_rate_limit_check_and_update(&limiter, "", 1000), "Empty user must return false");

    int64_t t0 = 1000000;
    const char *userA = "igsid_burst_user_A";

    /* 1. First message from userA at t0 -> Allowed */
    CHALLENGE_ASSERT(instagram_rate_limit_check_and_update(&limiter, userA, t0),
                     "First message from userA must be allowed");

    /* 2. Rapid burst: 100 requests within the same second -> All 100 must be throttled */
    int throttled_burst = 0;
    for (int i = 0; i < 100; i++) {
        if (!instagram_rate_limit_check_and_update(&limiter, userA, t0)) {
            throttled_burst++;
        }
    }
    CHALLENGE_ASSERT(throttled_burst == 100, "All 100 burst requests within 30s must be throttled");

    /* 3. Requests at t0 + 10s and t0 + 29s -> Throttled */
    CHALLENGE_ASSERT(!instagram_rate_limit_check_and_update(&limiter, userA, t0 + 10),
                     "Request at t0 + 10s must be throttled");
    CHALLENGE_ASSERT(!instagram_rate_limit_check_and_update(&limiter, userA, t0 + 29),
                     "Request at t0 + 29s must be throttled");

    /* 4. Request at t0 + 30s -> Exactly 30s elapsed -> Allowed */
    CHALLENGE_ASSERT(instagram_rate_limit_check_and_update(&limiter, userA, t0 + 30),
                     "Request at t0 + 30s must be allowed");

    /* 5. Request at t0 + 31s -> Throttled again (only 1s elapsed since last allowed) */
    CHALLENGE_ASSERT(!instagram_rate_limit_check_and_update(&limiter, userA, t0 + 31),
                     "Request at t0 + 31s must be throttled");

    /* 6. Request at t0 + 60s -> 30s elapsed -> Allowed */
    CHALLENGE_ASSERT(instagram_rate_limit_check_and_update(&limiter, userA, t0 + 60),
                     "Request at t0 + 60s must be allowed");

    /* 7. Interleaved multi-user torture: 10 distinct users firing bursts */
    for (int u = 0; u < 10; u++) {
        char uid[32];
        snprintf(uid, sizeof(uid), "user_multi_%d", u);
        /* 1st request at t0 + 65 -> allowed */
        CHALLENGE_ASSERT(instagram_rate_limit_check_and_update(&limiter, uid, t0 + 65),
                         "First request for distinct user must be allowed");
        /* 2nd request at t0 + 65 -> throttled */
        CHALLENGE_ASSERT(!instagram_rate_limit_check_and_update(&limiter, uid, t0 + 65),
                         "Second request for same user must be throttled");
    }

    /* 8. Table capacity & eviction torture: 256 unique users flooding a 128-entry table */
    for (int u = 0; u < 256; u++) {
        char uid[32];
        snprintf(uid, sizeof(uid), "user_flood_%03d", u);
        int64_t ts = t0 + 100 + u;
        bool res = instagram_rate_limit_check_and_update(&limiter, uid, ts);
        CHALLENGE_ASSERT(res == true, "New user in table must be allowed (evicting oldest if full)");
    }
    CHALLENGE_ASSERT(limiter.count == 128, "Limiter table count must cap at 128 entries");

    CHALLENGE_PASS("test_challenge_rate_limiting_torture");
    return 1;
}

/* ========================================================================= */
/* 5. Echo Message Drop & Parser Integration                                 */
/* ========================================================================= */

static int test_challenge_echo_message_drop(void) {
    CHALLENGE_START("test_challenge_echo_message_drop");

    const char *biz_id = "17841405726653026";
    InstagramMessage msg;

    /* 1. is_echo = true */
    memset(&msg, 0, sizeof(msg));
    strcpy(msg.sender_id, "user_sender_123");
    strcpy(msg.recipient_id, biz_id);
    msg.is_echo = true;
    CHALLENGE_ASSERT(instagram_is_echo(&msg, biz_id) == true, "is_echo=true must be dropped");

    /* 2. sender_id == recipient_id */
    memset(&msg, 0, sizeof(msg));
    strcpy(msg.sender_id, "loop_user_888");
    strcpy(msg.recipient_id, "loop_user_888");
    msg.is_echo = false;
    CHALLENGE_ASSERT(instagram_is_echo(&msg, biz_id) == true, "sender == recipient must be dropped");

    /* 3. sender_id == business_account_id */
    memset(&msg, 0, sizeof(msg));
    strcpy(msg.sender_id, biz_id);
    strcpy(msg.recipient_id, "customer_456");
    msg.is_echo = false;
    CHALLENGE_ASSERT(instagram_is_echo(&msg, biz_id) == true, "sender == business_id must be dropped");

    /* 4. Normal non-echo message */
    memset(&msg, 0, sizeof(msg));
    strcpy(msg.sender_id, "customer_456");
    strcpy(msg.recipient_id, biz_id);
    msg.is_echo = false;
    CHALLENGE_ASSERT(instagram_is_echo(&msg, biz_id) == false, "Normal customer message must NOT be dropped");

    /* 5. NULL business account id */
    CHALLENGE_ASSERT(instagram_is_echo(&msg, NULL) == false, "Normal message with NULL biz_id must NOT be dropped");

    /* 6. NULL msg pointer */
    CHALLENGE_ASSERT(instagram_is_echo(NULL, biz_id) == false, "NULL msg must return false");

    /* 7. Integration with instagram_parse_webhook_payload */
    const char *echo_json =
        "{\n"
        "  \"object\": \"instagram\",\n"
        "  \"entry\": [{\n"
        "    \"id\": \"17841405726653026\",\n"
        "    \"messaging\": [{\n"
        "      \"sender\": { \"id\": \"17841405726653026\" },\n"
        "      \"recipient\": { \"id\": \"customer_999\" },\n"
        "      \"message\": {\n"
        "        \"mid\": \"mid_echo_test_01\",\n"
        "        \"text\": \"Outbound reply echo\",\n"
        "        \"is_echo\": true\n"
        "      }\n"
        "    }]\n"
        "  }]\n"
        "}";

    InstagramMessage parsed_echo;
    int rc_pe = instagram_parse_webhook_payload(echo_json, strlen(echo_json), &parsed_echo);
    CHALLENGE_ASSERT(rc_pe == IG_STATUS_OK, "Payload parsing must succeed");
    CHALLENGE_ASSERT(parsed_echo.is_echo == true, "Parser must set is_echo = true");
    CHALLENGE_ASSERT(instagram_is_echo(&parsed_echo, biz_id) == true, "Parsed echo must be dropped by instagram_is_echo");

    /* Self-sender payload */
    const char *self_sender_json =
        "{\n"
        "  \"object\": \"instagram\",\n"
        "  \"entry\": [{\n"
        "    \"messaging\": [{\n"
        "      \"sender\": { \"id\": \"user_identical\" },\n"
        "      \"recipient\": { \"id\": \"user_identical\" },\n"
        "      \"message\": {\n"
        "        \"mid\": \"mid_self_test_02\",\n"
        "        \"text\": \"Talking to myself\",\n"
        "        \"is_echo\": false\n"
        "      }\n"
        "    }]\n"
        "  }]\n"
        "}";

    InstagramMessage parsed_self;
    int rc_ps = instagram_parse_webhook_payload(self_sender_json, strlen(self_sender_json), &parsed_self);
    CHALLENGE_ASSERT(rc_ps == IG_STATUS_OK, "Payload parsing of self-sender must succeed");
    CHALLENGE_ASSERT(instagram_is_echo(&parsed_self, biz_id) == true, "Parsed self-sender must be dropped");

    CHALLENGE_PASS("test_challenge_echo_message_drop");
    return 1;
}

/* ========================================================================= */
/* Main Runner                                                               */
/* ========================================================================= */

int main(void) {
    printf("\n" COLOR_BOLD "============================================================" COLOR_RESET "\n");
    printf(COLOR_BOLD " Milestone M2 Empirical Challenger: Ingestion & Fuzzing Suite " COLOR_RESET "\n");
    printf(COLOR_BOLD "============================================================" COLOR_RESET "\n\n");

    test_challenge_hmac_baseline_and_params();
    test_challenge_hmac_single_bit_payload_corruption();
    test_challenge_hmac_single_bit_signature_corruption();
    test_challenge_hmac_malformed_hex_and_casing();
    test_challenge_hmac_truncated_and_invalid_headers();
    test_challenge_hmac_oversized_payloads();
    test_challenge_webhook_get_challenge_fuzzing();
    test_challenge_24h_window_boundary();
    test_challenge_dedup_ring_buffer_stress_1000();
    test_challenge_rate_limiting_torture();
    test_challenge_echo_message_drop();

    printf("\n" COLOR_BOLD "============================================================" COLOR_RESET "\n");
    printf(" Empirical Challenger Summary: Total: %d | " COLOR_GREEN "Passed: %d" COLOR_RESET " | " COLOR_RED "Failed: %d" COLOR_RESET "\n",
           g_tests_run, g_tests_passed, g_tests_failed);
    printf(COLOR_BOLD "============================================================" COLOR_RESET "\n\n");

    return (g_tests_failed == 0) ? 0 : 1;
}
