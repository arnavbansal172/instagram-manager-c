/**
 * @file instagram_api.h
 * @brief Instagram Business Account Messaging, Webhook & Meta Graph API Client.
 *
 * Implements Features 14, 15, and 16:
 * - Webhook GET challenge verification (hub.challenge, hub.verify_token)
 * - Webhook POST HMAC-SHA256 signature verification (X-Hub-Signature-256)
 * - JSON payload parsing, echo filtering, and 64-entry ring buffer deduplication
 * - Contextual auto-reply FSM with 24-hour policy window & per-user rate limiting
 * - Meta Graph API v21.0 Send API client with dynamic mock port routing
 */

#ifndef INSTAGRAM_API_H
#define INSTAGRAM_API_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "config.h"

#ifdef __cplusplus
extern "C" {
#endif

#define INSTAGRAM_MAX_ID_LEN       64
#define INSTAGRAM_MAX_TEXT_LEN     4096
#define INSTAGRAM_MAX_SIGNATURE    128
#define INSTAGRAM_DEDUP_CAPACITY   64
#define INSTAGRAM_WINDOW_24H_SEC   86400
#define INSTAGRAM_USER_RATE_LIMIT  30 /* Seconds */

typedef enum {
    IG_STATUS_OK                    =  0,
    IG_ERR_INVALID_PARAM            = -1,
    IG_ERR_SIGNATURE_MISMATCH       = -2,
    IG_ERR_MISSING_HEADER           = -3,
    IG_ERR_EMPTY_PAYLOAD            = -4,
    IG_ERR_PAYLOAD_TOO_LARGE        = -5,
    IG_ERR_WINDOW_EXPIRED           = -6,
    IG_ERR_RATE_LIMITED             = -7,
    IG_ERR_JSON_PARSE               = -8,
    IG_ERR_HTTP_SEND                = -9
} InstagramStatus;

typedef struct {
    char     sender_id[INSTAGRAM_MAX_ID_LEN];
    char     recipient_id[INSTAGRAM_MAX_ID_LEN];
    char     message_id[INSTAGRAM_MAX_ID_LEN];
    char     text[INSTAGRAM_MAX_TEXT_LEN];
    uint64_t timestamp_ms;
    bool     is_echo;
} InstagramMessage;

typedef struct {
    char   mids[INSTAGRAM_DEDUP_CAPACITY][INSTAGRAM_MAX_ID_LEN];
    size_t head;
    size_t count;
} InstagramDedupRing;

typedef struct {
    char    igsid[INSTAGRAM_MAX_ID_LEN];
    int64_t last_reply_sec;
} InstagramRateLimitEntry;

typedef struct {
    InstagramRateLimitEntry entries[128];
    size_t                  count;
} InstagramRateLimiter;

/* ========================================================================= */
/* Feature 14: Webhook Verification & HMAC-SHA256 Ingress                    */
/* ========================================================================= */

/**
 * @brief Verify GET webhook challenge request from Meta.
 *
 * Verifies hub.mode == "subscribe" and hub.verify_token matches configured token
 * in constant time. Upon success, copies hub.challenge to out_challenge.
 *
 * @param query_string Query string (e.g. "hub.mode=subscribe&hub.challenge=...&hub.verify_token=...").
 * @param configured_verify_token Expected verify token from AppConfig.
 * @param out_challenge Output buffer for echoed challenge string.
 * @param challenge_cap Capacity of output buffer.
 * @return IG_STATUS_OK on success, or negative error code.
 */
int instagram_webhook_verify_challenge(const char *query_string,
                                      const char *configured_verify_token,
                                      char *out_challenge,
                                      size_t challenge_cap);

/**
 * @brief Verify POST webhook payload signature against X-Hub-Signature-256.
 *
 * Computes HMAC-SHA256 over raw payload bytes using app_secret and performs
 * constant-time comparison via CRYPTO_memcmp.
 *
 * @param payload Raw incoming payload bytes.
 * @param payload_len Length of payload in bytes.
 * @param signature_header Verbatim X-Hub-Signature-256 header (format: "sha256=<64_hex_chars>").
 * @param app_secret Instagram app secret from configuration.
 * @return IG_STATUS_OK on success, or negative error code.
 */
int instagram_webhook_verify_signature(const uint8_t *payload,
                                      size_t payload_len,
                                      const char *signature_header,
                                      const char *app_secret);

/* ========================================================================= */
/* Feature 15: Payload Parser, Echo Filter, 64-mid Dedup                     */
/* ========================================================================= */

/**
 * @brief Initialize message deduplication ring buffer.
 */
void instagram_dedup_init(InstagramDedupRing *ring);

/**
 * @brief Check if message ID was already processed.
 *
 * @param ring Deduplication ring buffer.
 * @param mid Message identifier string.
 * @return true if duplicate, false if new.
 */
bool instagram_dedup_is_duplicate(const InstagramDedupRing *ring, const char *mid);

/**
 * @brief Record processed message ID in deduplication ring buffer.
 *
 * @param ring Deduplication ring buffer.
 * @param mid Message identifier string.
 */
void instagram_dedup_record(InstagramDedupRing *ring, const char *mid);

/**
 * @brief Parse incoming JSON webhook payload into structured InstagramMessage.
 *
 * Extracts sender ID, recipient ID, timestamp, mid, text, and is_echo flag.
 *
 * @param payload_json JSON string.
 * @param payload_len Length of JSON string.
 * @param out_msg Output structured message.
 * @return IG_STATUS_OK on success, or negative error code.
 */
int instagram_parse_webhook_payload(const char *payload_json,
                                   size_t payload_len,
                                   InstagramMessage *out_msg);

/**
 * @brief Determine if message is an echo or self-originating message.
 *
 * Drops messages where is_echo is true, sender_id == recipient_id, or
 * sender_id matches the business account ID.
 *
 * @param msg Incoming parsed message.
 * @param business_account_id Configured Instagram business account ID (may be NULL).
 * @return true if message should be dropped as an echo, false otherwise.
 */
bool instagram_is_echo(const InstagramMessage *msg, const char *business_account_id);

/* ========================================================================= */
/* Feature 16: Auto-Reply FSM & Graph API Client                             */
/* ========================================================================= */

/**
 * @brief Initialize per-user rate limiter.
 */
void instagram_rate_limiter_init(InstagramRateLimiter *limiter);

/**
 * @brief Check rate limit for user and update timestamp if allowed.
 *
 * Enforces >= 30 second interval between replies to the same IGSID.
 *
 * @param limiter Rate limiter state.
 * @param igsid User identifier.
 * @param now_sec Current UNIX timestamp in seconds.
 * @return true if reply is allowed, false if rate limited.
 */
bool instagram_rate_limit_check_and_update(InstagramRateLimiter *limiter,
                                           const char *igsid,
                                           int64_t now_sec);

/**
 * @brief Construct contextual auto-reply based on message intent and policy window.
 *
 * Enforces 24-hour messaging policy window (delta <= 86400 seconds).
 * Matches greeting, FAQ, or generic fallback intent.
 *
 * @param msg Parsed incoming message.
 * @param now_sec Current UNIX timestamp in seconds.
 * @param out_reply Output buffer for reply text.
 * @param reply_cap Capacity of output buffer.
 * @return IG_STATUS_OK on success, IG_ERR_WINDOW_EXPIRED if >24h, or negative error code.
 */
int instagram_build_autoreply(const InstagramMessage *msg,
                             int64_t now_sec,
                             char *out_reply,
                             size_t reply_cap);

/**
 * @brief Send outbound direct message via Meta Graph API v21.0.
 *
 * Routes dynamically to mock server when cfg->mock_external_apis is set.
 *
 * @param cfg Application configuration.
 * @param recipient_igsid Target recipient user ID.
 * @param text Outgoing message text.
 * @param out_message_id Output buffer for returned message ID (optional, may be NULL).
 * @param mid_cap Capacity of out_message_id buffer.
 * @return IG_STATUS_OK on success, or negative error code.
 */
int instagram_send_message(const AppConfig *cfg,
                          const char *recipient_igsid,
                          const char *text,
                          char *out_message_id,
                          size_t mid_cap);

#ifdef __cplusplus
}
#endif

#endif /* INSTAGRAM_API_H */
