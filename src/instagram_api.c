/**
 * @file instagram_api.c
 * @brief Hardened Implementation of Instagram Webhook & Graph API Client.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "instagram_api.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <curl/curl.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>

/* Helper buffer for libcurl responses */
typedef struct {
    char   *data;
    size_t  len;
    size_t  cap;
} HttpMemoryBuffer;

static size_t http_write_cb(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t total = size * nmemb;
    HttpMemoryBuffer *mem = (HttpMemoryBuffer *)userp;

    if (mem->len + total + 1 > mem->cap) {
        size_t new_cap = (mem->cap == 0) ? 4096 : (mem->cap * 2);
        while (mem->len + total + 1 > new_cap) {
            new_cap *= 2;
        }
        char *ptr = (char *)realloc(mem->data, new_cap);
        if (!ptr) return 0;
        mem->data = ptr;
        mem->cap = new_cap;
    }

    memcpy(mem->data + mem->len, contents, total);
    mem->len += total;
    mem->data[mem->len] = '\0';
    return total;
}

/* ========================================================================= */
/* Lightweight JSON & Query String Utilities                                 */
/* ========================================================================= */

static void url_decode(const char *src, char *dst, size_t dst_cap) {
    size_t s = 0;
    size_t d = 0;
    while (src[s] != '\0' && d + 1 < dst_cap) {
        if (src[s] == '%' && src[s + 1] != '\0' && src[s + 2] != '\0') {
            char hex[3] = { src[s + 1], src[s + 2], '\0' };
            char *end = NULL;
            long val = strtol(hex, &end, 16);
            if (end && *end == '\0') {
                dst[d++] = (char)val;
                s += 3;
                continue;
            }
        } else if (src[s] == '+') {
            dst[d++] = ' ';
            s++;
            continue;
        }
        dst[d++] = src[s++];
    }
    dst[d] = '\0';
}

static int get_query_param(const char *query, const char *param_name, char *out_val, size_t out_cap) {
    if (!query || !param_name || !out_val || out_cap == 0) return -1;
    out_val[0] = '\0';

    size_t name_len = strlen(param_name);
    const char *p = query;

    while (*p != '\0') {
        const char *amp = strchr(p, '&');
        size_t part_len = amp ? (size_t)(amp - p) : strlen(p);

        if (strncmp(p, param_name, name_len) == 0 && p[name_len] == '=') {
            const char *val_start = p + name_len + 1;
            size_t val_len = part_len - (name_len + 1);
            char encoded[512];
            if (val_len >= sizeof(encoded)) val_len = sizeof(encoded) - 1;
            memcpy(encoded, val_start, val_len);
            encoded[val_len] = '\0';
            url_decode(encoded, out_val, out_cap);
            return 0;
        }

        if (!amp) break;
        p = amp + 1;
    }
    return -1;
}

static const char *json_skip_whitespace(const char *p) {
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
        p++;
    }
    return p;
}

static int json_extract_string_value(const char *json, const char *key, char *out_val, size_t out_cap) {
    if (!json || !key || !out_val || out_cap == 0) return -1;
    out_val[0] = '\0';

    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);

    const char *p = strstr(json, pattern);
    if (!p) return -1;

    p += strlen(pattern);
    p = json_skip_whitespace(p);
    if (*p != ':') return -1;
    p++;
    p = json_skip_whitespace(p);

    if (*p != '"') return -1;
    p++; /* skip opening quote */

    size_t idx = 0;
    while (*p && *p != '"' && idx + 1 < out_cap) {
        if (*p == '\\' && *(p + 1) != '\0') {
            p++;
            switch (*p) {
                case '"':  out_val[idx++] = '"'; break;
                case '\\': out_val[idx++] = '\\'; break;
                case '/':  out_val[idx++] = '/'; break;
                case 'n':  out_val[idx++] = '\n'; break;
                case 'r':  out_val[idx++] = '\r'; break;
                case 't':  out_val[idx++] = '\t'; break;
                default:   out_val[idx++] = *p; break;
            }
        } else {
            out_val[idx++] = *p;
        }
        p++;
    }
    out_val[idx] = '\0';
    return 0;
}

static int json_extract_int64_value(const char *json, const char *key, uint64_t *out_val) {
    if (!json || !key || !out_val) return -1;

    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);

    const char *p = strstr(json, pattern);
    if (!p) return -1;

    p += strlen(pattern);
    p = json_skip_whitespace(p);
    if (*p != ':') return -1;
    p++;
    p = json_skip_whitespace(p);

    char *end = NULL;
    unsigned long long val = strtoull(p, &end, 10);
    if (end == p) return -1;
    *out_val = (uint64_t)val;
    return 0;
}

static int json_extract_bool_value(const char *json, const char *key, bool *out_val) {
    if (!json || !key || !out_val) return -1;

    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);

    const char *p = strstr(json, pattern);
    if (!p) return -1;

    p += strlen(pattern);
    p = json_skip_whitespace(p);
    if (*p != ':') return -1;
    p++;
    p = json_skip_whitespace(p);

    if (strncmp(p, "true", 4) == 0) {
        *out_val = true;
        return 0;
    } else if (strncmp(p, "false", 5) == 0) {
        *out_val = false;
        return 0;
    }
    return -1;
}

/* ========================================================================= */
/* Feature 14: Webhook Verification & HMAC-SHA256 Ingress                    */
/* ========================================================================= */

int instagram_webhook_verify_challenge(const char *query_string,
                                      const char *configured_verify_token,
                                      char *out_challenge,
                                      size_t challenge_cap) {
    if (!query_string || !configured_verify_token || !out_challenge || challenge_cap == 0) {
        return IG_ERR_INVALID_PARAM;
    }
    out_challenge[0] = '\0';

    char mode[64] = {0};
    char verify_token[256] = {0};
    char challenge[256] = {0};

    if (get_query_param(query_string, "hub.mode", mode, sizeof(mode)) != 0 ||
        get_query_param(query_string, "hub.verify_token", verify_token, sizeof(verify_token)) != 0 ||
        get_query_param(query_string, "hub.challenge", challenge, sizeof(challenge)) != 0) {
        return IG_ERR_INVALID_PARAM;
    }

    if (strcmp(mode, "subscribe") != 0) {
        return IG_ERR_INVALID_PARAM;
    }

    /* Constant-time verification of webhook verify token */
    size_t expected_len = strlen(configured_verify_token);
    size_t actual_len = strlen(verify_token);
    if (actual_len != expected_len ||
        CRYPTO_memcmp(verify_token, configured_verify_token, expected_len) != 0) {
        return IG_ERR_SIGNATURE_MISMATCH;
    }

    size_t chal_len = strlen(challenge);
    if (chal_len >= challenge_cap) {
        chal_len = challenge_cap - 1;
    }
    memcpy(out_challenge, challenge, chal_len);
    out_challenge[chal_len] = '\0';

    return IG_STATUS_OK;
}

int instagram_webhook_verify_signature(const uint8_t *payload,
                                      size_t payload_len,
                                      const char *signature_header,
                                      const char *app_secret) {
    if (!payload || !app_secret) {
        return IG_ERR_INVALID_PARAM;
    }
    if (!signature_header || signature_header[0] == '\0') {
        return IG_ERR_MISSING_HEADER;
    }
    if (payload_len == 0) {
        return IG_ERR_EMPTY_PAYLOAD;
    }
    if (payload_len > 1048576) { /* 1 MB */
        return IG_ERR_PAYLOAD_TOO_LARGE;
    }

    const char *prefix = "sha256=";
    size_t prefix_len = strlen(prefix);
    if (strncmp(signature_header, prefix, prefix_len) != 0) {
        return IG_ERR_SIGNATURE_MISMATCH;
    }

    const char *received_hex = signature_header + prefix_len;
    if (strlen(received_hex) != 64) {
        return IG_ERR_SIGNATURE_MISMATCH;
    }

    /* Compute HMAC-SHA256 */
    uint8_t digest[32];
    unsigned int digest_len = 32;

    if (!HMAC(EVP_sha256(),
              app_secret, (int)strlen(app_secret),
              payload, payload_len,
              digest, &digest_len)) {
        return IG_ERR_SIGNATURE_MISMATCH;
    }

    char computed_hex[65];
    for (int i = 0; i < 32; i++) {
        snprintf(computed_hex + (i * 2), 3, "%02x", digest[i]);
    }
    computed_hex[64] = '\0';

    /* Constant-time comparison to prevent timing attacks (CWE-208) */
    if (CRYPTO_memcmp(computed_hex, received_hex, 64) != 0) {
        return IG_ERR_SIGNATURE_MISMATCH;
    }

    return IG_STATUS_OK;
}

/* ========================================================================= */
/* Feature 15: Payload Parser, Echo Filter, 64-mid Dedup                     */
/* ========================================================================= */

void instagram_dedup_init(InstagramDedupRing *ring) {
    if (!ring) return;
    memset(ring, 0, sizeof(*ring));
}

bool instagram_dedup_is_duplicate(const InstagramDedupRing *ring, const char *mid) {
    if (!ring || !mid || mid[0] == '\0') return false;

    size_t limit = (ring->count < INSTAGRAM_DEDUP_CAPACITY) ? ring->count : INSTAGRAM_DEDUP_CAPACITY;
    for (size_t i = 0; i < limit; i++) {
        if (strcmp(ring->mids[i], mid) == 0) {
            return true;
        }
    }
    return false;
}

void instagram_dedup_record(InstagramDedupRing *ring, const char *mid) {
    if (!ring || !mid || mid[0] == '\0') return;

    size_t idx = ring->head % INSTAGRAM_DEDUP_CAPACITY;
    strncpy(ring->mids[idx], mid, sizeof(ring->mids[idx]) - 1);
    ring->mids[idx][sizeof(ring->mids[idx]) - 1] = '\0';

    ring->head++;
    if (ring->count < INSTAGRAM_DEDUP_CAPACITY) {
        ring->count++;
    }
}

int instagram_parse_webhook_payload(const char *payload_json,
                                   size_t payload_len,
                                   InstagramMessage *out_msg) {
    if (!payload_json || payload_len == 0 || !out_msg) {
        return IG_ERR_EMPTY_PAYLOAD;
    }
    memset(out_msg, 0, sizeof(*out_msg));

    /* Basic sanity check for JSON brackets */
    const char *first = json_skip_whitespace(payload_json);
    if (*first != '{' && *first != '[') {
        return IG_ERR_JSON_PARSE;
    }

    /* 1. Extract sender ID */
    const char *sender_section = strstr(payload_json, "\"sender\"");
    if (sender_section) {
        json_extract_string_value(sender_section, "id", out_msg->sender_id, sizeof(out_msg->sender_id));
    } else {
        json_extract_string_value(payload_json, "sender_id", out_msg->sender_id, sizeof(out_msg->sender_id));
    }

    /* 2. Extract recipient ID */
    const char *recipient_section = strstr(payload_json, "\"recipient\"");
    if (recipient_section) {
        json_extract_string_value(recipient_section, "id", out_msg->recipient_id, sizeof(out_msg->recipient_id));
    } else {
        json_extract_string_value(payload_json, "recipient_id", out_msg->recipient_id, sizeof(out_msg->recipient_id));
    }

    /* 3. Extract message ID and text */
    const char *msg_section = strstr(payload_json, "\"message\"");
    if (msg_section) {
        if (json_extract_string_value(msg_section, "mid", out_msg->message_id, sizeof(out_msg->message_id)) != 0) {
            json_extract_string_value(msg_section, "id", out_msg->message_id, sizeof(out_msg->message_id));
        }
        json_extract_string_value(msg_section, "text", out_msg->text, sizeof(out_msg->text));

        bool echo_val = false;
        if (json_extract_bool_value(msg_section, "is_echo", &echo_val) == 0) {
            out_msg->is_echo = echo_val;
        }
    } else {
        json_extract_string_value(payload_json, "message_id", out_msg->message_id, sizeof(out_msg->message_id));
        json_extract_string_value(payload_json, "text", out_msg->text, sizeof(out_msg->text));
    }

    /* 4. Extract timestamp */
    uint64_t ts = 0;
    if (json_extract_int64_value(payload_json, "timestamp", &ts) == 0 ||
        json_extract_int64_value(payload_json, "timestamp_ms", &ts) == 0 ||
        json_extract_int64_value(payload_json, "time", &ts) == 0) {
        out_msg->timestamp_ms = ts;
    }

    /* Check minimum required fields: mid and sender_id or text */
    if (out_msg->message_id[0] == '\0' && out_msg->text[0] == '\0') {
        return IG_ERR_JSON_PARSE;
    }

    return IG_STATUS_OK;
}

bool instagram_is_echo(const InstagramMessage *msg, const char *business_account_id) {
    if (!msg) return false;
    if (msg->is_echo) return true;

    if (msg->sender_id[0] != '\0' && msg->recipient_id[0] != '\0' &&
        strcmp(msg->sender_id, msg->recipient_id) == 0) {
        return true;
    }

    if (business_account_id && business_account_id[0] != '\0' &&
        msg->sender_id[0] != '\0' &&
        strcmp(msg->sender_id, business_account_id) == 0) {
        return true;
    }

    return false;
}

/* ========================================================================= */
/* Feature 16: Auto-Reply FSM & Graph API Client                             */
/* ========================================================================= */

void instagram_rate_limiter_init(InstagramRateLimiter *limiter) {
    if (!limiter) return;
    memset(limiter, 0, sizeof(*limiter));
}

bool instagram_rate_limit_check_and_update(InstagramRateLimiter *limiter,
                                           const char *igsid,
                                           int64_t now_sec) {
    if (!limiter || !igsid || igsid[0] == '\0') return false;

    for (size_t i = 0; i < limiter->count; i++) {
        if (strcmp(limiter->entries[i].igsid, igsid) == 0) {
            if (now_sec - limiter->entries[i].last_reply_sec < INSTAGRAM_USER_RATE_LIMIT) {
                return false; /* Rate limited */
            }
            limiter->entries[i].last_reply_sec = now_sec;
            return true;
        }
    }

    if (limiter->count < sizeof(limiter->entries) / sizeof(limiter->entries[0])) {
        strncpy(limiter->entries[limiter->count].igsid, igsid, sizeof(limiter->entries[limiter->count].igsid) - 1);
        limiter->entries[limiter->count].last_reply_sec = now_sec;
        limiter->count++;
        return true;
    }

    /* Evict oldest */
    size_t oldest = 0;
    int64_t min_time = limiter->entries[0].last_reply_sec;
    for (size_t i = 1; i < limiter->count; i++) {
        if (limiter->entries[i].last_reply_sec < min_time) {
            min_time = limiter->entries[i].last_reply_sec;
            oldest = i;
        }
    }
    strncpy(limiter->entries[oldest].igsid, igsid, sizeof(limiter->entries[oldest].igsid) - 1);
    limiter->entries[oldest].last_reply_sec = now_sec;
    return true;
}

static bool str_contains_case_insensitive(const char *haystack, const char *needle) {
    if (!haystack || !needle) return false;
    size_t needle_len = strlen(needle);
    if (needle_len == 0) return true;

    for (const char *h = haystack; *h != '\0'; h++) {
        if (strncasecmp(h, needle, needle_len) == 0) {
            return true;
        }
    }
    return false;
}

int instagram_build_autoreply(const InstagramMessage *msg,
                             int64_t now_sec,
                             char *out_reply,
                             size_t reply_cap) {
    if (!msg || !out_reply || reply_cap == 0) {
        return IG_ERR_INVALID_PARAM;
    }
    out_reply[0] = '\0';

    /* Enforce 24-hour messaging policy window */
    if (msg->timestamp_ms > 0) {
        int64_t msg_sec = (int64_t)(msg->timestamp_ms / 1000);
        if (now_sec - msg_sec > INSTAGRAM_WINDOW_24H_SEC) {
            return IG_ERR_WINDOW_EXPIRED;
        }
    }

    const char *greeting_reply =
        "Hello! Welcome to our family business page. Send us your favorite book, movie, recipe, or quote recommendations!";
    const char *faq_reply =
        "We are open Monday to Friday from 9 AM to 5 PM. Feel free to leave a note or recommendation anytime!";
    const char *fallback_reply =
        "Thank you for reaching out! We have received your message and our team will get back to you shortly.";

    const char *chosen = fallback_reply;

    /* Check Greeting Intent */
    if (str_contains_case_insensitive(msg->text, "hi") ||
        str_contains_case_insensitive(msg->text, "hello") ||
        str_contains_case_insensitive(msg->text, "hey") ||
        str_contains_case_insensitive(msg->text, "good morning") ||
        str_contains_case_insensitive(msg->text, "good afternoon") ||
        str_contains_case_insensitive(msg->text, "good evening")) {
        chosen = greeting_reply;
    }
    /* Check FAQ Intent */
    else if (str_contains_case_insensitive(msg->text, "hours") ||
             str_contains_case_insensitive(msg->text, "open") ||
             str_contains_case_insensitive(msg->text, "location") ||
             str_contains_case_insensitive(msg->text, "address") ||
             str_contains_case_insensitive(msg->text, "contact") ||
             str_contains_case_insensitive(msg->text, "help")) {
        chosen = faq_reply;
    }

    strncpy(out_reply, chosen, reply_cap - 1);
    out_reply[reply_cap - 1] = '\0';

    return IG_STATUS_OK;
}

int instagram_send_message(const AppConfig *cfg,
                          const char *recipient_igsid,
                          const char *text,
                          char *out_message_id,
                          size_t mid_cap) {
    if (!cfg || !recipient_igsid || !text) {
        return IG_ERR_INVALID_PARAM;
    }
    if (out_message_id && mid_cap > 0) {
        out_message_id[0] = '\0';
    }

    char url[512];
    if (cfg->mock_external_apis && cfg->mock_server_port > 0) {
        snprintf(url, sizeof(url), "http://%s:%d/v21.0/me/messages",
                 cfg->mock_server_host[0] ? cfg->mock_server_host : "127.0.0.1",
                 cfg->mock_server_port);
    } else {
        const char *base = cfg->instagram_graph_base_url[0] ? cfg->instagram_graph_base_url : "https://graph.facebook.com";
        const char *ver = cfg->instagram_api_version[0] ? cfg->instagram_api_version : "v21.0";
        snprintf(url, sizeof(url), "%s/%s/me/messages", base, ver);
    }

    /* Format JSON body escaping quotes */
    char escaped_text[INSTAGRAM_MAX_TEXT_LEN * 2];
    size_t e = 0;
    for (size_t i = 0; text[i] != '\0' && e + 2 < sizeof(escaped_text); i++) {
        if (text[i] == '"' || text[i] == '\\') {
            escaped_text[e++] = '\\';
        }
        escaped_text[e++] = text[i];
    }
    escaped_text[e] = '\0';

    char body[sizeof(escaped_text) + 256];
    snprintf(body, sizeof(body),
             "{\"recipient\":{\"id\":\"%s\"},\"message\":{\"text\":\"%s\"}}",
             recipient_igsid, escaped_text);

    CURL *curl = curl_easy_init();
    if (!curl) return IG_ERR_HTTP_SEND;

    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");

    char auth_header[600];
    snprintf(auth_header, sizeof(auth_header), "Authorization: Bearer %s",
             cfg->instagram_access_token[0] ? cfg->instagram_access_token : "mock_access_token");
    headers = curl_slist_append(headers, auth_header);

    HttpMemoryBuffer resp = {0};

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&resp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    int status = IG_STATUS_OK;
    if (res != CURLE_OK || http_code < 200 || http_code >= 300) {
        status = IG_ERR_HTTP_SEND;
    } else if (resp.data && out_message_id && mid_cap > 0) {
        if (json_extract_string_value(resp.data, "message_id", out_message_id, mid_cap) != 0) {
            json_extract_string_value(resp.data, "id", out_message_id, mid_cap);
        }
    }

    if (resp.data) free(resp.data);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    return status;
}
