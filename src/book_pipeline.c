/**
 * @file book_pipeline.c
 * @brief Hardened Implementation of Public Domain Book Ingestion & Google Play Books Upload.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "book_pipeline.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

/* Helper: memory buffer for curl downloads */
typedef struct {
    char   *data;
    size_t  len;
    size_t  cap;
} HttpBuffer;

static size_t http_buf_write_cb(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t total = size * nmemb;
    HttpBuffer *mem = (HttpBuffer *)userp;

    if (mem->len + total + 1 > mem->cap) {
        size_t new_cap = (mem->cap == 0) ? 8192 : (mem->cap * 2);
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

/* Helper: write directly to file stream */
static size_t http_file_write_cb(void *contents, size_t size, size_t nmemb, void *userp) {
    FILE *fp = (FILE *)userp;
    return fwrite(contents, size, nmemb, fp);
}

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

/* Helper: Base64URL encoding without padding (RFC 7515 / RFC 4648 §5) */
static void base64url_encode(const unsigned char *in, size_t in_len, char *out, size_t out_max) {
    static const char b64_table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t out_idx = 0;
    for (size_t i = 0; i < in_len; i += 3) {
        if (out_idx + 4 >= out_max) break;
        uint32_t b0 = in[i];
        uint32_t b1 = (i + 1 < in_len) ? in[i + 1] : 0;
        uint32_t b2 = (i + 2 < in_len) ? in[i + 2] : 0;
        uint32_t triple = (b0 << 16) | (b1 << 8) | b2;

        out[out_idx++] = b64_table[(triple >> 18) & 0x3F];
        out[out_idx++] = b64_table[(triple >> 12) & 0x3F];
        if (i + 1 < in_len) {
            out[out_idx++] = b64_table[(triple >> 6) & 0x3F];
        }
        if (i + 2 < in_len) {
            out[out_idx++] = b64_table[triple & 0x3F];
        }
    }
    if (out_idx < out_max) {
        out[out_idx] = '\0';
    } else if (out_max > 0) {
        out[out_max - 1] = '\0';
    }
}

/* Helper: URL encoding for query parameters */
static void url_encode(const char *src, char *dst, size_t dst_cap) {
    static const char hex_chars[] = "0123456789ABCDEF";
    size_t d = 0;
    for (size_t s = 0; src[s] != '\0' && d + 3 < dst_cap; s++) {
        unsigned char c = (unsigned char)src[s];
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            dst[d++] = (char)c;
        } else if (c == ' ') {
            dst[d++] = '+';
        } else {
            dst[d++] = '%';
            dst[d++] = hex_chars[(c >> 4) & 0x0F];
            dst[d++] = hex_chars[c & 0x0F];
        }
    }
    dst[d] = '\0';
}

/* Helper: Extract JSON string value */
static int json_get_string(const char *json, const char *key, char *out_val, size_t out_cap) {
    if (!json || !key || !out_val || out_cap == 0) return -1;
    out_val[0] = '\0';

    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);

    const char *p = strstr(json, pattern);
    if (!p) return -1;

    p += strlen(pattern);
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (*p != ':') return -1;
    p++;
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;

    if (*p != '"') return -1;
    p++;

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

/* Helper: Extract JSON int value */
static int json_get_int(const char *json, const char *key, int *out_val) {
    if (!json || !key || !out_val) return -1;

    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);

    const char *p = strstr(json, pattern);
    if (!p) return -1;

    p += strlen(pattern);
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (*p != ':') return -1;
    p++;
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;

    char *end = NULL;
    long val = strtol(p, &end, 10);
    if (end == p) return -1;
    *out_val = (int)val;
    return 0;
}

/* ========================================================================= */
/* Feature 18: Public Domain Repository Crawler                              */
/* ========================================================================= */

int book_search_repositories(const AppConfig *cfg,
                             const char *title,
                             const char *author,
                             BookSearchResult *out_result) {
    if (!cfg || !title || !out_result) return -1;
    memset(out_result, 0, sizeof(*out_result));

    safe_copy(out_result->title, title, sizeof(out_result->title));
    if (author) {
        safe_copy(out_result->author, author, sizeof(out_result->author));
    }

    char query[512];
    if (author && author[0] != '\0') {
        snprintf(query, sizeof(query), "%s %s", title, author);
    } else {
        snprintf(query, sizeof(query), "%s", title);
    }

    char enc_query[1024];
    url_encode(query, enc_query, sizeof(enc_query));

    /* Priority 1: Gutendex (Project Gutenberg REST API) */
    char url[2048];
    if (cfg->mock_external_apis && cfg->mock_server_port > 0) {
        snprintf(url, sizeof(url), "http://%s:%d/books/?search=%s",
                 cfg->mock_server_host[0] ? cfg->mock_server_host : "127.0.0.1",
                 cfg->mock_server_port, enc_query);
    } else {
        snprintf(url, sizeof(url), "https://gutendex.com/books/?search=%s", enc_query);
    }

    CURL *curl = curl_easy_init();
    if (!curl) return -1;

    HttpBuffer resp = {0};
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "User-Agent: C-InstagramManager/1.0 (contact@domain.com)");

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_buf_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&resp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 15L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    int found = 0;
    if (res == CURLE_OK && http_code >= 200 && http_code < 300 && resp.data) {
        /* Check formats for application/epub+zip or application/pdf */
        char epub_url[BOOK_MAX_URL_LEN] = {0};
        char pdf_url[BOOK_MAX_URL_LEN] = {0};

        if (json_get_string(resp.data, "application/epub+zip", epub_url, sizeof(epub_url)) == 0 && epub_url[0] != '\0') {
            safe_copy(out_result->download_url, epub_url, sizeof(out_result->download_url));
            out_result->format = BOOK_FORMAT_EPUB;
            found = 1;
        } else if (json_get_string(resp.data, "application/pdf", pdf_url, sizeof(pdf_url)) == 0 && pdf_url[0] != '\0') {
            safe_copy(out_result->download_url, pdf_url, sizeof(out_result->download_url));
            out_result->format = BOOK_FORMAT_PDF;
            found = 1;
        }

        /* If mock external APIs is enabled, ensure download port matches mock port */
        if (found && cfg->mock_external_apis && cfg->mock_server_port > 0) {
            char *port_match = strstr(out_result->download_url, ":18080/");
            if (port_match && cfg->mock_server_port != 18080) {
                char temp_url[BOOK_MAX_URL_LEN];
                snprintf(temp_url, sizeof(temp_url),
                         "http://%s:%d%s",
                         cfg->mock_server_host[0] ? cfg->mock_server_host : "127.0.0.1",
                         cfg->mock_server_port, port_match + 6);
                safe_copy(out_result->download_url, temp_url, sizeof(out_result->download_url));
            }
        }

        if (found) {
            safe_copy(out_result->source_repo, "GUTENBERG", sizeof(out_result->source_repo));
            out_result->found = 1;
        }
    }

    if (resp.data) free(resp.data);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    return found ? 0 : -1;
}

/* ========================================================================= */
/* Feature 19: EPUB/PDF Downloader & Header Verifier                         */
/* ========================================================================= */

int book_verify_header_bytes(const uint8_t *header, size_t len, BookFormat *out_format) {
    if (!header || len < 4) return -1;

    /* EPUB magic bytes: PK\x03\x04 (0x50, 0x4B, 0x03, 0x04) */
    if (header[0] == 0x50 && header[1] == 0x4B && header[2] == 0x03 && header[3] == 0x04) {
        if (out_format) *out_format = BOOK_FORMAT_EPUB;
        return 0;
    }

    /* PDF magic bytes: %PDF- */
    if (len >= 5 && memcmp(header, "%PDF-", 5) == 0) {
        if (out_format) *out_format = BOOK_FORMAT_PDF;
        return 0;
    }

    return -1;
}

int book_download_and_verify(const char *download_url,
                             const char *dest_dir,
                             int64_t item_id,
                             const char *title,
                             char *out_local_path,
                             size_t path_cap,
                             char *out_sha256_hex,
                             size_t sha_cap) {
    (void)title;
    if (!download_url || !dest_dir || !out_local_path || path_cap == 0) {
        return -1;
    }

    /* Create destination directory if necessary */
    mkdir(dest_dir, 0755);

    char tmp_path[BOOK_MAX_PATH_LEN];
    snprintf(tmp_path, sizeof(tmp_path), "%s/tmp_book_%ld_%d.part",
             dest_dir, (long)item_id, (int)getpid());

    FILE *fp = fopen(tmp_path, "wb");
    if (!fp) return -1;

    CURL *curl = curl_easy_init();
    if (!curl) {
        fclose(fp);
        unlink(tmp_path);
        return -1;
    }

    curl_easy_setopt(curl, CURLOPT_URL, download_url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_file_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)fp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)BOOK_MAX_SIZE_BYTES);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    fclose(fp);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK || http_code < 200 || http_code >= 300) {
        unlink(tmp_path);
        return -1;
    }

    /* Open file to verify header bytes */
    FILE *rfp = fopen(tmp_path, "rb");
    if (!rfp) {
        unlink(tmp_path);
        return -1;
    }

    uint8_t header[16] = {0};
    size_t bytes_hdr = fread(header, 1, sizeof(header), rfp);
    BookFormat fmt = BOOK_FORMAT_UNKNOWN;
    if (book_verify_header_bytes(header, bytes_hdr, &fmt) != 0) {
        fclose(rfp);
        unlink(tmp_path);
        return -1;
    }

    /* Calculate SHA-256 digest over entire file */
    rewind(rfp);
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) {
        fclose(rfp);
        unlink(tmp_path);
        return -1;
    }

    EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
    uint8_t buf[8192];
    size_t nread = 0;
    while ((nread = fread(buf, 1, sizeof(buf), rfp)) > 0) {
        EVP_DigestUpdate(mdctx, buf, nread);
    }
    fclose(rfp);

    uint8_t sha_bytes[32];
    unsigned int sha_len = 32;
    EVP_DigestFinal_ex(mdctx, sha_bytes, &sha_len);
    EVP_MD_CTX_free(mdctx);

    char sha_hex[BOOK_MAX_SHA256_HEX];
    for (int i = 0; i < 32; i++) {
        snprintf(sha_hex + (i * 2), 3, "%02x", sha_bytes[i]);
    }
    sha_hex[64] = '\0';

    if (out_sha256_hex && sha_cap > 0) {
        safe_copy(out_sha256_hex, sha_hex, sha_cap);
    }

    /* Construct final file path */
    const char *ext = (fmt == BOOK_FORMAT_EPUB) ? "epub" : "pdf";
    char final_path[BOOK_MAX_PATH_LEN];
    snprintf(final_path, sizeof(final_path), "%s/book_%ld.%s", dest_dir, (long)item_id, ext);

    /* Atomic rename to final path */
    if (rename(tmp_path, final_path) != 0) {
        unlink(tmp_path);
        return -1;
    }

    safe_copy(out_local_path, final_path, path_cap);
    return 0;
}

/* ========================================================================= */
/* Feature 20: Google Service Account RFC 7523 RS256 JWT Assertion           */
/* ========================================================================= */

int google_auth_parse_service_account(const char *json_path,
                                      char *out_client_email,
                                      size_t email_cap,
                                      char *out_private_key_pem,
                                      size_t pem_cap,
                                      char *out_token_uri,
                                      size_t uri_cap) {
    if (!json_path) return -1;

    FILE *fp = fopen(json_path, "r");
    if (!fp) return -1;

    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    rewind(fp);

    if (size <= 0 || size > 65536) {
        fclose(fp);
        return -1;
    }

    char *json = (char *)malloc((size_t)size + 1);
    if (!json) {
        fclose(fp);
        return -1;
    }

    size_t read_bytes = fread(json, 1, (size_t)size, fp);
    fclose(fp);
    json[read_bytes] = '\0';

    if (out_client_email && email_cap > 0) {
        json_get_string(json, "client_email", out_client_email, email_cap);
    }
    if (out_token_uri && uri_cap > 0) {
        json_get_string(json, "token_uri", out_token_uri, uri_cap);
    }
    if (out_private_key_pem && pem_cap > 0) {
        char raw_key[4096] = {0};
        json_get_string(json, "private_key", raw_key, sizeof(raw_key));

        /* Convert literal \n sequences to actual newlines */
        size_t d = 0;
        for (size_t s = 0; raw_key[s] != '\0' && d + 1 < pem_cap; s++) {
            if (raw_key[s] == '\\' && raw_key[s + 1] == 'n') {
                out_private_key_pem[d++] = '\n';
                s++;
            } else {
                out_private_key_pem[d++] = raw_key[s];
            }
        }
        out_private_key_pem[d] = '\0';
    }

    free(json);
    return 0;
}

int google_auth_generate_jwt_assertion(const char *client_email,
                                       const char *private_key_pem,
                                       const char *sub_email,
                                       const char *scope,
                                       const char *audience,
                                       char *out_jwt,
                                       size_t jwt_cap) {
    if (!client_email || !scope || !audience || !out_jwt || jwt_cap == 0) {
        return -1;
    }
    out_jwt[0] = '\0';

    /* Header: {"alg":"RS256","typ":"JWT"} -> Base64URL encoded */
    const char *header_json = "{\"alg\":\"RS256\",\"typ\":\"JWT\"}";
    char header_b64[128];
    base64url_encode((const unsigned char *)header_json, strlen(header_json), header_b64, sizeof(header_b64));

    /* Claims set */
    long now = (long)time(NULL);
    long exp = now + 3600;

    char claims_json[1024];
    if (sub_email && sub_email[0] != '\0') {
        snprintf(claims_json, sizeof(claims_json),
                 "{\"iss\":\"%s\",\"scope\":\"%s\",\"aud\":\"%s\",\"exp\":%ld,\"iat\":%ld,\"sub\":\"%s\"}",
                 client_email, scope, audience, exp, now, sub_email);
    } else {
        snprintf(claims_json, sizeof(claims_json),
                 "{\"iss\":\"%s\",\"scope\":\"%s\",\"aud\":\"%s\",\"exp\":%ld,\"iat\":%ld}",
                 client_email, scope, audience, exp, now);
    }

    char claims_b64[2048];
    base64url_encode((const unsigned char *)claims_json, strlen(claims_json), claims_b64, sizeof(claims_b64));

    /* Unsigned JWT token */
    char unsigned_jwt[3072];
    snprintf(unsigned_jwt, sizeof(unsigned_jwt), "%s.%s", header_b64, claims_b64);

    /* Acquire EVP_PKEY from PEM or generate ephemeral key for test validation */
    EVP_PKEY *pkey = NULL;
    if (private_key_pem && private_key_pem[0] != '\0' && strstr(private_key_pem, "-----BEGIN")) {
        BIO *bio = BIO_new_mem_buf(private_key_pem, -1);
        if (bio) {
            pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
            BIO_free(bio);
        }
    }

    if (!pkey) {
        /* Ephemeral RSA-2048 key generation for standalone test suites */
        EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
        if (!kctx) return -1;
        if (EVP_PKEY_keygen_init(kctx) <= 0 ||
            EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0 ||
            EVP_PKEY_keygen(kctx, &pkey) <= 0) {
            EVP_PKEY_CTX_free(kctx);
            return -1;
        }
        EVP_PKEY_CTX_free(kctx);
    }

    if (!pkey) return -1;

    /* Sign with RS256 (RSA-SHA256) */
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) {
        EVP_PKEY_free(pkey);
        return -1;
    }

    if (EVP_DigestSignInit(mdctx, NULL, EVP_sha256(), NULL, pkey) <= 0 ||
        EVP_DigestSignUpdate(mdctx, unsigned_jwt, strlen(unsigned_jwt)) <= 0) {
        EVP_MD_CTX_free(mdctx);
        EVP_PKEY_free(pkey);
        return -1;
    }

    size_t sig_len = 0;
    if (EVP_DigestSignFinal(mdctx, NULL, &sig_len) <= 0) {
        EVP_MD_CTX_free(mdctx);
        EVP_PKEY_free(pkey);
        return -1;
    }

    unsigned char *sig_bytes = (unsigned char *)malloc(sig_len);
    if (!sig_bytes) {
        EVP_MD_CTX_free(mdctx);
        EVP_PKEY_free(pkey);
        return -1;
    }

    if (EVP_DigestSignFinal(mdctx, sig_bytes, &sig_len) <= 0) {
        free(sig_bytes);
        EVP_MD_CTX_free(mdctx);
        EVP_PKEY_free(pkey);
        return -1;
    }

    EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(pkey);

    char sig_b64[1024];
    base64url_encode(sig_bytes, sig_len, sig_b64, sizeof(sig_b64));
    free(sig_bytes);

    snprintf(out_jwt, jwt_cap, "%s.%s", unsigned_jwt, sig_b64);
    return 0;
}

int google_auth_exchange_token(const char *token_uri,
                               const char *jwt_assertion,
                               GoogleTokenCache *cache) {
    if (!token_uri || !jwt_assertion || !cache) return -1;

    CURL *curl = curl_easy_init();
    if (!curl) return -1;

    char enc_jwt[BOOK_MAX_JWT_LEN * 2];
    url_encode(jwt_assertion, enc_jwt, sizeof(enc_jwt));

    char body[sizeof(enc_jwt) + 256];
    snprintf(body, sizeof(body),
             "grant_type=urn%%3Aietf%%3Aparams%%3Aoauth%%3Agrant-type%%3Ajwt-bearer&assertion=%s",
             enc_jwt);

    HttpBuffer resp = {0};
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/x-www-form-urlencoded");

    curl_easy_setopt(curl, CURLOPT_URL, token_uri);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_buf_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&resp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 15L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    int status = -1;
    if (res == CURLE_OK && http_code >= 200 && http_code < 300 && resp.data) {
        char token[BOOK_MAX_TOKEN_LEN] = {0};
        int expires_in = 3600;

        if (json_get_string(resp.data, "access_token", token, sizeof(token)) == 0 && token[0] != '\0') {
            json_get_int(resp.data, "expires_in", &expires_in);
            safe_copy(cache->access_token, token, sizeof(cache->access_token));
            cache->expires_at_sec = (int64_t)time(NULL) + expires_in - 120;
            cache->valid = true;
            status = 0;
        }
    }

    if (resp.data) free(resp.data);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    return status;
}

int google_auth_get_access_token(const AppConfig *cfg,
                                 GoogleTokenCache *cache,
                                 char *out_token,
                                 size_t token_cap) {
    if (!cfg || !cache || !out_token || token_cap == 0) return -1;

    int64_t now = (int64_t)time(NULL);
    if (cache->valid && now < cache->expires_at_sec && cache->access_token[0] != '\0') {
        safe_copy(out_token, cache->access_token, token_cap);
        return 0;
    }

    char token_uri[256];
    if (cfg->mock_external_apis && cfg->mock_server_port > 0) {
        snprintf(token_uri, sizeof(token_uri), "http://%s:%d/token",
                 cfg->mock_server_host[0] ? cfg->mock_server_host : "127.0.0.1",
                 cfg->mock_server_port);
    } else {
        safe_copy(token_uri,
                  cfg->google_auth_token_url[0] ? cfg->google_auth_token_url : "https://oauth2.googleapis.com/token",
                  sizeof(token_uri));
    }

    char client_email[128] = "service-account@test.iam.gserviceaccount.com";
    char private_key_pem[4096] = {0};

    if (cfg->google_application_credentials[0] != '\0') {
        google_auth_parse_service_account(cfg->google_application_credentials,
                                          client_email, sizeof(client_email),
                                          private_key_pem, sizeof(private_key_pem),
                                          NULL, 0);
    }

    char jwt[BOOK_MAX_JWT_LEN];
    if (google_auth_generate_jwt_assertion(client_email,
                                           private_key_pem[0] ? private_key_pem : NULL,
                                           "owner@example.com",
                                           "https://www.googleapis.com/auth/books",
                                           token_uri,
                                           jwt, sizeof(jwt)) != 0) {
        return -1;
    }

    if (google_auth_exchange_token(token_uri, jwt, cache) != 0) {
        return -1;
    }

    safe_copy(out_token, cache->access_token, token_cap);
    return 0;
}

/* ========================================================================= */
/* Feature 21: Google Play Books Multipart Uploader                          */
/* ========================================================================= */

int google_play_books_upload_volume(const AppConfig *cfg,
                                    const char *access_token,
                                    const char *local_file_path,
                                    const char *title,
                                    const char *author,
                                    BookFormat format,
                                    char *out_volume_id,
                                    size_t vol_cap) {
    if (!cfg || !access_token || !local_file_path || !title || !out_volume_id || vol_cap == 0) {
        return -1;
    }
    out_volume_id[0] = '\0';

    /* Read local book file into memory */
    FILE *fp = fopen(local_file_path, "rb");
    if (!fp) return -1;

    fseek(fp, 0, SEEK_END);
    long file_size = ftell(fp);
    rewind(fp);

    if (file_size <= 0 || file_size > BOOK_MAX_SIZE_BYTES) {
        fclose(fp);
        return -1;
    }

    uint8_t *file_data = (uint8_t *)malloc((size_t)file_size);
    if (!file_data) {
        fclose(fp);
        return -1;
    }

    size_t nread = fread(file_data, 1, (size_t)file_size, fp);
    fclose(fp);

    if (nread != (size_t)file_size) {
        free(file_data);
        return -1;
    }

    /* Build multipart/related MIME body */
    const char *boundary = "----PureCBooksBoundary789";
    const char *mime_type = (format == BOOK_FORMAT_EPUB) ? "application/epub+zip" : "application/pdf";

    char part1[1024];
    snprintf(part1, sizeof(part1),
             "--%s\r\n"
             "Content-Type: application/json; charset=UTF-8\r\n\r\n"
             "{\"volumeInfo\":{\"title\":\"%s\",\"authors\":[\"%s\"]}}\r\n"
             "--%s\r\n"
             "Content-Type: %s\r\n\r\n",
             boundary, title, (author && author[0]) ? author : "Unknown", boundary, mime_type);

    char part3[128];
    snprintf(part3, sizeof(part3), "\r\n--%s--\r\n", boundary);

    size_t part1_len = strlen(part1);
    size_t part3_len = strlen(part3);
    size_t total_body_len = part1_len + (size_t)file_size + part3_len;

    uint8_t *multipart_body = (uint8_t *)malloc(total_body_len);
    if (!multipart_body) {
        free(file_data);
        return -1;
    }

    memcpy(multipart_body, part1, part1_len);
    memcpy(multipart_body + part1_len, file_data, (size_t)file_size);
    memcpy(multipart_body + part1_len + (size_t)file_size, part3, part3_len);
    free(file_data);

    /* Construct endpoint URL */
    char url[512];
    if (cfg->mock_external_apis && cfg->mock_server_port > 0) {
        snprintf(url, sizeof(url), "http://%s:%d/volumes",
                 cfg->mock_server_host[0] ? cfg->mock_server_host : "127.0.0.1",
                 cfg->mock_server_port);
    } else {
        safe_copy(url,
                  cfg->google_books_api_base_url[0] ? cfg->google_books_api_base_url : "https://www.googleapis.com/upload/books/v1/volumes?uploadType=multipart",
                  sizeof(url));
    }

    CURL *curl = curl_easy_init();
    if (!curl) {
        free(multipart_body);
        return -1;
    }

    char content_type_header[128];
    snprintf(content_type_header, sizeof(content_type_header),
             "Content-Type: multipart/related; boundary=%s", boundary);

    char auth_header[BOOK_MAX_TOKEN_LEN + 64];
    snprintf(auth_header, sizeof(auth_header), "Authorization: Bearer %s", access_token);

    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, content_type_header);
    headers = curl_slist_append(headers, auth_header);

    HttpBuffer resp = {0};

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, (char *)multipart_body);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)total_body_len);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_buf_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&resp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    free(multipart_body);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    int status = -1;
    if (res == CURLE_OK && http_code >= 200 && http_code < 300 && resp.data) {
        char vol_id[128] = {0};
        if (json_get_string(resp.data, "id", vol_id, sizeof(vol_id)) == 0 && vol_id[0] != '\0') {
            safe_copy(out_volume_id, vol_id, vol_cap);
            status = 0;
        }
    }

    if (resp.data) free(resp.data);
    return status;
}

/* ========================================================================= */
/* End-to-End Book Ingestion Pipeline Orchestrator                           */
/* ========================================================================= */

int book_pipeline_process_item(Database *db,
                               const AppConfig *cfg,
                               int64_t knowledge_item_id) {
    if (!db || !cfg) return -1;

    DbKnowledgeItem item;
    memset(&item, 0, sizeof(item));
    if (db_knowledge_get_by_id(db, knowledge_item_id, &item) != 0) {
        return -1;
    }

    if (strcmp(item.category, "BOOK") != 0) {
        return -1;
    }

    /* 1. Search public domain repositories */
    BookSearchResult search_res;
    if (book_search_repositories(cfg, item.title, item.creator_author, &search_res) != 0) {
        db_knowledge_update_book_status(db, knowledge_item_id, "FAILED", NULL, NULL);
        return -1;
    }

    /* 2. Download and verify magic bytes */
    char local_path[BOOK_MAX_PATH_LEN] = {0};
    char sha256_hex[BOOK_MAX_SHA256_HEX] = {0};
    const char *dest_dir = cfg->books_storage_dir[0] ? cfg->books_storage_dir : "data/books";

    if (book_download_and_verify(search_res.download_url, dest_dir, knowledge_item_id,
                                 item.title, local_path, sizeof(local_path),
                                 sha256_hex, sizeof(sha256_hex)) != 0) {
        db_knowledge_update_book_status(db, knowledge_item_id, "FAILED", NULL, NULL);
        return -1;
    }

    /* 3. Mark state as DOWNLOADED */
    db_knowledge_update_book_status(db, knowledge_item_id, "DOWNLOADED", NULL, local_path);

    /* 4. Authenticate with Google */
    GoogleTokenCache token_cache = {0};
    char access_token[BOOK_MAX_TOKEN_LEN] = {0};
    if (google_auth_get_access_token(cfg, &token_cache, access_token, sizeof(access_token)) != 0) {
        db_knowledge_update_book_status(db, knowledge_item_id, "FAILED", NULL, local_path);
        return -1;
    }

    /* 5. Upload volume to Google Play Books */
    char volume_id[128] = {0};
    if (google_play_books_upload_volume(cfg, access_token, local_path, item.title,
                                        item.creator_author, search_res.format,
                                        volume_id, sizeof(volume_id)) != 0) {
        db_knowledge_update_book_status(db, knowledge_item_id, "FAILED", NULL, local_path);
        return -1;
    }

    /* 6. Mark state as UPLOADED */
    db_knowledge_update_book_status(db, knowledge_item_id, "UPLOADED", volume_id, local_path);
    return 0;
}
