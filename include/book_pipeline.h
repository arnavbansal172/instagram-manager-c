/**
 * @file book_pipeline.h
 * @brief Public Domain Book Crawler, Verifier & Google Play Books Uploader.
 *
 * Implements Features 18, 19, 20, and 21:
 * - 3-tier repository crawler (Project Gutenberg / Gutendex -> Standard Ebooks -> Internet Archive)
 * - EPUB (PK\x03\x04) and PDF (%PDF-) binary download, magic header validation & SHA-256 digest
 * - Pure C RFC 7523 RS256 JWT assertion generation using OpenSSL EVP_DigestSign
 * - Google Cloud OAuth 2.0 token exchange with caching
 * - Google Play Books multipart/related volume streaming uploader
 * - End-to-end knowledge item processing pipeline
 */

#ifndef BOOK_PIPELINE_H
#define BOOK_PIPELINE_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "config.h"
#include "db.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BOOK_MAX_URL_LEN      512
#define BOOK_MAX_PATH_LEN     512
#define BOOK_MAX_JWT_LEN      4096
#define BOOK_MAX_TOKEN_LEN    512
#define BOOK_MAX_SHA256_HEX   65
#define BOOK_MAX_SIZE_BYTES   (50 * 1024 * 1024) /* 50 MB limit */

typedef enum {
    BOOK_FORMAT_UNKNOWN = 0,
    BOOK_FORMAT_EPUB,
    BOOK_FORMAT_PDF
} BookFormat;

typedef struct {
    char        title[256];
    char        author[128];
    char        download_url[BOOK_MAX_URL_LEN];
    BookFormat  format;
    char        source_repo[64]; /* 'GUTENBERG', 'STANDARD_EBOOKS', 'INTERNET_ARCHIVE' */
    int         found;
} BookSearchResult;

typedef struct {
    char    access_token[BOOK_MAX_TOKEN_LEN];
    int64_t expires_at_sec;
    bool    valid;
} GoogleTokenCache;

/* ========================================================================= */
/* Feature 18: Public Domain Repository Crawler                              */
/* ========================================================================= */

/**
 * @brief Query public domain repositories for a book title and author.
 *
 * Checks Project Gutenberg (Gutendex REST API), followed by Standard Ebooks
 * and Internet Archive fallback. Supports dynamic mock server port routing.
 *
 * @param cfg Application configuration.
 * @param title Book title to search.
 * @param author Book author to search (optional, may be NULL or empty).
 * @param out_result Output search result struct.
 * @return 0 if found, -1 if not found or on network error.
 */
int book_search_repositories(const AppConfig *cfg,
                             const char *title,
                             const char *author,
                             BookSearchResult *out_result);

/* ========================================================================= */
/* Feature 19: EPUB/PDF Downloader & Header Verifier                         */
/* ========================================================================= */

/**
 * @brief Validate magic header bytes of downloaded book file.
 *
 * Checks for EPUB (PK\x03\x04) and PDF (%PDF-).
 *
 * @param header Buffer containing at least initial 5 bytes of file.
 * @param len Length of header buffer.
 * @param out_format Output recognized format enum.
 * @return 0 on valid format match, -1 if unrecognized or corrupt.
 */
int book_verify_header_bytes(const uint8_t *header, size_t len, BookFormat *out_format);

/**
 * @brief Stream download book from URL, verify magic bytes, calculate SHA-256,
 *        and atomically persist to destination directory.
 *
 * @param download_url Remote URL to download.
 * @param dest_dir Destination directory (e.g. data/books/).
 * @param item_id Knowledge item rowid for unique naming.
 * @param title Book title for filename sanitize.
 * @param out_local_path Output buffer for final local file path.
 * @param path_cap Capacity of out_local_path buffer.
 * @param out_sha256_hex Output buffer for 64-char hex SHA-256 digest + null.
 * @param sha_cap Capacity of out_sha256_hex buffer.
 * @return 0 on success, -1 on failure.
 */
int book_download_and_verify(const char *download_url,
                             const char *dest_dir,
                             int64_t item_id,
                             const char *title,
                             char *out_local_path,
                             size_t path_cap,
                             char *out_sha256_hex,
                             size_t sha_cap);

/* ========================================================================= */
/* Feature 20: Google Service Account RFC 7523 RS256 JWT Assertion           */
/* ========================================================================= */

/**
 * @brief Parse Google Cloud Service Account JSON file.
 *
 * Extracts client_email, private_key (converting literal \\n to newlines),
 * and token_uri.
 *
 * @param json_path Path to service_account.json.
 * @param out_client_email Output buffer for client_email.
 * @param email_cap Capacity of client_email buffer.
 * @param out_private_key_pem Output buffer for RSA private key in PEM format.
 * @param pem_cap Capacity of private_key buffer.
 * @param out_token_uri Output buffer for token_uri.
 * @param uri_cap Capacity of token_uri buffer.
 * @return 0 on success, -1 on failure.
 */
int google_auth_parse_service_account(const char *json_path,
                                      char *out_client_email,
                                      size_t email_cap,
                                      char *out_private_key_pem,
                                      size_t pem_cap,
                                      char *out_token_uri,
                                      size_t uri_cap);

/**
 * @brief Generate RFC 7523 RS256 JWT assertion using OpenSSL EVP_DigestSign.
 *
 * If private_key_pem is NULL or empty, generates an ephemeral 2048-bit RSA key
 * for test assertion signing.
 *
 * @param client_email Service account client email (iss claim).
 * @param private_key_pem PEM-encoded RSA private key.
 * @param sub_email Subject email for Domain-Wide Delegation (sub claim; may be NULL).
 * @param scope OAuth 2.0 scope URI (e.g. https://www.googleapis.com/auth/books).
 * @param audience Token URI audience (aud claim).
 * @param out_jwt Output buffer for Base64URL-encoded 3-part JWT assertion.
 * @param jwt_cap Capacity of out_jwt buffer.
 * @return 0 on success, -1 on cryptographic error.
 */
int google_auth_generate_jwt_assertion(const char *client_email,
                                       const char *private_key_pem,
                                       const char *sub_email,
                                       const char *scope,
                                       const char *audience,
                                       char *out_jwt,
                                       size_t jwt_cap);

/**
 * @brief Exchange JWT assertion for OAuth 2.0 Bearer access token.
 *
 * @param token_uri Token exchange endpoint (e.g. https://oauth2.googleapis.com/token).
 * @param jwt_assertion 3-part RS256 signed JWT assertion.
 * @param cache Pointer to GoogleTokenCache to update.
 * @return 0 on success, -1 on failure.
 */
int google_auth_exchange_token(const char *token_uri,
                               const char *jwt_assertion,
                               GoogleTokenCache *cache);

/**
 * @brief Get valid OAuth 2.0 access token, refreshing from cache or token endpoint.
 *
 * @param cfg Application configuration.
 * @param cache Token cache instance.
 * @param out_token Output buffer for access token string.
 * @param token_cap Capacity of out_token buffer.
 * @return 0 on success, -1 on failure.
 */
int google_auth_get_access_token(const AppConfig *cfg,
                                 GoogleTokenCache *cache,
                                 char *out_token,
                                 size_t token_cap);

/* ========================================================================= */
/* Feature 21: Google Play Books Multipart Uploader                          */
/* ========================================================================= */

/**
 * @brief Upload book volume to Google Play Books via multipart/related MIME POST.
 *
 * @param cfg Application configuration.
 * @param access_token Valid OAuth 2.0 Bearer token.
 * @param local_file_path Path to local EPUB or PDF file.
 * @param title Book title metadata.
 * @param author Book author metadata.
 * @param format BookFormat enum (EPUB or PDF).
 * @param out_volume_id Output buffer for returned volume ID (e.g. mock_google_vol_98765).
 * @param vol_cap Capacity of out_volume_id buffer.
 * @return 0 on success, -1 on upload error.
 */
int google_play_books_upload_volume(const AppConfig *cfg,
                                    const char *access_token,
                                    const char *local_file_path,
                                    const char *title,
                                    const char *author,
                                    BookFormat format,
                                    char *out_volume_id,
                                    size_t vol_cap);

/* ========================================================================= */
/* End-to-End Book Ingestion Pipeline Orchestrator                           */
/* ========================================================================= */

/**
 * @brief Execute end-to-end ingestion pipeline for a BOOK knowledge item:
 *        1. Search repositories
 *        2. Download & verify EPUB/PDF
 *        3. Update DB to DOWNLOADED
 *        4. Obtain Google Bearer token
 *        5. Upload volume to Google Play Books
 *        6. Update DB to UPLOADED
 *
 * @param db Database handle.
 * @param cfg Application configuration.
 * @param knowledge_item_id Database ID of knowledge item.
 * @return 0 on complete success, negative error code on failure.
 */
int book_pipeline_process_item(Database *db,
                               const AppConfig *cfg,
                               int64_t knowledge_item_id);

#ifdef __cplusplus
}
#endif

#endif /* BOOK_PIPELINE_H */
