/**
 * @file config.h
 * @brief Application Configuration & .env File Loader.
 *
 * Implements robust key-value configuration loading from .env files and
 * environment variable overrides with defense-in-depth sanitization,
 * safe defaults, and mock toggles.
 */

#ifndef CONFIG_H
#define CONFIG_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    /* 1. Instagram Business Account & Meta Graph API */
    char instagram_app_id[64];
    char instagram_app_secret[128];
    char instagram_access_token[512];
    char instagram_business_account_id[64];
    char instagram_webhook_verify_token[128];
    char instagram_api_version[32];
    char instagram_graph_base_url[256];

    /* 2. Google Cloud Platform & Google Play Books */
    char google_application_credentials[256];
    char google_client_id[256];
    char google_client_secret[128];
    char google_refresh_token[256];
    char google_play_books_collection_id[64];
    char google_auth_token_url[256];
    char google_books_api_base_url[256];

    /* 3. AI Generation Services */
    char gemini_api_key[128];
    char gemini_model[64];
    char gemini_api_base_url[256];
    char image_gen_api_url[256];
    char image_gen_api_key[128];
    char image_gen_model[64];
    int  ai_mock_mode; /* 1 = mock enabled, 0 = live API */

    /* 4. Custom Family Chat & RBAC */
    char chat_server_host[64];
    int  chat_server_port;
    char chat_jwt_secret[128];
    char chat_owner_username[64];
    char chat_owner_password_hash[128];

    /* 5. Persistence & Local Storage */
    char database_path[256];
    char books_storage_dir[256];
    char media_storage_dir[256];

    /* 6. Offline Mock External API Server */
    int  mock_external_apis;
    char mock_server_host[64];
    int  mock_server_port;
} AppConfig;

/**
 * @brief Initialize configuration struct with hardened production defaults.
 *
 * @param cfg Pointer to AppConfig struct to populate.
 */
void config_set_defaults(AppConfig *cfg);

/**
 * @brief Parse key-value lines from a .env file and update configuration.
 *
 * Handles leading/trailing whitespace, quotes (' or "), and comments (#).
 *
 * @param cfg Pointer to AppConfig struct.
 * @param env_path Path to .env file (if NULL or missing, returns 0 without error).
 * @return 0 on success, negative error code on file read error.
 */
int config_load_file(AppConfig *cfg, const char *env_path);

/**
 * @brief Override configuration fields with environment variables if set in getenv().
 *
 * @param cfg Pointer to AppConfig struct.
 * @return 0 on success.
 */
int config_load_env_vars(AppConfig *cfg);

/**
 * @brief Unified configuration loader.
 *
 * Order of precedence:
 * 1. Hardened default values
 * 2. Values parsed from .env file (if file exists)
 * 3. System process environment variables (highest priority)
 *
 * @param cfg Pointer to AppConfig struct.
 * @param env_path Optional path to .env file (e.g. ".env" or NULL).
 * @return 0 on success, negative error code on failure.
 */
int config_load(AppConfig *cfg, const char *env_path);

/**
 * @brief Set single configuration key value by string name.
 *
 * @param cfg Pointer to AppConfig struct.
 * @param key Configuration variable name.
 * @param val Value string to set.
 * @return 0 if key was recognized and set, -1 if unknown key.
 */
int config_set(AppConfig *cfg, const char *key, const char *val);

/**
 * @brief Get single configuration value by string name.
 *
 * @param cfg Pointer to AppConfig struct.
 * @param key Configuration variable name.
 * @return String value or NULL if unknown key.
 */
const char *config_get(const AppConfig *cfg, const char *key);

#ifdef __cplusplus
}
#endif

#endif /* CONFIG_H */
