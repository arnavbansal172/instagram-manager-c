/**
 * @file config.c
 * @brief Implementation of application configuration and .env file parser.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>

static void safe_copy(char *dest, const char *src, size_t dest_size) {
    if (!dest || dest_size == 0) return;
    if (!src) {
        dest[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dest_size) {
        len = dest_size - 1;
    }
    memcpy(dest, src, len);
    dest[len] = '\0';
}

static char *trim_whitespace(char *str) {
    if (!str) return NULL;
    while (*str && isspace((unsigned char)*str)) {
        str++;
    }
    if (*str == '\0') {
        return str;
    }
    char *end = str + strlen(str) - 1;
    while (end > str && isspace((unsigned char)*end)) {
        *end = '\0';
        end--;
    }
    return str;
}

static char *trim_quotes(char *str) {
    if (!str) return NULL;
    str = trim_whitespace(str);
    size_t len = strlen(str);
    if (len >= 2) {
        if ((str[0] == '"' && str[len - 1] == '"') ||
            (str[0] == '\'' && str[len - 1] == '\'')) {
            str[len - 1] = '\0';
            str++;
        }
    }
    return str;
}

void config_set_defaults(AppConfig *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));

    /* 1. Instagram Defaults */
    safe_copy(cfg->instagram_api_version, "v21.0", sizeof(cfg->instagram_api_version));
    safe_copy(cfg->instagram_graph_base_url, "https://graph.facebook.com", sizeof(cfg->instagram_graph_base_url));
    safe_copy(cfg->instagram_webhook_verify_token, "instagram_manager_verify_secret_token_2026", sizeof(cfg->instagram_webhook_verify_token));

    /* 2. Google Defaults */
    safe_copy(cfg->google_application_credentials, "config/google_service_account.json", sizeof(cfg->google_application_credentials));
    safe_copy(cfg->google_play_books_collection_id, "bookshelf_0", sizeof(cfg->google_play_books_collection_id));
    safe_copy(cfg->google_auth_token_url, "https://oauth2.googleapis.com/token", sizeof(cfg->google_auth_token_url));
    safe_copy(cfg->google_books_api_base_url, "https://www.googleapis.com", sizeof(cfg->google_books_api_base_url));

    /* 3. AI Defaults */
    safe_copy(cfg->gemini_model, "gemini-1.5-flash", sizeof(cfg->gemini_model));
    safe_copy(cfg->gemini_api_base_url, "https://generativelanguage.googleapis.com", sizeof(cfg->gemini_api_base_url));
    safe_copy(cfg->image_gen_api_url, "https://api.openai.com/v1/images/generations", sizeof(cfg->image_gen_api_url));
    safe_copy(cfg->image_gen_model, "dall-e-3", sizeof(cfg->image_gen_model));
    cfg->ai_mock_mode = 1; /* Default to offline mock mode for defense against cloud credit drain */

    /* 4. Chat Server Defaults */
    safe_copy(cfg->chat_server_host, "0.0.0.0", sizeof(cfg->chat_server_host));
    cfg->chat_server_port = 8080;
    safe_copy(cfg->chat_jwt_secret, "c3f1e98d2a6b4c5e7f0123456789abcdef0123456789abcdef0123456789abcdef", sizeof(cfg->chat_jwt_secret));
    safe_copy(cfg->chat_owner_username, "admin_owner", sizeof(cfg->chat_owner_username));
    /* Default SHA-256 hash for "OwnerAdminPass2026!" */
    safe_copy(cfg->chat_owner_password_hash, "6c2ef5a0db36eeae138b7e289bfad16b53dbbe5c88b776d54fb4a2753a812dfd", sizeof(cfg->chat_owner_password_hash));

    /* 5. Persistence Defaults */
    safe_copy(cfg->database_path, "data/instagram_manager.db", sizeof(cfg->database_path));
    safe_copy(cfg->books_storage_dir, "data/books", sizeof(cfg->books_storage_dir));
    safe_copy(cfg->media_storage_dir, "data/media", sizeof(cfg->media_storage_dir));

    /* 6. Mock Daemon Defaults */
    cfg->mock_external_apis = 1;
    safe_copy(cfg->mock_server_host, "127.0.0.1", sizeof(cfg->mock_server_host));
    cfg->mock_server_port = 18080;
}

int config_set(AppConfig *cfg, const char *key, const char *val) {
    if (!cfg || !key || !val) return -1;

    if (strcmp(key, "INSTAGRAM_APP_ID") == 0) {
        safe_copy(cfg->instagram_app_id, val, sizeof(cfg->instagram_app_id));
    } else if (strcmp(key, "INSTAGRAM_APP_SECRET") == 0) {
        safe_copy(cfg->instagram_app_secret, val, sizeof(cfg->instagram_app_secret));
    } else if (strcmp(key, "INSTAGRAM_ACCESS_TOKEN") == 0) {
        safe_copy(cfg->instagram_access_token, val, sizeof(cfg->instagram_access_token));
    } else if (strcmp(key, "INSTAGRAM_BUSINESS_ACCOUNT_ID") == 0) {
        safe_copy(cfg->instagram_business_account_id, val, sizeof(cfg->instagram_business_account_id));
    } else if (strcmp(key, "INSTAGRAM_WEBHOOK_VERIFY_TOKEN") == 0) {
        safe_copy(cfg->instagram_webhook_verify_token, val, sizeof(cfg->instagram_webhook_verify_token));
    } else if (strcmp(key, "INSTAGRAM_API_VERSION") == 0) {
        safe_copy(cfg->instagram_api_version, val, sizeof(cfg->instagram_api_version));
    } else if (strcmp(key, "INSTAGRAM_GRAPH_BASE_URL") == 0) {
        safe_copy(cfg->instagram_graph_base_url, val, sizeof(cfg->instagram_graph_base_url));
    } else if (strcmp(key, "GOOGLE_APPLICATION_CREDENTIALS") == 0) {
        safe_copy(cfg->google_application_credentials, val, sizeof(cfg->google_application_credentials));
    } else if (strcmp(key, "GOOGLE_CLIENT_ID") == 0) {
        safe_copy(cfg->google_client_id, val, sizeof(cfg->google_client_id));
    } else if (strcmp(key, "GOOGLE_CLIENT_SECRET") == 0) {
        safe_copy(cfg->google_client_secret, val, sizeof(cfg->google_client_secret));
    } else if (strcmp(key, "GOOGLE_REFRESH_TOKEN") == 0) {
        safe_copy(cfg->google_refresh_token, val, sizeof(cfg->google_refresh_token));
    } else if (strcmp(key, "GOOGLE_PLAY_BOOKS_COLLECTION_ID") == 0) {
        safe_copy(cfg->google_play_books_collection_id, val, sizeof(cfg->google_play_books_collection_id));
    } else if (strcmp(key, "GOOGLE_AUTH_TOKEN_URL") == 0) {
        safe_copy(cfg->google_auth_token_url, val, sizeof(cfg->google_auth_token_url));
    } else if (strcmp(key, "GOOGLE_BOOKS_API_BASE_URL") == 0) {
        safe_copy(cfg->google_books_api_base_url, val, sizeof(cfg->google_books_api_base_url));
    } else if (strcmp(key, "GEMINI_API_KEY") == 0) {
        safe_copy(cfg->gemini_api_key, val, sizeof(cfg->gemini_api_key));
    } else if (strcmp(key, "GEMINI_MODEL") == 0) {
        safe_copy(cfg->gemini_model, val, sizeof(cfg->gemini_model));
    } else if (strcmp(key, "GEMINI_API_BASE_URL") == 0) {
        safe_copy(cfg->gemini_api_base_url, val, sizeof(cfg->gemini_api_base_url));
    } else if (strcmp(key, "IMAGE_GEN_API_URL") == 0) {
        safe_copy(cfg->image_gen_api_url, val, sizeof(cfg->image_gen_api_url));
    } else if (strcmp(key, "IMAGE_GEN_API_KEY") == 0) {
        safe_copy(cfg->image_gen_api_key, val, sizeof(cfg->image_gen_api_key));
    } else if (strcmp(key, "IMAGE_GEN_MODEL") == 0) {
        safe_copy(cfg->image_gen_model, val, sizeof(cfg->image_gen_model));
    } else if (strcmp(key, "AI_MOCK_MODE") == 0) {
        cfg->ai_mock_mode = (int)strtol(val, NULL, 10);
    } else if (strcmp(key, "CHAT_SERVER_HOST") == 0) {
        safe_copy(cfg->chat_server_host, val, sizeof(cfg->chat_server_host));
    } else if (strcmp(key, "CHAT_SERVER_PORT") == 0) {
        cfg->chat_server_port = (int)strtol(val, NULL, 10);
    } else if (strcmp(key, "CHAT_JWT_SECRET") == 0) {
        safe_copy(cfg->chat_jwt_secret, val, sizeof(cfg->chat_jwt_secret));
    } else if (strcmp(key, "CHAT_OWNER_USERNAME") == 0) {
        safe_copy(cfg->chat_owner_username, val, sizeof(cfg->chat_owner_username));
    } else if (strcmp(key, "CHAT_OWNER_PASSWORD_HASH") == 0) {
        safe_copy(cfg->chat_owner_password_hash, val, sizeof(cfg->chat_owner_password_hash));
    } else if (strcmp(key, "DATABASE_PATH") == 0) {
        safe_copy(cfg->database_path, val, sizeof(cfg->database_path));
    } else if (strcmp(key, "BOOKS_STORAGE_DIR") == 0) {
        safe_copy(cfg->books_storage_dir, val, sizeof(cfg->books_storage_dir));
    } else if (strcmp(key, "MEDIA_STORAGE_DIR") == 0) {
        safe_copy(cfg->media_storage_dir, val, sizeof(cfg->media_storage_dir));
    } else if (strcmp(key, "MOCK_EXTERNAL_APIS") == 0) {
        cfg->mock_external_apis = (int)strtol(val, NULL, 10);
    } else if (strcmp(key, "MOCK_SERVER_HOST") == 0) {
        safe_copy(cfg->mock_server_host, val, sizeof(cfg->mock_server_host));
    } else if (strcmp(key, "MOCK_SERVER_PORT") == 0) {
        cfg->mock_server_port = (int)strtol(val, NULL, 10);
    } else {
        return -1; /* Unknown key */
    }
    return 0;
}

const char *config_get(const AppConfig *cfg, const char *key) {
    if (!cfg || !key) return NULL;

    if (strcmp(key, "INSTAGRAM_APP_ID") == 0) return cfg->instagram_app_id;
    if (strcmp(key, "INSTAGRAM_APP_SECRET") == 0) return cfg->instagram_app_secret;
    if (strcmp(key, "INSTAGRAM_ACCESS_TOKEN") == 0) return cfg->instagram_access_token;
    if (strcmp(key, "INSTAGRAM_BUSINESS_ACCOUNT_ID") == 0) return cfg->instagram_business_account_id;
    if (strcmp(key, "INSTAGRAM_WEBHOOK_VERIFY_TOKEN") == 0) return cfg->instagram_webhook_verify_token;
    if (strcmp(key, "INSTAGRAM_API_VERSION") == 0) return cfg->instagram_api_version;
    if (strcmp(key, "INSTAGRAM_GRAPH_BASE_URL") == 0) return cfg->instagram_graph_base_url;
    if (strcmp(key, "GOOGLE_APPLICATION_CREDENTIALS") == 0) return cfg->google_application_credentials;
    if (strcmp(key, "GOOGLE_CLIENT_ID") == 0) return cfg->google_client_id;
    if (strcmp(key, "GOOGLE_CLIENT_SECRET") == 0) return cfg->google_client_secret;
    if (strcmp(key, "GOOGLE_REFRESH_TOKEN") == 0) return cfg->google_refresh_token;
    if (strcmp(key, "GOOGLE_PLAY_BOOKS_COLLECTION_ID") == 0) return cfg->google_play_books_collection_id;
    if (strcmp(key, "GOOGLE_AUTH_TOKEN_URL") == 0) return cfg->google_auth_token_url;
    if (strcmp(key, "GOOGLE_BOOKS_API_BASE_URL") == 0) return cfg->google_books_api_base_url;
    if (strcmp(key, "GEMINI_API_KEY") == 0) return cfg->gemini_api_key;
    if (strcmp(key, "GEMINI_MODEL") == 0) return cfg->gemini_model;
    if (strcmp(key, "GEMINI_API_BASE_URL") == 0) return cfg->gemini_api_base_url;
    if (strcmp(key, "IMAGE_GEN_API_URL") == 0) return cfg->image_gen_api_url;
    if (strcmp(key, "IMAGE_GEN_API_KEY") == 0) return cfg->image_gen_api_key;
    if (strcmp(key, "IMAGE_GEN_MODEL") == 0) return cfg->image_gen_model;
    if (strcmp(key, "CHAT_SERVER_HOST") == 0) return cfg->chat_server_host;
    if (strcmp(key, "CHAT_JWT_SECRET") == 0) return cfg->chat_jwt_secret;
    if (strcmp(key, "CHAT_OWNER_USERNAME") == 0) return cfg->chat_owner_username;
    if (strcmp(key, "CHAT_OWNER_PASSWORD_HASH") == 0) return cfg->chat_owner_password_hash;
    if (strcmp(key, "DATABASE_PATH") == 0) return cfg->database_path;
    if (strcmp(key, "BOOKS_STORAGE_DIR") == 0) return cfg->books_storage_dir;
    if (strcmp(key, "MEDIA_STORAGE_DIR") == 0) return cfg->media_storage_dir;
    if (strcmp(key, "MOCK_SERVER_HOST") == 0) return cfg->mock_server_host;

    return NULL;
}

int config_load_file(AppConfig *cfg, const char *env_path) {
    if (!cfg) return -1;
    if (!env_path) return 0;

    FILE *fp = fopen(env_path, "r");
    if (!fp) {
        return (errno == ENOENT) ? 0 : -1;
    }

    char line[1024];
    while (fgets(line, sizeof(line), fp)) {
        char *trimmed = trim_whitespace(line);
        if (*trimmed == '\0' || *trimmed == '#') {
            continue;
        }

        char *eq = strchr(trimmed, '=');
        if (!eq) {
            continue;
        }

        *eq = '\0';
        char *key = trim_whitespace(trimmed);
        char *val = trim_quotes(eq + 1);

        if (key && *key) {
            (void)config_set(cfg, key, val ? val : "");
        }
    }

    fclose(fp);
    return 0;
}

static const char *ENV_KEYS[] = {
    "INSTAGRAM_APP_ID",
    "INSTAGRAM_APP_SECRET",
    "INSTAGRAM_ACCESS_TOKEN",
    "INSTAGRAM_BUSINESS_ACCOUNT_ID",
    "INSTAGRAM_WEBHOOK_VERIFY_TOKEN",
    "INSTAGRAM_API_VERSION",
    "INSTAGRAM_GRAPH_BASE_URL",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_CLIENT_ID",
    "GOOGLE_CLIENT_SECRET",
    "GOOGLE_REFRESH_TOKEN",
    "GOOGLE_PLAY_BOOKS_COLLECTION_ID",
    "GOOGLE_AUTH_TOKEN_URL",
    "GOOGLE_BOOKS_API_BASE_URL",
    "GEMINI_API_KEY",
    "GEMINI_MODEL",
    "GEMINI_API_BASE_URL",
    "IMAGE_GEN_API_URL",
    "IMAGE_GEN_API_KEY",
    "IMAGE_GEN_MODEL",
    "AI_MOCK_MODE",
    "CHAT_SERVER_HOST",
    "CHAT_SERVER_PORT",
    "CHAT_JWT_SECRET",
    "CHAT_OWNER_USERNAME",
    "CHAT_OWNER_PASSWORD_HASH",
    "DATABASE_PATH",
    "BOOKS_STORAGE_DIR",
    "MEDIA_STORAGE_DIR",
    "MOCK_EXTERNAL_APIS",
    "MOCK_SERVER_HOST",
    "MOCK_SERVER_PORT"
};

int config_load_env_vars(AppConfig *cfg) {
    if (!cfg) return -1;
    size_t count = sizeof(ENV_KEYS) / sizeof(ENV_KEYS[0]);
    for (size_t i = 0; i < count; i++) {
        const char *val = getenv(ENV_KEYS[i]);
        if (val && *val) {
            (void)config_set(cfg, ENV_KEYS[i], val);
        }
    }
    return 0;
}

int config_load(AppConfig *cfg, const char *env_path) {
    if (!cfg) return -1;
    config_set_defaults(cfg);

    if (env_path) {
        int rc = config_load_file(cfg, env_path);
        if (rc != 0 && rc != -1) {
            return rc;
        }
    } else {
        /* Attempt to load standard .env if present */
        (void)config_load_file(cfg, ".env");
    }

    config_load_env_vars(cfg);
    return 0;
}
