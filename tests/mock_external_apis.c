/**
 * @file mock_external_apis.c
 * @brief Pure C Mock Server Implementation simulating external APIs.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "mock_external_apis.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>

struct MockServer {
    int             server_fd;
    int             port;
    volatile bool   running;
    pthread_t       thread;
};

/* Minimal synthetic EPUB binary payload:
   Magic bytes PK\x03\x04, uncompressed mimetype entry: application/epub+zip */
static const uint8_t MOCK_SYNTHETIC_EPUB[] = {
    0x50, 0x4B, 0x03, 0x04, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x21, 0x84, 0x6E, 0x55, 0x6F, 0x61, 0xAB, 0x2C, 0x14, 0x00,
    0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
    'm',  'i',  'm',  'e',  't',  'y',  'p',  'e',
    'a',  'p',  'p',  'l',  'i',  'c',  'a',  't',
    'i',  'o',  'n',  '/',  'e',  'p',  'u',  'b',
    '+',  'z',  'i',  'p',
    0x50, 0x4B, 0x01, 0x02, 0x14, 0x00, 0x0A, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x21, 0x84, 0x6E, 0x55, 0x6F, 0x61, 0xAB, 0x2C,
    0x14, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    'm',  'i',  'm',  'e',  't',  'y',  'p',  'e',
    0x50, 0x4B, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x36, 0x00, 0x00, 0x00, 0x3A, 0x00, 0x00, 0x00,
    0x00, 0x00
};

static const char MOCK_SYNTHETIC_PDF[] =
    "%PDF-1.4\n"
    "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
    "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
    "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n"
    "xref\n0 4\n"
    "0000000000 65535 f \n"
    "0000000009 00000 n \n"
    "0000000058 00000 n \n"
    "0000000115 00000 n \n"
    "trailer << /Size 4 /Root 1 0 R >>\n"
    "startxref\n186\n%%EOF\n";

static void send_response(int client_fd, int status_code, const char *content_type, const void *body, size_t body_len) {
    char header[512];
    int header_len = snprintf(header, sizeof(header),
        "HTTP/1.1 %d OK\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "\r\n",
        status_code, content_type, body_len);

    if (header_len <= 0) return;

    size_t total_len = (size_t)header_len + body_len;
    uint8_t *full_buf = (uint8_t *)malloc(total_len);
    if (!full_buf) return;

    memcpy(full_buf, header, (size_t)header_len);
    if (body && body_len > 0) {
        memcpy(full_buf + header_len, body, body_len);
    }

    size_t sent = 0;
    while (sent < total_len) {
        ssize_t n = write(client_fd, full_buf + sent, total_len - sent);
        if (n <= 0) break;
        sent += (size_t)n;
    }
    free(full_buf);
}

static void handle_client(int client_fd) {
    char buffer[8192];
    ssize_t n = read(client_fd, buffer, sizeof(buffer) - 1);
    if (n <= 0) {
        close(client_fd);
        return;
    }
    buffer[n] = '\0';

    char method[16] = {0};
    char path[512] = {0};
    if (sscanf(buffer, "%15s %511s", method, path) != 2) {
        close(client_fd);
        return;
    }

    /* 1. Health check */
    if (strcmp(path, "/health") == 0) {
        const char *resp = "{\"status\":\"ok\",\"service\":\"mock_external_apis\"}";
        send_response(client_fd, 200, "application/json", resp, strlen(resp));
    }
    /* 2. Instagram Webhook Verification Handshake (GET) */
    else if (strncmp(path, "/webhook", 8) == 0 && strcmp(method, "GET") == 0) {
        const char *chal = strstr(path, "hub.challenge=");
        if (chal) {
            chal += 14;
            char challenge_val[128];
            size_t idx = 0;
            while (*chal && *chal != '&' && idx < sizeof(challenge_val) - 1) {
                challenge_val[idx++] = *chal++;
            }
            challenge_val[idx] = '\0';
            send_response(client_fd, 200, "text/plain", challenge_val, strlen(challenge_val));
        } else {
            const char *resp = "challenge_verified_ok";
            send_response(client_fd, 200, "text/plain", resp, strlen(resp));
        }
    }
    /* 3. Instagram Graph API: /v21.0/me */
    else if (strncmp(path, "/v21.0/me/messages", 18) == 0) {
        const char *resp = "{\"recipient_id\":\"17841400001234567\",\"message_id\":\"m_mock_msg_12345\"}";
        send_response(client_fd, 200, "application/json", resp, strlen(resp));
    }
    else if (strncmp(path, "/v21.0/me", 9) == 0 && strcmp(method, "GET") == 0) {
        const char *resp = "{\"id\":\"17841400000000000\",\"name\":\"Business Family Account\"}";
        send_response(client_fd, 200, "application/json", resp, strlen(resp));
    }
    /* 4. Instagram Graph API Media Container & Publishing */
    else if (strstr(path, "/media_publish")) {
        const char *resp = "{\"id\":\"17841599999999999\"}";
        send_response(client_fd, 200, "application/json", resp, strlen(resp));
    }
    else if (strstr(path, "/media") && strcmp(method, "POST") == 0) {
        const char *resp = "{\"id\":\"17841488888888888\"}";
        send_response(client_fd, 200, "application/json", resp, strlen(resp));
    }
    else if (strstr(path, "17841488888888888") && strcmp(method, "GET") == 0) {
        /* Container status check */
        const char *resp = "{\"status_code\":\"FINISHED\",\"id\":\"17841488888888888\"}";
        send_response(client_fd, 200, "application/json", resp, strlen(resp));
    }
    /* 5. Public Domain Repositories (Gutendex Search) */
    else if (strstr(path, "/books/") || strstr(path, "/catalog/search")) {
        const char *resp =
            "{\n"
            "  \"count\": 1,\n"
            "  \"results\": [\n"
            "    {\n"
            "      \"id\": 84,\n"
            "      \"title\": \"Frankenstein; Or, The Modern Prometheus\",\n"
            "      \"authors\": [{\"name\": \"Shelley, Mary Wollstonecraft\", \"birth_year\": 1797, \"death_year\": 1851}],\n"
            "      \"formats\": {\n"
            "        \"application/epub+zip\": \"http://127.0.0.1:18080/ebooks/84.epub\",\n"
            "        \"application/pdf\": \"http://127.0.0.1:18080/ebooks/84.pdf\"\n"
            "      }\n"
            "    }\n"
            "  ]\n"
            "}";
        send_response(client_fd, 200, "application/json", resp, strlen(resp));
    }
    /* 6. Book Downloads (EPUB and PDF) */
    else if (strstr(path, ".epub")) {
        send_response(client_fd, 200, "application/epub+zip", MOCK_SYNTHETIC_EPUB, sizeof(MOCK_SYNTHETIC_EPUB));
    }
    else if (strstr(path, ".pdf")) {
        send_response(client_fd, 200, "application/pdf", MOCK_SYNTHETIC_PDF, strlen(MOCK_SYNTHETIC_PDF));
    }
    /* 7. Google Cloud & Play Books OAuth Token Exchange */
    else if (strstr(path, "/token")) {
        const char *resp = "{\"access_token\":\"mock_ya29_bearer_token_2026\",\"token_type\":\"Bearer\",\"expires_in\":3600}";
        send_response(client_fd, 200, "application/json", resp, strlen(resp));
    }
    /* 8. Google Books Volume Upload */
    else if (strstr(path, "/volumes") || strstr(path, "/addBook")) {
        const char *resp = "{\"kind\":\"books#volume\",\"id\":\"mock_google_vol_98765\",\"etag\":\"abcdef\"}";
        send_response(client_fd, 200, "application/json", resp, strlen(resp));
    }
    /* 9. Error simulation for backoff testing */
    else if (strstr(path, "simulate_error_429")) {
        const char *resp = "{\"error\":{\"code\":429,\"message\":\"Rate limit exceeded\"}}";
        send_response(client_fd, 429, "application/json", resp, strlen(resp));
    }
    else if (strstr(path, "simulate_error_503")) {
        const char *resp = "{\"error\":{\"code\":503,\"message\":\"Service temporarily unavailable\"}}";
        send_response(client_fd, 503, "application/json", resp, strlen(resp));
    }
    /* 10. Gemini AI Text Generation */
    else if (strstr(path, "generateContent")) {
        const char *resp =
            "{\n"
            "  \"candidates\": [\n"
            "    {\n"
            "      \"content\": {\n"
            "        \"parts\": [\n"
            "          {\n"
            "            \"text\": \"{\\\"media_type\\\":\\\"FEED_POST\\\",\\\"aspect_ratio\\\":\\\"1:1\\\",\\\"caption\\\":\\\"Timeless wisdom from classic literature. Mary Shelley\\\\\\'s Frankenstein explores humanity and discovery.\\\",\\\"hashtags\\\":[\\\"#classicbooks\\\",\\\"#literature\\\",\\\"#familyreads\\\",\\\"#reading\\\",\\\"#bookrecommendation\\\"],\\\"image_prompt\\\":\\\"Vintage candlelit library desk with antique open book, warm chiaroscuro light\\\",\\\"overlay_text\\\":\\\"\\\"}\"\n"
            "          }\n"
            "        ]\n"
            "      }\n"
            "    }\n"
            "  ]\n"
            "}";
        send_response(client_fd, 200, "application/json", resp, strlen(resp));
    }
    /* 11. OpenAI Chat Completions */
    else if (strstr(path, "/chat/completions")) {
        const char *resp =
            "{\n"
            "  \"id\": \"chatcmpl-mock-2026\",\n"
            "  \"choices\": [\n"
            "    {\n"
            "      \"message\": {\n"
            "        \"role\": \"assistant\",\n"
            "        \"content\": \"{\\\"media_type\\\":\\\"FEED_POST\\\",\\\"aspect_ratio\\\":\\\"1:1\\\",\\\"caption\\\":\\\"Classic literature insight from Mary Shelley's Frankenstein.\\\",\\\"hashtags\\\":[\\\"#classicbooks\\\",\\\"#literature\\\",\\\"#reading\\\",\\\"#frankenstein\\\",\\\"#bookrecommendation\\\"],\\\"image_prompt\\\":\\\"Antique open leather-bound book in candlelight\\\",\\\"overlay_text\\\":\\\"\\\"}\"\n"
            "      }\n"
            "    }\n"
            "  ]\n"
            "}";
        send_response(client_fd, 200, "application/json", resp, strlen(resp));
    }
    /* 12. OpenAI DALL-E Image Generation */
    else if (strstr(path, "/images/generations")) {
        const char *resp =
            "{\n"
            "  \"created\": 1700000000,\n"
            "  \"data\": [\n"
            "    {\n"
            "      \"url\": \"http://127.0.0.1:18080/media/sample_1080x1080.jpg\",\n"
            "      \"b64_json\": \"/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP...mock_b64...\"\n"
            "    }\n"
            "  ]\n"
            "}";
        send_response(client_fd, 200, "application/json", resp, strlen(resp));
    }
    /* Default fallback 200 OK */
    else {
        const char *resp = "{\"status\":\"ok\",\"mock_fallback\":true}";
        send_response(client_fd, 200, "application/json", resp, strlen(resp));
    }

    close(client_fd);
}

static void *server_worker_thread(void *arg) {
    MockServer *server = (MockServer *)arg;

    while (server->running) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);

        int client_fd = accept(server->server_fd, (struct sockaddr *)&client_addr, &client_len);
        if (client_fd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                usleep(5000);
                continue;
            }
            if (!server->running) break;
            usleep(5000);
            continue;
        }

        /* Enforce socket timeouts to prevent blocked reads on stalled clients */
        struct timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, (const void *)&tv, sizeof(tv));
        setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, (const void *)&tv, sizeof(tv));

        handle_client(client_fd);
    }
    return NULL;
}

int mock_server_start(int port, MockServer **out_server) {
    if (!out_server) return -1;
    *out_server = NULL;

    MockServer *server = (MockServer *)calloc(1, sizeof(MockServer));
    if (!server) return -1;

    server->server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server->server_fd < 0) {
        free(server);
        return -1;
    }

    int opt = 1;
    setsockopt(server->server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(server->server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(server->server_fd);
        free(server);
        return -1;
    }

    if (listen(server->server_fd, 16) < 0) {
        close(server->server_fd);
        free(server);
        return -1;
    }

    /* Resolve bound port if ephemeral (port == 0) */
    socklen_t addr_len = sizeof(addr);
    if (getsockname(server->server_fd, (struct sockaddr *)&addr, &addr_len) == 0) {
        server->port = (int)ntohs(addr.sin_port);
    } else {
        server->port = port;
    }

    server->running = true;
    if (pthread_create(&server->thread, NULL, server_worker_thread, server) != 0) {
        server->running = false;
        close(server->server_fd);
        free(server);
        return -1;
    }

    *out_server = server;
    return 0;
}

void mock_server_stop(MockServer *server) {
    if (!server) return;
    server->running = false;

    if (server->server_fd >= 0) {
        shutdown(server->server_fd, SHUT_RDWR);
        close(server->server_fd);
        server->server_fd = -1;
    }

    pthread_join(server->thread, NULL);
    free(server);
}

int mock_server_get_port(const MockServer *server) {
    return server ? server->port : -1;
}

#ifdef MOCK_STANDALONE
int main(int argc, char **argv) {
    int port = 18080;
    if (argc > 1) {
        port = atoi(argv[1]);
    }

    MockServer *server = NULL;
    if (mock_server_start(port, &server) != 0) {
        fprintf(stderr, "Failed to start mock server on port %d\n", port);
        return 1;
    }

    printf("Mock External API Server running on http://127.0.0.1:%d\n", mock_server_get_port(server));
    printf("Press Enter to stop...\n");
    getchar();

    mock_server_stop(server);
    printf("Mock server stopped.\n");
    return 0;
}
#endif
