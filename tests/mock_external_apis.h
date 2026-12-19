/**
 * @file mock_external_apis.h
 * @brief Pure C Mock Server for External APIs (Instagram, Gutenberg, Google Books, AI).
 *
 * Simulates external HTTP/REST endpoints for zero-cloud-cost, 100% offline
 * testing and development.
 */

#ifndef MOCK_EXTERNAL_APIS_H
#define MOCK_EXTERNAL_APIS_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct MockServer MockServer;

/**
 * @brief Start mock server listening on specified port.
 *
 * If port is 0, an ephemeral port is selected automatically.
 *
 * @param port TCP port to bind (e.g. 18080 or 0 for ephemeral).
 * @param out_server Output pointer to MockServer instance.
 * @return 0 on success, -1 on failure.
 */
int mock_server_start(int port, MockServer **out_server);

/**
 * @brief Stop mock server, close sockets, and wait for worker thread to exit.
 *
 * @param server MockServer instance.
 */
void mock_server_stop(MockServer *server);

/**
 * @brief Get active TCP port mock server is listening on.
 *
 * @param server MockServer instance.
 * @return Bound TCP port, or -1 if invalid.
 */
int mock_server_get_port(const MockServer *server);

#ifdef __cplusplus
}
#endif

#endif /* MOCK_EXTERNAL_APIS_H */
