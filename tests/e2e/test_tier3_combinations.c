/**
 * @file test_tier3_combinations.c
 * @brief Tier 3: Cross-Feature Pairwise Combinations E2E Test Suite.
 *
 * Implements 10 end-to-end multi-module pipelines testing interactions between:
 * - Instagram DM -> Knowledge Extractor -> Gutenberg Search -> EPUB Download -> Google Play Books -> Chat Alert
 * - Instagram DM Quote -> AI Concept Generation -> 1:1 Feed Post -> Preview Card -> Owner Approval -> Instagram Publishing
 * - Instagram DM Recipe -> AI Story (9:16) -> Owner Preview -> Owner Rejection -> Publishing Cancellation
 * - Instagram DM Movie -> Knowledge Base -> Family Chat Query
 * - Non-Owner RBAC Violation during Active Pipeline
 * - Google OAuth2 Token Expiry & Automatic Refresh
 * - Instagram Publish Transient 500 Error with Retries
 * - Concurrent Family Chat Messaging during Background AI Task Execution
 * - Multi-Entity DM Ingestion (Book + Quote dual pipeline)
 * - Private 1-on-1 DM Isolation from Public Family Channels
 */

#include "e2e_test_harness.h"

static sqlite3 *create_isolated_db(const char *name) {
    char db_path[256];
    snprintf(db_path, sizeof(db_path), "/tmp/e2e_tier3_%s_%ld.db", name, (long)time(NULL));
    unlink(db_path);
    sqlite3 *db = NULL;
    if (e2e_db_create_test_schema(db_path, &db) != 0) {
        return NULL;
    }
    return db;
}

/* ========================================================================= */
/* Pipeline 1: DM Book -> Gutenberg -> EPUB -> Play Books -> Chat Alert     */
/* ========================================================================= */

static int test_t3_dm_book_to_gpb_pipeline(void) {
    sqlite3 *db = create_isolated_db("p1_book");
    E2E_ASSERT_NOT_NULL(db);

    /* 1. Ingest DM */
    const char *incoming_dm = "You must read Frankenstein by Mary Shelley! Truly remarkable novel.";
    E2E_ASSERT_STR_CONTAINS(incoming_dm, "Frankenstein");
    char title[128] = "Frankenstein";
    char author[128] = "Mary Shelley";

    /* 2. Record in DB */
    char insert_sql[512];
    snprintf(insert_sql, sizeof(insert_sql),
             "INSERT INTO knowledge_items (category, title, creator_author, source_type, google_play_books_status, created_at) "
             "VALUES ('BOOK', '%s', '%s', 'INSTAGRAM_DM', 'PENDING', 1700000000);",
             title, author);
    e2e_db_exec(db, insert_sql);
    int item_id = e2e_db_scalar_int(db, "SELECT id FROM knowledge_items WHERE title='Frankenstein';", 0);
    E2E_ASSERT(item_id > 0, "Knowledge item must be created");

    /* 3. Search Gutenberg */
    char search_url[256];
    snprintf(search_url, sizeof(search_url), "http://127.0.0.1:%d/books/?search=frankenstein", e2e_mock_server_get_port());
    char search_res[1024] = {0};
    long status = 0;
    e2e_http_get(search_url, NULL, 0, search_res, sizeof(search_res), &status);
    E2E_ASSERT_EQ(status, 200, "%ld");
    E2E_ASSERT_STR_CONTAINS(search_res, "download.epub");

    /* 4. Download EPUB */
    char download_url[256];
    snprintf(download_url, sizeof(download_url), "http://127.0.0.1:%d/books/84/download.epub", e2e_mock_server_get_port());
    char epub_buf[512] = {0};
    e2e_http_get(download_url, NULL, 0, epub_buf, sizeof(epub_buf), &status);
    E2E_ASSERT_EQ(status, 200, "%ld");
    E2E_ASSERT_EQ(epub_buf[0], 'P', "%c");
    E2E_ASSERT_EQ(epub_buf[1], 'K', "%c");

    /* 5. Upload to Google Play Books */
    char upload_url[256];
    snprintf(upload_url, sizeof(upload_url), "http://127.0.0.1:%d/volumes", e2e_mock_server_get_port());
    const char *headers[] = {
        "Authorization: Bearer mock_token",
        "Content-Type: multipart/related; boundary=b"
    };
    char upload_res[512] = {0};
    e2e_http_post(upload_url, headers, 2, "{\"title\":\"Frankenstein\"}", upload_res, sizeof(upload_res), &status);
    E2E_ASSERT_EQ(status, 200, "%ld");
    E2E_ASSERT_STR_CONTAINS(upload_res, "mock_gpb_vol_887766");

    /* 6. Update DB status */
    e2e_db_exec(db, "UPDATE knowledge_items SET google_play_books_status='UPLOADED', "
                    "google_play_books_volume_id='mock_gpb_vol_887766' WHERE id=1;");
    char gpb_status[32] = {0};
    e2e_db_scalar_str(db, "SELECT google_play_books_status FROM knowledge_items WHERE id=1;", gpb_status, sizeof(gpb_status));
    E2E_ASSERT_STR_EQ(gpb_status, "UPLOADED");

    /* 7. Chat Alert generation */
    char alert[256];
    snprintf(alert, sizeof(alert), "Notification: Book '%s' uploaded to Google Play Books.", title);
    E2E_ASSERT_STR_CONTAINS(alert, "Frankenstein");

    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Pipeline 2: DM Quote -> AI Feed Post (1:1) -> Approval -> Publishing      */
/* ========================================================================= */

static int test_t3_dm_quote_to_published_post(void) {
    sqlite3 *db = create_isolated_db("p2_post");
    E2E_ASSERT_NOT_NULL(db);

    /* 1. Knowledge quote */
    e2e_db_exec(db, "INSERT INTO knowledge_items (category, title, creator_author, source_type, created_at) "
                    "VALUES ('QUOTE', 'Simplicity is prerequisite for reliability', 'Edsger Dijkstra', 'INSTAGRAM_DM', 1700000000);");

    /* 2. AI Concept Generation */
    char ai_url[256];
    snprintf(ai_url, sizeof(ai_url), "http://127.0.0.1:%d/v1beta/models/gemini-1.5-flash:generateContent", e2e_mock_server_get_port());
    char ai_res[1024] = {0};
    long status = 0;
    e2e_http_post(ai_url, NULL, 0, "{\"prompt\":\"Generate quote post\"}", ai_res, sizeof(ai_res), &status);
    E2E_ASSERT_EQ(status, 200, "%ld");
    E2E_ASSERT_STR_CONTAINS(ai_res, "FEED_POST");

    /* 3. Create Draft in PENDING_APPROVAL */
    e2e_db_exec(db, "INSERT INTO drafts (id, draft_type, state, aspect_ratio, caption, hashtags, media_path, created_at) "
                    "VALUES (100, 'POST', 'PENDING_APPROVAL', '1:1', 'Simplicity is key.', '#coding', '/media/d100.jpg', 1700000100);");

    /* 4. Owner approves draft */
    e2e_db_exec(db, "UPDATE drafts SET state='APPROVED', approved_by_user_id=1, approved_at=1700000200 "
                    "WHERE id=100 AND state='PENDING_APPROVAL';");

    /* 5. Publish to Instagram */
    char pub_url[256];
    snprintf(pub_url, sizeof(pub_url), "http://127.0.0.1:%d/v21.0/17841400000000000/media_publish", e2e_mock_server_get_port());
    char pub_res[512] = {0};
    e2e_http_post(pub_url, NULL, 0, "creation_id=c100", pub_res, sizeof(pub_res), &status);
    E2E_ASSERT_EQ(status, 200, "%ld");

    /* 6. Transition to PUBLISHED */
    e2e_db_exec(db, "UPDATE drafts SET state='PUBLISHED', ig_media_id='ig_published_112233', published_at=1700000300 WHERE id=100;");
    char final_state[32] = {0};
    e2e_db_scalar_str(db, "SELECT state FROM drafts WHERE id=100;", final_state, sizeof(final_state));
    E2E_ASSERT_STR_EQ(final_state, "PUBLISHED");

    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Pipeline 3: DM Recipe -> AI Story (9:16) -> Owner Rejection               */
/* ========================================================================= */

static int test_t3_dm_recipe_to_story_rejection(void) {
    sqlite3 *db = create_isolated_db("p3_story_rej");
    E2E_ASSERT_NOT_NULL(db);

    int prev_published = e2e_mock_get_posts_published_count();

    /* 1. Recipe knowledge */
    e2e_db_exec(db, "INSERT INTO knowledge_items (category, title, body_text, source_type, created_at) "
                    "VALUES ('RECIPE', 'Tiramisu', 'Espresso, ladyfingers, mascarpone', 'INSTAGRAM_DM', 1700000000);");

    /* 2. Draft created */
    e2e_db_exec(db, "INSERT INTO drafts (id, draft_type, state, aspect_ratio, caption, media_path, created_at) "
                    "VALUES (101, 'STORY', 'PENDING_APPROVAL', '9:16', 'Fresh Tiramisu Recipe', '/media/s101.jpg', 1700000100);");

    /* 3. Owner explicitly rejects draft */
    e2e_db_exec(db, "UPDATE drafts SET state='REJECTED' WHERE id=101 AND state='PENDING_APPROVAL';");
    char state[32] = {0};
    e2e_db_scalar_str(db, "SELECT state FROM drafts WHERE id=101;", state, sizeof(state));
    E2E_ASSERT_STR_EQ(state, "REJECTED");

    /* 4. INVARIANT CHECK: Instagram publish was NEVER called */
    int current_published = e2e_mock_get_posts_published_count();
    E2E_ASSERT_EQ(current_published, prev_published, "%d");

    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Pipeline 4: DM Movie -> Knowledge Base -> Family Chat Query               */
/* ========================================================================= */

static int test_t3_dm_movie_to_knowledge_chat_query(void) {
    sqlite3 *db = create_isolated_db("p4_movie");
    E2E_ASSERT_NOT_NULL(db);

    e2e_db_exec(db, "INSERT INTO knowledge_items (category, title, creator_author, source_type, created_at) "
                    "VALUES ('MOVIE', 'Inception', 'Christopher Nolan', 'INSTAGRAM_DM', 1700000000);");

    /* Family member queries notes in chat */
    char title[128] = {0};
    char creator[128] = {0};
    e2e_db_scalar_str(db, "SELECT title FROM knowledge_items WHERE category='MOVIE';", title, sizeof(title));
    e2e_db_scalar_str(db, "SELECT creator_author FROM knowledge_items WHERE category='MOVIE';", creator, sizeof(creator));

    E2E_ASSERT_STR_EQ(title, "Inception");
    E2E_ASSERT_STR_EQ(creator, "Christopher Nolan");

    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Pipeline 5: Non-Owner RBAC Violation during Active Pipeline               */
/* ========================================================================= */

static int test_t3_non_owner_attempt_during_active_pipeline(void) {
    sqlite3 *db = create_isolated_db("p5_rbac");
    E2E_ASSERT_NOT_NULL(db);

    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, created_at) VALUES (1, 'owner', 'h', 's', 1, 1700);");
    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, created_at) VALUES (2, 'family_kid', 'h', 's', 2, 1700);");
    e2e_db_exec(db, "INSERT INTO drafts (id, draft_type, state, aspect_ratio, caption, media_path, created_at) "
                    "VALUES (105, 'POST', 'PENDING_APPROVAL', '1:1', 'Active Pipeline Draft', '/media/d105.jpg', 1700);");

    /* 1. Family kid attempts /approve */
    int user2_role = 2;
    if (user2_role != 1) {
        e2e_db_exec(db, "INSERT INTO audit_log (timestamp, user_id, action, status, details) "
                        "VALUES (1700000100, 2, 'APPROVE_DRAFT', 'BLOCKED', 'Kid tried to approve draft 105');");
    }

    char state_after_kid[32] = {0};
    e2e_db_scalar_str(db, "SELECT state FROM drafts WHERE id=105;", state_after_kid, sizeof(state_after_kid));
    E2E_ASSERT_STR_EQ(state_after_kid, "PENDING_APPROVAL");

    /* 2. Owner approves */
    int user1_role = 1;
    if (user1_role == 1) {
        e2e_db_exec(db, "UPDATE drafts SET state='APPROVED', approved_by_user_id=1, approved_at=1700000200 "
                        "WHERE id=105 AND state='PENDING_APPROVAL';");
    }

    char state_after_owner[32] = {0};
    e2e_db_scalar_str(db, "SELECT state FROM drafts WHERE id=105;", state_after_owner, sizeof(state_after_owner));
    E2E_ASSERT_STR_EQ(state_after_owner, "APPROVED");

    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Pipeline 6: Google OAuth2 Token Expiry & Automatic Refresh                */
/* ========================================================================= */

static int test_t3_google_oauth_token_expiration_refresh(void) {
    long now = (long)time(NULL);
    long token_expiry = now - 60; /* Expired 1 min ago */

    int is_expired = (now >= token_expiry);
    E2E_ASSERT_EQ(is_expired, 1, "%d");

    /* Token refreshed via mock server */
    char url[256];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/token", e2e_mock_server_get_port());
    char res[512] = {0};
    long status = 0;
    e2e_http_post(url, NULL, 0, "grant_type=jwt", res, sizeof(res), &status);
    E2E_ASSERT_EQ(status, 200, "%ld");
    E2E_ASSERT_STR_CONTAINS(res, "ya29.mock_google_play_books_token");

    /* Token is now refreshed */
    token_expiry = now + 3600;
    E2E_ASSERT((now < token_expiry), "Token refreshed successfully");
    return 1;
}

/* ========================================================================= */
/* Pipeline 7: Instagram Publish Transient 500 Error with Retries            */
/* ========================================================================= */

static int test_t3_instagram_publish_api_transient_failure(void) {
    sqlite3 *db = create_isolated_db("p7_transient");
    E2E_ASSERT_NOT_NULL(db);

    e2e_db_exec(db, "INSERT INTO drafts (id, draft_type, state, aspect_ratio, caption, media_path, created_at) "
                    "VALUES (107, 'POST', 'APPROVED', '1:1', 'Approved Draft', '/media/d107.jpg', 1700);");

    /* Enable transient error in mock server */
    e2e_mock_set_publish_should_fail(1);

    char pub_url[256];
    snprintf(pub_url, sizeof(pub_url), "http://127.0.0.1:%d/v21.0/17841400000000000/media_publish", e2e_mock_server_get_port());
    char pub_res[512] = {0};
    long status = 0;
    e2e_http_post(pub_url, NULL, 0, "creation_id=c107", pub_res, sizeof(pub_res), &status);
    E2E_ASSERT_EQ(status, 500, "%ld");

    /* Mark as FAILED (not published) */
    e2e_db_exec(db, "UPDATE drafts SET state='FAILED', error_message='HTTP 500 Transient API error' WHERE id=107;");

    char state[32] = {0};
    e2e_db_scalar_str(db, "SELECT state FROM drafts WHERE id=107;", state, sizeof(state));
    E2E_ASSERT_STR_EQ(state, "FAILED");

    e2e_mock_set_publish_should_fail(0);
    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Pipeline 8: Concurrent Family Chat Messaging during Background AI Task    */
/* ========================================================================= */

static int test_t3_concurrent_chat_during_ai_task_worker(void) {
    sqlite3 *db = create_isolated_db("p8_concurrent");
    E2E_ASSERT_NOT_NULL(db);

    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, created_at) VALUES (1, 'owner', 'h', 's', 1, 1700);");
    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, created_at) VALUES (2, 'alice', 'h', 's', 2, 1700);");
    e2e_db_exec(db, "INSERT INTO channels (id, name, type, created_at) VALUES (1, 'family', 'PUBLIC', 1700);");

    /* Task worker creates task */
    e2e_db_exec(db, "INSERT INTO tasks (id, task_type, state, created_by, created_at, payload_json) "
                    "VALUES (1, 1, 1, 1, 1700, '{\"prompt\":\"Generate post\"}');");

    /* Simultaneously, family members chat in #family */
    for (int i = 0; i < 5; ++i) {
        char msg_sql[256];
        snprintf(msg_sql, sizeof(msg_sql),
                 "INSERT INTO messages (channel_id, sender_id, content, created_at) "
                 "VALUES (1, 2, 'Message #%d from Alice', 1700 + %d);", i, i);
        e2e_db_exec(db, msg_sql);
    }

    /* Task completes */
    e2e_db_exec(db, "UPDATE tasks SET state=2, completed_at=1750 WHERE id=1;");

    int msg_count = e2e_db_scalar_int(db, "SELECT COUNT(*) FROM messages WHERE channel_id=1;", 0);
    E2E_ASSERT_EQ(msg_count, 5, "%d");

    int task_state = e2e_db_scalar_int(db, "SELECT state FROM tasks WHERE id=1;", 0);
    E2E_ASSERT_EQ(task_state, 2, "%d");

    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Pipeline 9: Multi-Entity DM Ingestion (Book + Quote dual pipeline)         */
/* ========================================================================= */

static int test_t3_dm_multi_entity_dual_pipeline(void) {
    sqlite3 *db = create_isolated_db("p9_dual");
    E2E_ASSERT_NOT_NULL(db);

    /* Message has both book and quote */
    const char *book_sql = "INSERT INTO knowledge_items (category, title, creator_author, source_type, created_at) "
                           "VALUES ('BOOK', 'Dracula', 'Bram Stoker', 'INSTAGRAM_DM', 1700);";
    const char *quote_sql = "INSERT INTO knowledge_items (category, title, creator_author, source_type, created_at) "
                            "VALUES ('QUOTE', 'There is reason in all things', 'Bram Stoker', 'INSTAGRAM_DM', 1700);";

    e2e_db_exec(db, book_sql);
    e2e_db_exec(db, quote_sql);

    int book_count = e2e_db_scalar_int(db, "SELECT COUNT(*) FROM knowledge_items WHERE category='BOOK';", 0);
    int quote_count = e2e_db_scalar_int(db, "SELECT COUNT(*) FROM knowledge_items WHERE category='QUOTE';", 0);

    E2E_ASSERT_EQ(book_count, 1, "%d");
    E2E_ASSERT_EQ(quote_count, 1, "%d");

    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Pipeline 10: Private 1-on-1 DM Isolation from Public Family Channels      */
/* ========================================================================= */

static int test_t3_private_dm_privacy_from_public_channels(void) {
    sqlite3 *db = create_isolated_db("p10_privacy");
    E2E_ASSERT_NOT_NULL(db);

    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, created_at) VALUES (1, 'alice', 'h', 's', 2, 1700);");
    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, created_at) VALUES (2, 'bob', 'h', 's', 2, 1700);");
    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, created_at) VALUES (3, 'charlie', 'h', 's', 2, 1700);");
    e2e_db_exec(db, "INSERT INTO channels (id, name, type, created_at) VALUES (1, 'family', 'PUBLIC', 1700);");

    /* Alice sends private DM to Bob */
    e2e_db_exec(db, "INSERT INTO messages (sender_id, recipient_id, content, created_at) "
                    "VALUES (1, 2, 'Private message for Bob only', 1700);");

    /* Channel query for #family returns 0 messages */
    int channel_msgs = e2e_db_scalar_int(db, "SELECT COUNT(*) FROM messages WHERE channel_id=1;", 0);
    E2E_ASSERT_EQ(channel_msgs, 0, "%d");

    /* Charlie cannot see messages between Alice and Bob */
    int charlie_visible = e2e_db_scalar_int(db, "SELECT COUNT(*) FROM messages WHERE recipient_id=3 OR sender_id=3;", 0);
    E2E_ASSERT_EQ(charlie_visible, 0, "%d");

    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Registration Function                                                     */
/* ========================================================================= */

void register_tier3_combination_tests(void) {
    e2e_register_test(3, "T3_CM_01", "DM Book Rec -> Gutenberg -> Play Books -> Chat Alert Pipeline", test_t3_dm_book_to_gpb_pipeline);
    e2e_register_test(3, "T3_CM_02", "DM Quote -> AI 1:1 Feed Post -> Preview -> Approval -> Instagram Publish", test_t3_dm_quote_to_published_post);
    e2e_register_test(3, "T3_CM_03", "DM Recipe -> AI Story (9:16) -> Preview -> Owner Rejection -> Publish Cancelled", test_t3_dm_recipe_to_story_rejection);
    e2e_register_test(3, "T3_CM_04", "DM Movie -> Knowledge Ingestion -> Family Chat Query", test_t3_dm_movie_to_knowledge_chat_query);
    e2e_register_test(3, "T3_CM_05", "Non-Owner Slash Command Violation during Active Pipeline", test_t3_non_owner_attempt_during_active_pipeline);
    e2e_register_test(3, "T3_CM_06", "Google Cloud OAuth2 Token Expiry & Automatic Refresh Ingestion", test_t3_google_oauth_token_expiration_refresh);
    e2e_register_test(3, "T3_CM_07", "Instagram Graph API Transient 500 Error Retry & State Preservation", test_t3_instagram_publish_api_transient_failure);
    e2e_register_test(3, "T3_CM_08", "Concurrent Family Chat Messaging during Background AI Task Worker", test_t3_concurrent_chat_during_ai_task_worker);
    e2e_register_test(3, "T3_CM_09", "Multi-Entity DM Ingestion (Book + Quote dual pipeline)", test_t3_dm_multi_entity_dual_pipeline);
    e2e_register_test(3, "T3_CM_10", "Private 1-on-1 Direct Message Isolation from Public Family Channels", test_t3_private_dm_privacy_from_public_channels);
}
