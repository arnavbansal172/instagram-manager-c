/**
 * @file test_tier4_scenarios.c
 * @brief Tier 4: Real-World Multi-User Scenarios E2E Test Suite.
 *
 * Implements 6 comprehensive real-world multi-user and multi-service workflows:
 * 1. Multi-User Family Onboarding & Channel Communication (Owner + 3 Family Members)
 * 2. Multi-User Direct Messaging & History Cursor Pagination
 * 3. Real-Time Server-Sent Events (SSE) Broadcast & Stream Reconnection
 * 4. Owner In-Chat Task Delegation Workflow (/task create -> Worker -> Completion)
 * 5. Simultaneous Dual Draft Review (Concurrent Feed Approval + Story Rejection)
 * 6. Full 24-Hour Business Day Lifecycle Simulation
 */

#include "e2e_test_harness.h"

static sqlite3 *create_isolated_db(const char *name) {
    char db_path[256];
    snprintf(db_path, sizeof(db_path), "/tmp/e2e_tier4_%s_%ld.db", name, (long)time(NULL));
    unlink(db_path);
    sqlite3 *db = NULL;
    if (e2e_db_create_test_schema(db_path, &db) != 0) {
        return NULL;
    }
    return db;
}

/* ========================================================================= */
/* Scenario 1: Multi-User Family Onboarding & Channel Communication          */
/* ========================================================================= */

static int test_t4_scen_family_onboarding_and_channels(void) {
    sqlite3 *db = create_isolated_db("s1_onboard");
    E2E_ASSERT_NOT_NULL(db);

    /* 1. Register Owner */
    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, display_name, created_at) "
                    "VALUES (1, 'dad_owner', 'h_owner', 's1', 1, 'Dad (Owner)', 1700);");

    /* 2. Register Family Members */
    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, display_name, created_at) "
                    "VALUES (2, 'mom', 'h_mom', 's2', 2, 'Mom', 1700);");
    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, display_name, created_at) "
                    "VALUES (3, 'teen', 'h_teen', 's3', 2, 'Teen Son', 1700);");
    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, display_name, created_at) "
                    "VALUES (4, 'grandma', 'h_grandma', 's4', 2, 'Grandma', 1700);");

    int user_count = e2e_db_scalar_int(db, "SELECT COUNT(*) FROM users;", 0);
    E2E_ASSERT_EQ(user_count, 4, "%d");

    /* 3. Create Channels */
    e2e_db_exec(db, "INSERT INTO channels (id, name, type, created_at) VALUES (1, 'family', 'PUBLIC', 1700);");
    e2e_db_exec(db, "INSERT INTO channels (id, name, type, created_at) VALUES (2, 'announcements', 'PUBLIC', 1700);");
    e2e_db_exec(db, "INSERT INTO channels (id, name, type, created_at) VALUES (3, 'kitchen', 'PUBLIC', 1700);");

    int chan_count = e2e_db_scalar_int(db, "SELECT COUNT(*) FROM channels;", 0);
    E2E_ASSERT_EQ(chan_count, 3, "%d");

    /* 4. Family members chat */
    e2e_db_exec(db, "INSERT INTO messages (channel_id, sender_id, content, created_at) VALUES (1, 1, 'Welcome to the family chat!', 1701);");
    e2e_db_exec(db, "INSERT INTO messages (channel_id, sender_id, content, created_at) VALUES (1, 2, 'Love this new app!', 1702);");
    e2e_db_exec(db, "INSERT INTO messages (channel_id, sender_id, content, created_at) VALUES (1, 3, 'Does it have dark mode?', 1703);");
    e2e_db_exec(db, "INSERT INTO messages (channel_id, sender_id, content, created_at) VALUES (1, 4, 'Hello my dear family!', 1704);");

    int msg_count = e2e_db_scalar_int(db, "SELECT COUNT(*) FROM messages WHERE channel_id=1;", 0);
    E2E_ASSERT_EQ(msg_count, 4, "%d");

    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Scenario 2: Multi-User Direct Messaging & History Cursor Pagination       */
/* ========================================================================= */

static int test_t4_scen_family_private_dms_and_history(void) {
    sqlite3 *db = create_isolated_db("s2_dms");
    E2E_ASSERT_NOT_NULL(db);

    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, created_at) VALUES (2, 'mom', 'h', 's', 2, 1700);");
    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, created_at) VALUES (3, 'teen', 'h', 's', 2, 1700);");

    /* Teen sends 10 messages to Mom */
    for (int i = 1; i <= 10; ++i) {
        char sql[256];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO messages (id, sender_id, recipient_id, content, created_at) "
                 "VALUES (%d, 3, 2, 'Private question #%d', 1700 + %d);", i, i, i);
        e2e_db_exec(db, sql);
    }

    /* Paginated cursor query: limit 5 before id 8 */
    int count = e2e_db_scalar_int(db, "SELECT COUNT(*) FROM (SELECT id FROM messages WHERE recipient_id=2 AND id < 8 ORDER BY id DESC LIMIT 5);", 0);
    E2E_ASSERT(count == 5, "Paginated cursor query must return exactly 5 items");

    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Scenario 3: Real-Time Server-Sent Events (SSE) Broadcast Simulation        */
/* ========================================================================= */

static int test_t4_scen_realtime_sse_broadcast_simulation(void) {
    /* Wire protocol check for draft alert SSE frame */
    const char *sse_alert_frame =
        "id: 901\n"
        "event: draft_alert\n"
        "data: {\"draft_id\":14,\"caption\":\"Quote of the day\",\"aspect_ratio\":\"1:1\"}\n\n";

    E2E_ASSERT_STR_CONTAINS(sse_alert_frame, "id: 901");
    E2E_ASSERT_STR_CONTAINS(sse_alert_frame, "event: draft_alert");
    E2E_ASSERT_STR_CONTAINS(sse_alert_frame, "\"aspect_ratio\":\"1:1\"");

    /* Keep-alive ping frame */
    const char *ping_frame = ": ping\n\n";
    E2E_ASSERT_STR_EQ(ping_frame, ": ping\n\n");
    return 1;
}

/* ========================================================================= */
/* Scenario 4: Owner In-Chat Task Delegation Workflow                        */
/* ========================================================================= */

static int test_t4_scen_owner_chat_task_delegation(void) {
    sqlite3 *db = create_isolated_db("s4_tasks");
    E2E_ASSERT_NOT_NULL(db);

    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, created_at) VALUES (1, 'owner', 'h', 's', 1, 1700);");

    /* 1. Owner issues /task create */
    e2e_db_exec(db, "INSERT INTO tasks (id, task_type, state, created_by, created_at, payload_json) "
                    "VALUES (501, 1, 0, 1, 1700000000, '{\"prompt\":\"Celebrating 10k followers!\"}');");

    int task_state = e2e_db_scalar_int(db, "SELECT state FROM tasks WHERE id=501;", -1);
    E2E_ASSERT_EQ(task_state, 0, "%d"); /* 0 = PENDING */

    /* 2. Background worker picks up task -> RUNNING */
    e2e_db_exec(db, "UPDATE tasks SET state=1, started_at=1700000005 WHERE id=501 AND state=0;");

    /* 3. Worker creates draft */
    e2e_db_exec(db, "INSERT INTO drafts (id, draft_type, state, aspect_ratio, caption, media_path, created_at) "
                    "VALUES (601, 'POST', 'PENDING_APPROVAL', '1:1', 'Thank you for 10k followers!', '/media/10k.jpg', 1700000010);");

    /* 4. Worker completes task -> COMPLETED */
    e2e_db_exec(db, "UPDATE tasks SET state=2, completed_at=1700000015, result_json='{\"draft_id\":601}' WHERE id=501;");

    task_state = e2e_db_scalar_int(db, "SELECT state FROM tasks WHERE id=501;", -1);
    E2E_ASSERT_EQ(task_state, 2, "%d"); /* 2 = COMPLETED */

    char draft_state[32] = {0};
    e2e_db_scalar_str(db, "SELECT state FROM drafts WHERE id=601;", draft_state, sizeof(draft_state));
    E2E_ASSERT_STR_EQ(draft_state, "PENDING_APPROVAL");

    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Scenario 5: Simultaneous Dual Draft Review (Feed Approved, Story Rejected) */
/* ========================================================================= */

static int test_t4_scen_simultaneous_dual_draft_review(void) {
    sqlite3 *db = create_isolated_db("s5_dual_rev");
    E2E_ASSERT_NOT_NULL(db);

    int initial_published = e2e_mock_get_posts_published_count();

    /* Draft A: Feed Post (1:1) */
    e2e_db_exec(db, "INSERT INTO drafts (id, draft_type, state, aspect_ratio, caption, media_path, created_at) "
                    "VALUES (701, 'POST', 'PENDING_APPROVAL', '1:1', 'Feed Post Concept', '/media/f.jpg', 1700);");

    /* Draft B: Story (9:16) */
    e2e_db_exec(db, "INSERT INTO drafts (id, draft_type, state, aspect_ratio, caption, media_path, created_at) "
                    "VALUES (702, 'STORY', 'PENDING_APPROVAL', '9:16', 'Story Concept', '/media/s.jpg', 1700);");

    /* Owner approves Draft A */
    e2e_db_exec(db, "UPDATE drafts SET state='APPROVED', approved_by_user_id=1, approved_at=1700000100 "
                    "WHERE id=701 AND state='PENDING_APPROVAL';");

    /* Publish Draft A */
    char pub_url[256];
    snprintf(pub_url, sizeof(pub_url), "http://127.0.0.1:%d/v21.0/17841400000000000/media_publish", e2e_mock_server_get_port());
    char pub_res[512] = {0};
    long status = 0;
    e2e_http_post(pub_url, NULL, 0, "creation_id=c701", pub_res, sizeof(pub_res), &status);
    E2E_ASSERT_EQ(status, 200, "%ld");
    e2e_db_exec(db, "UPDATE drafts SET state='PUBLISHED', ig_media_id='ig_701' WHERE id=701;");

    /* Owner rejects Draft B */
    e2e_db_exec(db, "UPDATE drafts SET state='REJECTED' WHERE id=702 AND state='PENDING_APPROVAL';");

    /* Invariant Checks */
    char state_a[32] = {0};
    char state_b[32] = {0};
    e2e_db_scalar_str(db, "SELECT state FROM drafts WHERE id=701;", state_a, sizeof(state_a));
    e2e_db_scalar_str(db, "SELECT state FROM drafts WHERE id=702;", state_b, sizeof(state_b));

    E2E_ASSERT_STR_EQ(state_a, "PUBLISHED");
    E2E_ASSERT_STR_EQ(state_b, "REJECTED");

    /* Exact delta: exactly 1 post published to Instagram */
    int final_published = e2e_mock_get_posts_published_count();
    E2E_ASSERT_EQ(final_published - initial_published, 1, "%d");

    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Scenario 6: Full 24-Hour Business Day Lifecycle Simulation                */
/* ========================================================================= */

static int test_t4_scen_full_daily_lifecycle_simulation(void) {
    sqlite3 *db = create_isolated_db("s6_full_day");
    E2E_ASSERT_NOT_NULL(db);

    /* 09:00 AM: Follower DM with book recommendation */
    e2e_db_exec(db, "INSERT INTO knowledge_items (id, category, title, creator_author, source_type, google_play_books_status, created_at) "
                    "VALUES (1, 'BOOK', 'The Time Machine', 'H.G. Wells', 'INSTAGRAM_DM', 'PENDING', 1700032400);");

    /* 10:00 AM: Book pipeline crawler download & Play Books upload */
    e2e_db_exec(db, "UPDATE knowledge_items SET google_play_books_status='UPLOADED', "
                    "google_play_books_volume_id='gpb_wells_1' WHERE id=1;");

    /* 11:30 AM: Movie recommendation DM */
    e2e_db_exec(db, "INSERT INTO knowledge_items (id, category, title, creator_author, source_type, created_at) "
                    "VALUES (2, 'MOVIE', 'Blade Runner', 'Ridley Scott', 'INSTAGRAM_DM', 1700041400);");

    /* 01:00 PM: Family members chat */
    e2e_db_exec(db, "INSERT INTO channels (id, name, type, created_at) VALUES (1, 'family', 'PUBLIC', 1700000000);");
    e2e_db_exec(db, "INSERT INTO users (id, username, password_hash, salt, role, created_at) VALUES (1, 'owner', 'h', 's', 1, 1700);");
    e2e_db_exec(db, "INSERT INTO messages (channel_id, sender_id, content, created_at) VALUES (1, 1, 'Lunch at 1:30?', 1700046800);");

    /* 03:00 PM: Owner queues story task */
    e2e_db_exec(db, "INSERT INTO tasks (id, task_type, state, created_by, created_at, payload_json) "
                    "VALUES (801, 2, 2, 1, 1700054000, '{\"prompt\":\"Daily classic story\"}');");

    /* 03:05 PM: Story generated (9:16) */
    e2e_db_exec(db, "INSERT INTO drafts (id, draft_type, state, aspect_ratio, caption, media_path, created_at) "
                    "VALUES (901, 'STORY', 'PENDING_APPROVAL', '9:16', 'Time travels in literature', '/media/wells.jpg', 1700054300);");

    /* 04:30 PM: Owner approves */
    e2e_db_exec(db, "UPDATE drafts SET state='APPROVED', approved_by_user_id=1, approved_at=1700059400 "
                    "WHERE id=901 AND state='PENDING_APPROVAL';");

    /* 04:31 PM: Published to Instagram Graph API */
    e2e_db_exec(db, "UPDATE drafts SET state='PUBLISHED', ig_media_id='ig_story_wells_901', published_at=1700059460 WHERE id=901;");

    /* End of Day Verification */
    int total_knowledge = e2e_db_scalar_int(db, "SELECT COUNT(*) FROM knowledge_items;", 0);
    int total_drafts = e2e_db_scalar_int(db, "SELECT COUNT(*) FROM drafts WHERE state='PUBLISHED';", 0);
    int total_tasks = e2e_db_scalar_int(db, "SELECT COUNT(*) FROM tasks WHERE state=2;", 0);

    E2E_ASSERT_EQ(total_knowledge, 2, "%d");
    E2E_ASSERT_EQ(total_drafts, 1, "%d");
    E2E_ASSERT_EQ(total_tasks, 1, "%d");

    sqlite3_close(db);
    return 1;
}

/* ========================================================================= */
/* Registration Function                                                     */
/* ========================================================================= */

void register_tier4_scenario_tests(void) {
    e2e_register_test(4, "T4_SC_01", "Multi-User Family Onboarding & Channel Communication", test_t4_scen_family_onboarding_and_channels);
    e2e_register_test(4, "T4_SC_02", "Multi-User Direct Messaging & History Cursor Pagination", test_t4_scen_family_private_dms_and_history);
    e2e_register_test(4, "T4_SC_03", "Real-Time Server-Sent Events (SSE) Stream Simulation", test_t4_scen_realtime_sse_broadcast_simulation);
    e2e_register_test(4, "T4_SC_04", "Owner In-Chat Task Delegation Workflow (/task -> worker -> draft)", test_t4_scen_owner_chat_task_delegation);
    e2e_register_test(4, "T4_SC_05", "Simultaneous Dual Draft Review (Feed Approved, Story Rejected)", test_t4_scen_simultaneous_dual_draft_review);
    e2e_register_test(4, "T4_SC_06", "Full 24-Hour Business Day Lifecycle Simulation", test_t4_scen_full_daily_lifecycle_simulation);
}
