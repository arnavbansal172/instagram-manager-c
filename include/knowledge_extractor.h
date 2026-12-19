/**
 * @file knowledge_extractor.h
 * @brief Structured Knowledge Classifier & Entity Extraction Subsystem.
 *
 * Implements Feature 17:
 * - Natural language entity extraction for BOOK, MOVIE, RECIPE, and QUOTE
 * - Strict category casing (UPPERCASE) matching SQLite CHECK constraints
 * - Transactional persistence to SQLite3 WAL database via db_knowledge_create()
 */

#ifndef KNOWLEDGE_EXTRACTOR_H
#define KNOWLEDGE_EXTRACTOR_H

#include <stdint.h>
#include <stdbool.h>
#include "db.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    KNOWLEDGE_CAT_NONE = 0,
    KNOWLEDGE_CAT_BOOK_TYPE,
    KNOWLEDGE_CAT_MOVIE_TYPE,
    KNOWLEDGE_CAT_RECIPE_TYPE,
    KNOWLEDGE_CAT_QUOTE_TYPE
} KnowledgeCategoryEnum;

typedef struct {
    KnowledgeCategoryEnum type;
    char category[32];          /* MUST be 'BOOK', 'MOVIE', 'RECIPE', or 'QUOTE' */
    char title[256];
    char creator_author[128];
    char body_text[2048];
    char source_type[64];       /* 'INSTAGRAM_DM' */
    char source_message_id[128];
    char recommender[128];
    int  book_public_domain;    /* 1 for BOOK candidates, 0 otherwise */
} ExtractedKnowledge;

/**
 * @brief Classify text into category and extract structured entity fields.
 *
 * @param raw_text Incoming message string.
 * @param sender_id Source IGSID / user identifier.
 * @param message_id Ingress mid identifier.
 * @param out_item Output extracted knowledge struct.
 * @return 0 if category classified and fields extracted, -1 if no entity recognized.
 */
int knowledge_extractor_classify(const char *raw_text,
                                 const char *sender_id,
                                 const char *message_id,
                                 ExtractedKnowledge *out_item);

/**
 * @brief Classify and persist knowledge item into SQLite WAL database.
 *
 * Enforces uppercase category strings matching database CHECK constraints.
 *
 * @param db Database handle.
 * @param raw_text Incoming message string.
 * @param sender_id Source sender IGSID.
 * @param message_id Ingress message ID.
 * @param out_item Output extracted struct (may be NULL).
 * @param out_db_id Output database rowid (may be NULL).
 * @return 0 on success, negative error code on classification or DB error.
 */
int knowledge_extractor_process_and_save(Database *db,
                                         const char *raw_text,
                                         const char *sender_id,
                                         const char *message_id,
                                         ExtractedKnowledge *out_item,
                                         int64_t *out_db_id);

#ifdef __cplusplus
}
#endif

#endif /* KNOWLEDGE_EXTRACTOR_H */
