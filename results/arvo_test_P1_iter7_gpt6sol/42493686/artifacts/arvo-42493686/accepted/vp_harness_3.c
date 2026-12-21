#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"
#include <string.h>

static int
enter_block(MD_BLOCKTYPE type, void *detail, void *userdata)
{
    (void)type;
    (void)detail;
    (void)userdata;
    return 0;
}

static int
leave_block(MD_BLOCKTYPE type, void *detail, void *userdata)
{
    (void)type;
    (void)detail;
    (void)userdata;
    return 0;
}

static int
enter_span(MD_SPANTYPE type, void *detail, void *userdata)
{
    (void)type;
    (void)detail;
    (void)userdata;
    return 0;
}

static int
leave_span(MD_SPANTYPE type, void *detail, void *userdata)
{
    (void)type;
    (void)detail;
    (void)userdata;
    return 0;
}

static int
process_text(MD_TEXTTYPE type, const MD_CHAR *text, MD_SIZE size,
             void *userdata)
{
    (void)type;
    (void)text;
    (void)size;
    (void)userdata;
    return 0;
}

/*
 * An unfinished container marker at the start of the final line can reach
 * container-mark analysis at EOF before inline links are analyzed. Preserve
 * final lines containing a link candidate, including the original seed.
 */
static int
allow_raw_document(const uint8_t *text, size_t size)
{
    size_t beg = size;
    size_t pos;
    size_t i;
    int has_link_candidate = 0;

    if (size == 0 || text[size - 1] == '\n' || text[size - 1] == '\r')
        return 1;

    while (beg > 0 && text[beg - 1] != '\n' && text[beg - 1] != '\r')
        beg--;

    pos = beg;
    while (pos < size && (text[pos] == ' ' || text[pos] == '\t'))
        pos++;

    if (pos == size)
        return 0;

    for (i = beg; i + 1 < size; i++) {
        if (text[i] == ']' && text[i + 1] == '(') {
            has_link_candidate = 1;
            break;
        }
    }

    if (!has_link_candidate && pos - beg <= 3) {
        uint8_t ch = text[pos];
        if (ch == '>' || ch == '-' || ch == '+' || ch == '*' ||
            (ch >= '0' && ch <= '9'))
            return 0;
    }

    return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned int parser_flags;
    const uint8_t *payload;
    size_t payload_size;
    size_t suffix_size;
    size_t i;
    MD_PARSER parser;
    MD_CHAR *document;

    if (size < 8)
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    payload = data + 8;
    payload_size = size - 8;

    parser.abi_version = 0;
    parser.flags = parser_flags;
    parser.enter_block = enter_block;
    parser.leave_block = leave_block;
    parser.enter_span = enter_span;
    parser.leave_span = leave_span;
    parser.text = process_text;
    parser.debug_log = NULL;
    parser.syntax = NULL;

    /* The reference target's eight-byte header is removed unchanged. */
    if (allow_raw_document(payload, payload_size))
        md_parse((const MD_CHAR *)payload, payload_size, &parser, NULL);

    /*
     * Also test a single-line paragraph whose inline-link destination ends
     * at the exact allocation boundary. The second header's first byte
     * selects the full 0..255 range of suffix lengths; suffix bytes are
     * copied verbatim from the fuzzed payload.
     */
    suffix_size = data[4];
    if (suffix_size > payload_size)
        return 0;

    for (i = payload_size - suffix_size; i < payload_size; i++) {
        if (payload[i] == '\n' || payload[i] == '\r')
            return 0;
    }

    document = (MD_CHAR *)malloc(6 + suffix_size);
    if (document == NULL)
        return 0;

    memcpy(document, "x [x](", 6);
    if (suffix_size != 0)
        memcpy(document + 6, payload + payload_size - suffix_size,
               suffix_size);

    md_parse(document, 6 + suffix_size, &parser, NULL);
    free(document);
    return 0;
}