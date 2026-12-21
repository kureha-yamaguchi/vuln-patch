#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    uint64_t hash;
} Observation;

static void record_byte(Observation *obs, uint8_t byte)
{
    obs->hash ^= byte;
    obs->hash *= UINT64_C(1099511628211);
}

static void record_number(Observation *obs, uint64_t value)
{
    unsigned i;
    for(i = 0; i < 8; i++) {
        record_byte(obs, (uint8_t)value);
        value >>= 8;
    }
}

static int enter_block(MD_BLOCKTYPE type, void *detail, void *userdata)
{
    Observation *obs = (Observation *)userdata;
    (void)detail;
    record_byte(obs, 'B');
    record_number(obs, (unsigned)type);
    return 0;
}

static int leave_block(MD_BLOCKTYPE type, void *detail, void *userdata)
{
    Observation *obs = (Observation *)userdata;
    (void)detail;
    record_byte(obs, 'b');
    record_number(obs, (unsigned)type);
    return 0;
}

static int enter_span(MD_SPANTYPE type, void *detail, void *userdata)
{
    Observation *obs = (Observation *)userdata;
    (void)detail;
    record_byte(obs, 'S');
    record_number(obs, (unsigned)type);
    return 0;
}

static int leave_span(MD_SPANTYPE type, void *detail, void *userdata)
{
    Observation *obs = (Observation *)userdata;
    (void)detail;
    record_byte(obs, 's');
    record_number(obs, (unsigned)type);
    return 0;
}

static int on_text(MD_TEXTTYPE type, const MD_CHAR *text, MD_SIZE size,
                   void *userdata)
{
    Observation *obs = (Observation *)userdata;
    MD_SIZE i;

    record_byte(obs, 'T');
    record_number(obs, (unsigned)type);
    record_number(obs, size);
    for(i = 0; i < size; i++)
        record_byte(obs, (uint8_t)text[i]);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned int parser_flags;
    const uint8_t *markdown;
    size_t markdown_size;
    MD_PARSER parser;
    Observation a = { UINT64_C(14695981039346656037) };
    Observation b = { UINT64_C(14695981039346656037) };
    Observation direct = { UINT64_C(14695981039346656037) };
    MD_CHAR *padded_a;
    MD_CHAR *padded_b;
    int result_a, result_b, result_direct;

    if(size < 8)
        return 0;

    /* Preserve the reference target's two four-byte fields and payload. */
    memcpy(&parser_flags, data, sizeof(parser_flags));
    markdown = data + 8;
    markdown_size = size - 8;

    parser.abi_version = 0;
    parser.flags = parser_flags;
    parser.enter_block = enter_block;
    parser.leave_block = leave_block;
    parser.enter_span = enter_span;
    parser.leave_span = leave_span;
    parser.text = on_text;
    parser.debug_log = NULL;
    parser.syntax = NULL;

    /*
     * Both documents have identical bytes and the same declared length.
     * Only the inaccessible byte immediately after EOF differs. A parser
     * respecting that length must produce identical callback sequences.
     */
    padded_a = (MD_CHAR *)malloc(markdown_size + 16);
    padded_b = (MD_CHAR *)malloc(markdown_size + 16);
    if(padded_a == NULL || padded_b == NULL) {
        free(padded_a);
        free(padded_b);
        return 0;
    }

    memcpy(padded_a, markdown, markdown_size);
    memcpy(padded_b, markdown, markdown_size);
    memset(padded_a + markdown_size, 'x', 16);
    memset(padded_b + markdown_size, 'x', 16);
    padded_b[markdown_size] = ')';

    result_a = md_parse(padded_a, (MD_SIZE)markdown_size, &parser, &a);
    result_b = md_parse(padded_b, (MD_SIZE)markdown_size, &parser, &b);

    if(result_a == 0 && result_b == 0 && a.hash != b.hash) {
        fprintf(stderr, "[oracle:md-parse-eof] callbacks depend on a byte after the supplied input\n");
        abort();
    }

    /* Anchored direct-parser route: original payload pointer and exact size. */
    result_direct = md_parse((const MD_CHAR *)markdown,
                             (MD_SIZE)markdown_size, &parser, &direct);

    if(result_a == 0 && result_direct == 0 && a.hash != direct.hash) {
        fprintf(stderr, "[oracle:md-parse-backing] identical input differs by backing buffer\n");
        abort();
    }

    free(padded_a);
    free(padded_b);
    return 0;
}