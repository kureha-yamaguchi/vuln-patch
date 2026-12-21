#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"
#include <string.h>

static int
block_callback(MD_BLOCKTYPE type, void *detail, void *userdata)
{
    (void)type;
    (void)detail;
    (void)userdata;
    return 0;
}

static int
span_callback(MD_SPANTYPE type, void *detail, void *userdata)
{
    (void)type;
    (void)detail;
    (void)userdata;
    return 0;
}

static int
text_callback(MD_TEXTTYPE type, const MD_CHAR *text, MD_SIZE size,
              void *userdata)
{
    (void)type;
    (void)text;
    (void)size;
    (void)userdata;
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned int parser_flags;
    MD_PARSER parser;

    if(size < 8)
        return 0;

    /* Preserve the reference target's four-byte parser flags and its
     * eight-byte header; pass the remaining bytes and exact length unchanged. */
    memcpy(&parser_flags, data, sizeof(parser_flags));

    parser = (MD_PARSER) {
        0,
        parser_flags,
        block_callback,
        block_callback,
        span_callback,
        span_callback,
        text_callback,
        NULL,
        NULL
    };

    (void)md_parse((const MD_CHAR *)(data + 8), (MD_SIZE)(size - 8),
                   &parser, NULL);
    return 0;
}