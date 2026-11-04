#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/*
 * Route: drive the fuzzed markdown straight through the core public parser
 * entry point md_parse() with our own callbacks, before rendering it with
 * md_html(). md_parse() reaches md_process_doc -> md_process_all_blocks ->
 * md_process_leaf_block -> md_process_normal_block_contents ->
 * md_analyze_inlines -> md_resolve_links -> md_is_inline_link_spec, and
 * md_process_inlines. It does so without the HTML renderer in between.
 *
 * Oracle: when md_parse() reports success, every entered block and span
 * must have been left again. That holds for any correct implementation.
 * A fix that only skips an enter (e.g. "if(title_mark->ch != 'D') break;")
 * while keeping the matching leave would break this relation.
 */

typedef struct {
    long block_depth;
    long span_depth;
    long min_block_depth;
    long min_span_depth;
    unsigned long text_bytes;
} Balance;

static int
cb_enter_block(MD_BLOCKTYPE type, void* detail, void* userdata)
{
    Balance* b = (Balance*) userdata;
    (void) type; (void) detail;
    b->block_depth++;
    return 0;
}

static int
cb_leave_block(MD_BLOCKTYPE type, void* detail, void* userdata)
{
    Balance* b = (Balance*) userdata;
    (void) type; (void) detail;
    b->block_depth--;
    if(b->block_depth < b->min_block_depth)
        b->min_block_depth = b->block_depth;
    return 0;
}

static int
cb_enter_span(MD_SPANTYPE type, void* detail, void* userdata)
{
    Balance* b = (Balance*) userdata;
    (void) type; (void) detail;
    b->span_depth++;
    return 0;
}

static int
cb_leave_span(MD_SPANTYPE type, void* detail, void* userdata)
{
    Balance* b = (Balance*) userdata;
    (void) type; (void) detail;
    b->span_depth--;
    if(b->span_depth < b->min_span_depth)
        b->min_span_depth = b->span_depth;
    return 0;
}

static int
cb_text(MD_TEXTTYPE type, const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    Balance* b = (Balance*) userdata;
    volatile MD_CHAR sink = 0;
    (void) type;
    /* Touch the bytes so ASan validates the reported text range. */
    if(size > 0) {
        sink ^= text[0];
        sink ^= text[size - 1];
    }
    (void) sink;
    b->text_bytes += size;
    return 0;
}

static void
cb_debug_log(const char* msg, void* userdata)
{
    (void) msg; (void) userdata;
}

static void
run_parse(const MD_CHAR* text, MD_SIZE size, unsigned flags)
{
    Balance bal;
    int ret;
    MD_PARSER parser = {
        0,
        flags,
        cb_enter_block,
        cb_leave_block,
        cb_enter_span,
        cb_leave_span,
        cb_text,
        cb_debug_log,
        NULL
    };

    memset(&bal, 0, sizeof(bal));
    ret = md_parse(text, size, &parser, &bal);

    if(ret == 0) {
        if(bal.block_depth != 0 || bal.min_block_depth < 0) {
            fprintf(stderr, "[oracle:block-balance] flags=0x%x depth=%ld min=%ld\n",
                    flags, bal.block_depth, bal.min_block_depth);
            abort();
        }
        if(bal.span_depth != 0 || bal.min_span_depth < 0) {
            fprintf(stderr, "[oracle:span-balance] flags=0x%x depth=%ld min=%ld\n",
                    flags, bal.span_depth, bal.min_span_depth);
            abort();
        }
    }
}

static void
process_output(const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    (void) text; (void) size; (void) userdata;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned int parser_flags;
    unsigned int renderer_flags;
    char* out;

    if(size < 8)
        return 0;

    memcpy(&parser_flags, data, 4);
    data += 4; size -= 4;
    memcpy(&renderer_flags, data, 4);
    data += 4; size -= 4;

    /* New route: core parser with custom callbacks, same bytes and flags. */
    run_parse((const MD_CHAR*) data, (MD_SIZE) size, parser_flags);

    /* Same bytes, GitHub dialect forced on (tables, permissive autolinks,
     * strikethrough, task lists) to reach the table and autolink paths. */
    run_parse((const MD_CHAR*) data, (MD_SIZE) size, parser_flags | MD_DIALECT_GITHUB);

    /* Anchor: the original rendering path with the original byte mapping. */
    out = malloc(size * 3 + 1);
    md_html((const MD_CHAR*) data, (MD_SIZE) size, process_output, out,
            parser_flags, renderer_flags);
    free(out);

    return 0;
}