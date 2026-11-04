#include <stdint.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "md4c-html.h"
#include "md4c.h"

/* Callbacks for a raw md_parse() driver (the public parser entry point that
 * no accepted harness uses -- they all go through md_html()).  Keeping them
 * trivial means the only work the parser does is the block/inline analysis we
 * want to exercise. */

static int enter_block_cb(MD_BLOCKTYPE type, void* detail, void* userdata) {
    (void)type; (void)detail; (void)userdata;
    return 0;
}
static int leave_block_cb(MD_BLOCKTYPE type, void* detail, void* userdata) {
    (void)type; (void)detail; (void)userdata;
    return 0;
}
static int enter_span_cb(MD_SPANTYPE type, void* detail, void* userdata) {
    (void)type; (void)detail; (void)userdata;
    return 0;
}
static int leave_span_cb(MD_SPANTYPE type, void* detail, void* userdata) {
    (void)type; (void)detail; (void)userdata;
    return 0;
}
static int text_cb(MD_TEXTTYPE type, const MD_CHAR* text, MD_SIZE size, void* userdata) {
    (void)type; (void)text; (void)size; (void)userdata;
    return 0;
}
static void debug_log_cb(const char* msg, void* userdata) {
    (void)msg; (void)userdata;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: first 4 bytes are
     * parser flags, next 4 bytes renderer flags, remainder is the markdown
     * payload passed verbatim (no re-encoding, no length prefix). */
    unsigned int parser_flags = *(const unsigned int*)data;
    data += 4; size -= 4;
    unsigned int renderer_flags = *(const unsigned int*)data;
    data += 4; size -= 4;
    (void)renderer_flags;

    /* NEW ROUTE: drive the SAME payload through the raw public md_parse()
     * entry point with a custom MD_PARSER, forcing the table-analysis path.
     *
     * Enabling MD_FLAG_TABLES makes md_process_table_block_contents ->
     * md_process_table_row -> md_process_table_cell -> md_analyze_inlines ->
     * md_resolve_links -> md_is_inline_link_spec reachable.  That is a
     * different caller chain into the same root-cause function than the
     * md_process_normal_block_contents path that the recorded PoC and every
     * accepted harness already walk.  WIKILINKS/PERMISSIVE flags widen the
     * link-resolution logic that sits right next to the faulting code. */
    unsigned int flags = parser_flags
        | MD_FLAG_TABLES
        | MD_FLAG_WIKILINKS
        | MD_FLAG_PERMISSIVEAUTOLINKS;

    MD_PARSER parser;
    memset(&parser, 0, sizeof(parser));
    parser.abi_version    = 0;
    parser.flags          = flags;
    parser.enter_block    = enter_block_cb;
    parser.leave_block    = leave_block_cb;
    parser.enter_span     = enter_span_cb;
    parser.leave_span     = leave_span_cb;
    parser.text           = text_cb;
    parser.debug_log      = debug_log_cb;
    parser.syntax         = NULL;

    /* Copy payload into an owned buffer so there is no reliance on data being
     * NUL-terminated or on it being writable; md_parse takes (text,size). */
    MD_SIZE psize = (MD_SIZE)size;
    char* buf = (char*)malloc(size > 0 ? size : 1);
    if (buf == NULL)
        return 0;
    if (size > 0)
        memcpy(buf, data, size);

    /* First pass: table-mode route into the region. */
    (void)md_parse(buf, psize, &parser, NULL);

    /* Second pass with tables disabled: re-entrant use of the same payload
     * through the normal-block route, so the fuzzer can explore divergence
     * between the two analysis paths from one mutated input. */
    parser.flags = parser_flags | MD_FLAG_WIKILINKS;
    (void)md_parse(buf, psize, &parser, NULL);

    free(buf);
    return 0;
}