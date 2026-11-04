#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "md4c.h"

/* Event accounting so we can run a metamorphic (determinism) oracle:
 * md_parse builds a fresh MD_CTX each call, so parsing identical bytes
 * with identical flags twice must produce identical callback event counts.
 * A fix that merely papered over the overflow by leaving stale state
 * around could break this invariant. */
typedef struct {
    unsigned long enter_block;
    unsigned long leave_block;
    unsigned long enter_span;
    unsigned long leave_span;
    unsigned long text;
} ev_counts;

static int cb_enter_block(MD_BLOCKTYPE type, void* detail, void* userdata) {
    (void)type; (void)detail;
    ((ev_counts*)userdata)->enter_block++;
    return 0;
}
static int cb_leave_block(MD_BLOCKTYPE type, void* detail, void* userdata) {
    (void)type; (void)detail;
    ((ev_counts*)userdata)->leave_block++;
    return 0;
}
static int cb_enter_span(MD_SPANTYPE type, void* detail, void* userdata) {
    (void)type; (void)detail;
    ((ev_counts*)userdata)->enter_span++;
    return 0;
}
static int cb_leave_span(MD_SPANTYPE type, void* detail, void* userdata) {
    (void)type; (void)detail;
    ((ev_counts*)userdata)->leave_span++;
    return 0;
}
static int cb_text(MD_TEXTTYPE type, const MD_CHAR* text, MD_SIZE size, void* userdata) {
    (void)type; (void)text; (void)size;
    ((ev_counts*)userdata)->text++;
    return 0;
}

static int run_parse(const MD_CHAR* text, MD_SIZE size,
                     unsigned flags, ev_counts* out) {
    MD_PARSER parser;
    memset(&parser, 0, sizeof(parser));
    parser.abi_version = 0;
    parser.flags = flags;
    parser.enter_block = cb_enter_block;
    parser.leave_block = cb_leave_block;
    parser.enter_span = cb_enter_span;
    parser.leave_span = cb_leave_span;
    parser.text = cb_text;
    parser.debug_log = NULL;
    parser.syntax = NULL;

    memset(out, 0, sizeof(*out));
    return md_parse(text, size, &parser, out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0;
    }

    /* Keep the reference harness's bytes-to-API mapping so the recorded
     * PoC remains a valid seed: first 4 bytes -> parser flags, next 4 ->
     * (renderer flags, here repurposed), remainder -> markdown text. */
    unsigned int fuzz_parser_flags;
    memcpy(&fuzz_parser_flags, data, 4);
    data += 4; size -= 4;
    unsigned int fuzz_extra_flags;
    memcpy(&fuzz_extra_flags, data, 4);
    data += 4; size -= 4;
    (void)fuzz_extra_flags;

    /* Route differentiator: force the TABLE + WIKILINK paths ON, in
     * addition to whatever the fuzzer chose. This steers the same input
     * through md_process_table_row -> md_process_table_cell ->
     * md_analyze_inlines -> md_resolve_links -> md_is_inline_link_spec,
     * a call chain the html-only harness never walks, and through the
     * wiki-link branch of md_resolve_links. */
    unsigned int table_flags =
        (fuzz_parser_flags & 0xFFFF) |
        MD_FLAG_TABLES | MD_FLAG_WIKILINKS | MD_FLAG_PERMISSIVEAUTOLINKS;

    /* md_parse wants a (text, size) buffer; it does not require NUL
     * termination, but we copy into our own buffer anyway so the exact
     * PoC bytes drive it unmodified. */
    MD_CHAR* buf = (MD_CHAR*)malloc(size ? size : 1);
    if (buf == NULL)
        return 0;
    if (size)
        memcpy(buf, data, size);

    /* First parse: the differentiated table/wikilink route. */
    ev_counts c1;
    run_parse(buf, (MD_SIZE)size, table_flags, &c1);

    /* Second parse with identical inputs: must be deterministic. */
    ev_counts c2;
    run_parse(buf, (MD_SIZE)size, table_flags, &c2);

    if (memcmp(&c1, &c2, sizeof(ev_counts)) != 0) {
        fprintf(stderr,
            "[oracle:md_parse-determinism] identical input produced "
            "different event counts: "
            "eb(%lu,%lu) lb(%lu,%lu) es(%lu,%lu) ls(%lu,%lu) t(%lu,%lu)\n",
            c1.enter_block, c2.enter_block,
            c1.leave_block, c2.leave_block,
            c1.enter_span, c2.enter_span,
            c1.leave_span, c2.leave_span,
            c1.text, c2.text);
        abort();
    }

    /* Also drive the same bytes through the plain (non-table) normal-block
     * route with the fuzzer's own flags, so mutations explore both the
     * table and non-table entries into md_resolve_links. */
    ev_counts c3;
    run_parse(buf, (MD_SIZE)size, (fuzz_parser_flags & 0xFFFF), &c3);

    free(buf);
    return 0;
}