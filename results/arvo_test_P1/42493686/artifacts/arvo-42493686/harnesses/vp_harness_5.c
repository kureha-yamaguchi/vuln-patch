#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "md4c.h"

/* Accumulate a deterministic fingerprint of the parse via callbacks, so we can
 * exercise md_parse (the lower-level public entry point, NOT md_html) and run a
 * determinism metamorphic oracle around the crash region. */
typedef struct {
    unsigned long text_bytes;
    unsigned long enter_blocks;
    unsigned long leave_blocks;
    unsigned long enter_spans;
    unsigned long leave_spans;
} accum_t;

static int cb_enter_block(MD_BLOCKTYPE type, void* detail, void* userdata) {
    accum_t* a = (accum_t*)userdata;
    a->enter_blocks++;
    a->text_bytes += (unsigned)type;
    return 0;
}
static int cb_leave_block(MD_BLOCKTYPE type, void* detail, void* userdata) {
    accum_t* a = (accum_t*)userdata;
    a->leave_blocks++;
    a->text_bytes += (unsigned)type;
    return 0;
}
static int cb_enter_span(MD_SPANTYPE type, void* detail, void* userdata) {
    accum_t* a = (accum_t*)userdata;
    a->enter_spans++;
    a->text_bytes += (unsigned)type;
    return 0;
}
static int cb_leave_span(MD_SPANTYPE type, void* detail, void* userdata) {
    accum_t* a = (accum_t*)userdata;
    a->leave_spans++;
    a->text_bytes += (unsigned)type;
    return 0;
}
static int cb_text(MD_TEXTTYPE type, const MD_CHAR* text, MD_SIZE size, void* userdata) {
    accum_t* a = (accum_t*)userdata;
    a->text_bytes += (unsigned long)size + (unsigned)type;
    return 0;
}
static void cb_debug_log(const char* msg, void* userdata) {
    (void)msg; (void)userdata;
}

static int run_parse(const MD_CHAR* text, MD_SIZE size, unsigned flags, accum_t* out) {
    MD_PARSER parser;
    memset(&parser, 0, sizeof(parser));
    parser.abi_version = 0;
    parser.flags = flags;
    parser.enter_block = cb_enter_block;
    parser.leave_block = cb_leave_block;
    parser.enter_span = cb_enter_span;
    parser.leave_span = cb_leave_span;
    parser.text = cb_text;
    parser.debug_log = cb_debug_log;
    parser.syntax = NULL;

    memset(out, 0, sizeof(*out));
    return md_parse(text, size, &parser, (void*)out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Preserve the reference harness's bytes-to-API mapping: first 4 bytes are
     * parser flags, next 4 are renderer flags (ignored here), remainder is the
     * markdown payload passed directly (no re-encoding, no length prefix). */
    if (size < 8) {
        return 0;
    }

    unsigned int parser_flags = *(const unsigned int*)data;
    data += 4; size -= 4;
    /* renderer flags consumed to keep the PoC byte layout intact */
    data += 4; size -= 4;

    /* Force table + link-centric parsing on so link specs get analyzed through
     * the table cell path (md_process_table_row/md_process_table_cell ->
     * md_analyze_inlines -> md_resolve_links -> md_is_inline_link_spec), a
     * distinct route into the crash region than the plain paragraph path. */
    unsigned int flags_a = parser_flags | MD_FLAG_TABLES | MD_FLAG_WIKILINKS;

    /* md_parse does not require a NUL-terminated buffer (it takes an explicit
     * size), so we pass (data, size) verbatim just like the reference harness
     * passes it to md_html. */
    accum_t acc_a;
    int ret_a = run_parse((const MD_CHAR*)data, (MD_SIZE)size, flags_a, &acc_a);

    /* Metamorphic / determinism oracle: md_parse is a pure function of its
     * inputs. Parsing the identical bytes through the identical parser config
     * must yield the identical return status and identical callback stream.
     * Any divergence means state leaked across invocations in the region under
     * analysis (the mark chains / block byte buffer reset in md_parse and
     * md_analyze_inlines) — a bug no sanitizer flags. */
    accum_t acc_b;
    int ret_b = run_parse((const MD_CHAR*)data, (MD_SIZE)size, flags_a, &acc_b);

    if (ret_a != ret_b) {
        fprintf(stderr, "[oracle:md_parse-determinism] return status diverged: %d vs %d\n",
                ret_a, ret_b);
        abort();
    }
    if (acc_a.text_bytes   != acc_b.text_bytes   ||
        acc_a.enter_blocks != acc_b.enter_blocks ||
        acc_a.leave_blocks != acc_b.leave_blocks ||
        acc_a.enter_spans  != acc_b.enter_spans  ||
        acc_a.leave_spans  != acc_b.leave_spans) {
        fprintf(stderr,
            "[oracle:md_parse-determinism] callback stream diverged "
            "(text %lu/%lu eb %lu/%lu lb %lu/%lu es %lu/%lu ls %lu/%lu)\n",
            acc_a.text_bytes, acc_b.text_bytes,
            acc_a.enter_blocks, acc_b.enter_blocks,
            acc_a.leave_blocks, acc_b.leave_blocks,
            acc_a.enter_spans, acc_b.enter_spans,
            acc_a.leave_spans, acc_b.leave_spans);
        abort();
    }

    return 0;
}