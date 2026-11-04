#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

struct file_list {
    const char *full_path;
    const char *rel_path;
    const char *readme;
    struct {
        coro_function_t generator;

        const char *icon;
        const char *icon_alt;
        const char *name;
        const char *type;

        int size;
        const char *unit;

        const char *zebra_class;
    } file_list;
};

int directory_list_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct file_list
static const struct lwan_var_descriptor file_list_desc[] = {
    TPL_VAR_STR_ESCAPE(full_path),
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_STR_ESCAPE(readme),
    TPL_VAR_SEQUENCE(file_list,
                     directory_list_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(file_list.icon),
                         TPL_VAR_STR(file_list.icon_alt),
                         TPL_VAR_STR(file_list.name),
                         TPL_VAR_STR(file_list.type),
                         TPL_VAR_INT(file_list.size),
                         TPL_VAR_STR(file_list.unit),
                         TPL_VAR_STR(file_list.zebra_class),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

/*
 * H4: free_chunk_array — partial post-process failure path.
 *
 * Root cause: post_process_template walks the chunk array with an unbounded
 * chunk++ scan, assuming an ACTION_LAST sentinel and a matching end chunk for
 * every opener. When the array is unterminated, the forward scan reads past
 * the heap allocation. parser_shutdown then calls free_chunk_array on the same
 * malformed array when post_process_template returns false mid-way.
 *
 * This harness builds a container that steers the parser into a FIRST block
 * that post-processes successfully (a well-formed {{#file_list}}..{{/file_list}}
 * iteration or {{var?}}..{{/var}} conditional), followed by a SECOND, unmatched
 * opener (controlled by the fuzzed bytes) so that post_process_template
 * partially succeeds, then errors, and free_chunk_array runs over the
 * half-rewritten array.
 *
 * Route divergence from the reference harness:
 *   - splices fuzz bytes into a fixed scaffold that pre-primes a valid first
 *     block, so the fuzzer starts inside the "partial-success then fail" dialect;
 *   - also drives the SAME carved template through the public wrapper
 *     lwan_tpl_compile_string (default, non-CONST flags) — a project function no
 *     accepted harness calls — before the anchored full-flags compile, so on the
 *     fixed build the whole non-CONST path is exercised too.
 */

static void run_compile(const char *s)
{
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        s, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);
}

static void run_compile_default(const char *s)
{
    /* public wrapper with default (non-CONST) flags: different lexeme
     * ownership and chunk flags around the same unterminated array. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string(s, file_list_desc);
    if (tpl)
        lwan_tpl_free(tpl);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    /* First byte selects the valid "leading" block the scaffold prepends,
     * so post-processing reliably succeeds on at least one chunk before the
     * fuzzed tail can derail it. */
    const char *lead;
    switch (data[0] & 0x03) {
    case 0:
        lead = "{{#file_list}}{{/file_list}}";
        break;
    case 1:
        lead = "{{rel_path?}}{{/rel_path}}";
        break;
    case 2:
        lead = "{{full_path?}}{{/full_path}}";
        break;
    default:
        lead = "{{#file_list}}{{file_list.name}}{{/file_list}}";
        break;
    }

    const uint8_t *tail = data + 1;
    size_t tail_len = size - 1;

    size_t lead_len = strlen(lead);
    size_t total = lead_len + tail_len;

    char *buf = static_cast<char *>(malloc(total + 1));
    if (!buf)
        return 0;

    memcpy(buf, lead, lead_len);
    if (tail_len)
        memcpy(buf + lead_len, tail, tail_len);
    buf[total] = '\0';

    /* New route first: default-flag wrapper. */
    run_compile_default(buf);

    /* Anchored route: full flags (the dialect the recorded PoC was shaped for). */
    run_compile(buf);

    free(buf);
    return 0;
}