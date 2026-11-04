#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/*
 * Distinct route into post_process_template / parser_shutdown / parse_string:
 *
 *  - A DIFFERENT descriptor shape than the reference harness. The reference
 *    harness registers a TPL_VAR_SEQUENCE (directory_list) producing
 *    ACTION_START_ITER / ACTION_END_ITER chunks. This harness deliberately
 *    omits any sequence and instead exposes only scalar string / int vars.
 *    That forces post_process_template through its ACTION_VARIABLE and
 *    ACTION_IF_VARIABLE_NOT_EMPTY branches with a different chunk layout,
 *    i.e. the "var not empty" matching loop (prev_chunk->data comparison,
 *    the chunk++ scan that READ-overflows past ACTION_LAST) is exercised
 *    with descriptors the accepted harness never used.
 *
 *  - It then drives the compiled template through lwan_tpl_apply, exercising
 *    the chunk array at *apply* time (a path distinct from parse time), and
 *    applies an idempotence metamorphic oracle: applying the same template to
 *    the same data twice must yield identical output for any correct
 *    implementation.
 *
 * The PoC byte-to-API mapping is preserved exactly: bytes are copied verbatim
 * into a NUL-terminated buffer and handed to lwan_tpl_compile_string_full with
 * LWAN_TPL_FLAG_CONST_TEMPLATE, same as the reference harness.
 */

struct scalar_vars {
    const char *full_path;
    const char *rel_path;
    const char *readme;
    const char *name;
    int size;
};

#undef TPL_STRUCT
#define TPL_STRUCT struct scalar_vars
static const struct lwan_var_descriptor scalar_desc[] = {
    TPL_VAR_STR_ESCAPE(full_path),
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_STR(readme),
    TPL_VAR_STR(name),
    TPL_VAR_INT(size),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];

    if (size > sizeof(copy))
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Primary route: compile the fuzzed template against a scalar-only
     * descriptor set (no sequence). This reaches parse_string ->
     * parser_shutdown -> post_process_template along a layout the accepted
     * harness never produced. */
    struct lwan_tpl *tpl =
        lwan_tpl_compile_string_full(copy, scalar_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (!tpl)
        return 0;

    /* Apply-time route + idempotence oracle. */
    struct scalar_vars vars;
    memset(&vars, 0, sizeof(vars));
    vars.full_path = "/a/b/c";
    vars.rel_path  = "b/c";
    vars.readme    = "readme contents";
    vars.name      = "file.txt";
    vars.size      = 1234;

    struct lwan_strbuf *out1 = lwan_tpl_apply(tpl, &vars);
    struct lwan_strbuf *out2 = lwan_tpl_apply(tpl, &vars);

    if (out1 && out2) {
        const char *s1 = lwan_strbuf_get_buffer(out1);
        const char *s2 = lwan_strbuf_get_buffer(out2);
        size_t l1 = lwan_strbuf_get_length(out1);
        size_t l2 = lwan_strbuf_get_length(out2);

        if (l1 != l2 || (l1 && memcmp(s1, s2, l1) != 0)) {
            fprintf(stderr,
                    "[oracle:apply-idempotence] identical template+data "
                    "produced differing output (len %zu vs %zu)\n",
                    l1, l2);
            std::abort();
        }
    }

    if (out1)
        lwan_strbuf_free(out1);
    if (out2)
        lwan_strbuf_free(out2);

    lwan_tpl_free(tpl);
    return 1;
}