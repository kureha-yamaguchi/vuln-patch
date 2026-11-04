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

/*
 * Sequence generator that yields a small, bounded number of items.
 * We can't rely on coro storage helpers here (not in the public header this
 * harness is built against), so we use a file-scope counter. libFuzzer runs
 * single-threaded, and each apply call is self-contained, so resetting the
 * counter at the start of the apply covers re-entrant use safely enough for
 * the purposes of driving 0-2 iterations.
 */
static int g_seq_remaining = 0;

extern "C" int directory_list_generator(struct coro *, void *)
{
    if (g_seq_remaining <= 0)
        return 0;
    g_seq_remaining--;
    return 1;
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /*
     * Carve one control byte off the front: how many sequence items the
     * generator should yield (0-2). Give the fuzzer the full range; the clamp
     * to 0-2 only keeps per-input work small, it does not steer away from the
     * interesting values.
     */
    unsigned seq_count = 0;
    const uint8_t *tpl_bytes = data;
    size_t tpl_size = size;

    if (size >= 1) {
        seq_count = (unsigned)(data[0] % 3u);
        tpl_bytes = data + 1;
        tpl_size = size - 1;
    }

    static char copy[32768];
    if (tpl_size > sizeof(copy) - 1)
        tpl_size = sizeof(copy) - 1;
    memcpy(copy, tpl_bytes, tpl_size);
    copy[tpl_size] = '\0';

    /*
     * ANCHOR: same bytes-to-API mapping as the reference harness. This is the
     * call that reproduces the known heap-buffer-overflow in
     * post_process_template when the template ends right at a closing tag.
     */
    struct lwan_tpl *tpl =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (!tpl)
        return 0;

    /*
     * EXPLORE (H3): drive the compiled (possibly sentinel-less) chunk array
     * through the EXECUTION stage via lwan_tpl_apply_with_buffer. If compile
     * succeeds on an unterminated chunk array for a shape that
     * post_process_template did not over-scan, the interpreter dispatches
     * chunk actions until ACTION_LAST and can run past the end of the array.
     */
    struct lwan_strbuf buf;
    if (lwan_strbuf_init(&buf)) {
        struct file_list vars;
        memset(&vars, 0, sizeof(vars));
        vars.full_path = "/tmp";
        vars.rel_path = "rel";
        vars.readme = "readme";
        vars.file_list.generator = directory_list_generator;
        vars.file_list.icon = "icon";
        vars.file_list.icon_alt = "alt";
        vars.file_list.name = "name";
        vars.file_list.type = "type";
        vars.file_list.size = 0;
        vars.file_list.unit = "unit";
        vars.file_list.zebra_class = "zebra";

        g_seq_remaining = (int)seq_count;
        lwan_tpl_apply_with_buffer(tpl, &buf, &vars);

        lwan_strbuf_free(&buf);
    }

    lwan_tpl_free(tpl);
    return 1;
}