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

extern "C" int directory_list_generator(struct coro *, void *)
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
 * New route: initialise lwan's response subsystem once. lwan_response_init()
 * is a public entry point (route-in, not yet exercised) that itself drives
 * lwan_tpl_compile_string_full on lwan's built-in error templates, exercising
 * the same post_process_template region through a path no accepted harness
 * takes.
 */
static void init_once(void)
{
    static bool done = false;
    if (done)
        return;
    done = true;

    static struct lwan l;
    memset(&l, 0, sizeof(l));
    /* Drive the region through the response subsystem's own template
     * compilation.  This compiles lwan's built-in templates via
     * lwan_tpl_compile_string_full -> parse_string -> parser_shutdown ->
     * post_process_template. */
    lwan_response_init(&l);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    /* Carve: first byte selects the compile flag set, remainder is template. */
    if (size < 1)
        return 0;

    enum lwan_tpl_flag flags =
        (data[0] & 1) ? LWAN_TPL_FLAG_CONST_TEMPLATE
                      : (enum lwan_tpl_flag)0;

    const uint8_t *tpl_bytes = data + 1;
    size_t tpl_size = size - 1;

    char *copy = (char *)malloc(tpl_size + 1);
    if (!copy)
        return 0;
    memcpy(copy, tpl_bytes, tpl_size);
    copy[tpl_size] = '\0';

    struct lwan_tpl *tpl =
        lwan_tpl_compile_string_full(copy, file_list_desc, flags);

    if (!tpl) {
        free(copy);
        return 0;
    }

    /*
     * Metamorphic / consistency oracle on the execution stage (H3).
     *
     * Root cause: compile can report success for a template whose chunk
     * array lacks the ACTION_LAST sentinel.  The interpreter dispatches
     * chunk actions "until ACTION_LAST", so an apply over such an array
     * walks past the end.  A correct implementation guarantees: any tpl
     * that compiled successfully can be applied repeatedly and
     * deterministically -- apply is a pure function of (tpl, vars).
     *
     * We apply the same template to the same inputs twice and require the
     * two renderings to be byte-identical.  If they differ, the template
     * engine produced non-deterministic output from identical inputs,
     * which no correct implementation does and which no sanitizer flags.
     */
    struct file_list vars;
    memset(&vars, 0, sizeof(vars));
    vars.full_path = "fp";
    vars.rel_path = "rp";
    vars.readme = "rm";
    vars.file_list.generator = directory_list_generator;
    vars.file_list.icon = "ic";
    vars.file_list.icon_alt = "ia";
    vars.file_list.name = "nm";
    vars.file_list.type = "ty";
    vars.file_list.size = 1;
    vars.file_list.unit = "un";
    vars.file_list.zebra_class = "zc";

    struct lwan_strbuf buf1;
    struct lwan_strbuf buf2;

    if (lwan_strbuf_init(&buf1) && lwan_strbuf_init(&buf2)) {
        bool ok1 = lwan_tpl_apply_with_buffer(tpl, &buf1, &vars);
        bool ok2 = lwan_tpl_apply_with_buffer(tpl, &buf2, &vars);

        if (ok1 != ok2) {
            fprintf(stderr,
                    "[oracle:apply-determinism] apply success differs "
                    "between identical invocations (%d vs %d)\n",
                    (int)ok1, (int)ok2);
            std::abort();
        }

        if (ok1 && ok2) {
            size_t l1 = lwan_strbuf_get_length(&buf1);
            size_t l2 = lwan_strbuf_get_length(&buf2);
            const char *s1 = lwan_strbuf_get_buffer(&buf1);
            const char *s2 = lwan_strbuf_get_buffer(&buf2);
            if (l1 != l2 || (l1 && memcmp(s1, s2, l1) != 0)) {
                fprintf(stderr,
                        "[oracle:apply-determinism] identical inputs "
                        "produced different output (len %zu vs %zu)\n",
                        l1, l2);
                std::abort();
            }
        }
    }

    lwan_strbuf_free(&buf1);
    lwan_strbuf_free(&buf2);

    lwan_tpl_free(tpl);
    free(copy);
    return 0;
}