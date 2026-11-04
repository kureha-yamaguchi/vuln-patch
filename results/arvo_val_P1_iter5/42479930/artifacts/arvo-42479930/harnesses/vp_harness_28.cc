#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

struct doc {
    const char *title;
    const char *body;
    const char *rel_path;
    struct {
        coro_function_t generator;
        const char *name;
        int value;
    } items;
};

/* Trivial sequence generator: yields no items (returns 0 immediately).
   Does not touch coro_get_yield_value, which is not declared here. */
static int items_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct doc
static const struct lwan_var_descriptor doc_desc[] = {
    TPL_VAR_STR_ESCAPE(title),
    TPL_VAR_STR_ESCAPE(body),
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_SEQUENCE(items,
                     items_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.name),
                         TPL_VAR_INT(items.value),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 32767)
        return 0;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE: drive the fuzzed template through the simpler public
       entry point lwan_tpl_compile_string (not used as a primary route by
       any accepted harness). It forwards to lwan_tpl_compile_string_full
       with the default flag set -> parse_string -> parser_shutdown ->
       post_process_template. Because no CONST_TEMPLATE flag is passed, the
       chunk/data ownership path differs from the reference harness, so the
       post-process scan runs under a different flag regime. */
    struct lwan_tpl *tpl1 = lwan_tpl_compile_string(copy, doc_desc);

    /* Metamorphic oracle: compilation is a pure function of (string,
       descriptor). Compiling the identical NUL-terminated template a second
       time must yield the same success/failure outcome. A fix that leaves
       the chunk array in a nondeterministic (under-terminated) state could
       make the second compile disagree with the first. */
    struct lwan_tpl *tpl2 = lwan_tpl_compile_string(copy, doc_desc);

    bool ok1 = (tpl1 != nullptr);
    bool ok2 = (tpl2 != nullptr);
    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:compile-determinism] lwan_tpl_compile_string "
                "disagreed on identical input: first=%d second=%d\n",
                (int)ok1, (int)ok2);
        std::abort();
    }

    /* If compilation succeeded, exercise the execution stage (H3): apply the
       compiled template into a strbuf. If post_process_template let an
       under-terminated chunk array through, the interpreter walks past the
       end of the array here. This is a different innermost frame than the
       compile-time over-read. */
    if (tpl1) {
        struct doc instance;
        memset(&instance, 0, sizeof(instance));
        instance.title = "t";
        instance.body = "b";
        instance.rel_path = "r";
        instance.items.generator = items_generator;
        instance.items.name = "n";
        instance.items.value = 0;

        struct lwan_strbuf buf;
        if (lwan_strbuf_init(&buf)) {
            /* Apply twice: idempotence of a pure template render. The two
               renders of the same template over the same data must produce
               identical output. */
            bool a1 = lwan_tpl_apply_with_buffer(tpl1, &buf, &instance);
            size_t len1 = a1 ? lwan_strbuf_get_length(&buf) : 0;
            char *snapshot = nullptr;
            if (a1 && len1 < 65536) {
                snapshot = (char *)malloc(len1 + 1);
                if (snapshot) {
                    memcpy(snapshot, lwan_strbuf_get_buffer(&buf), len1);
                    snapshot[len1] = '\0';
                }
            }

            bool a2 = lwan_tpl_apply_with_buffer(tpl1, &buf, &instance);
            size_t len2 = a2 ? lwan_strbuf_get_length(&buf) : 0;

            if (a1 != a2) {
                fprintf(stderr,
                        "[oracle:apply-determinism] apply disagreed on "
                        "success: first=%d second=%d\n",
                        (int)a1, (int)a2);
                std::abort();
            }
            if (a1 && a2 && snapshot) {
                if (len1 != len2 ||
                    memcmp(snapshot, lwan_strbuf_get_buffer(&buf), len1) != 0) {
                    fprintf(stderr,
                            "[oracle:apply-determinism] apply produced "
                            "different output for identical render\n");
                    std::abort();
                }
            }
            free(snapshot);
            lwan_strbuf_free(&buf);
        }
    }

    if (tpl1)
        lwan_tpl_free(tpl1);
    if (tpl2)
        lwan_tpl_free(tpl2);

    free(copy);
    return 0;
}