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

static int directory_list_generator(struct coro *, void *)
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

/* A second, simpler descriptor set so the SAME input bytes drive a different
 * variable-resolution path through parser_identifier / emit_chunk. */
struct simple_doc {
    const char *rel_path;
    const char *full_path;
};

#undef TPL_STRUCT
#define TPL_STRUCT struct simple_doc
static const struct lwan_var_descriptor simple_desc[] = {
    TPL_VAR_STR(rel_path),
    TPL_VAR_STR_ESCAPE(full_path),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same bytes-to-API mapping as the reference harness: NUL-terminated copy,
     * no length prefix, no re-encoding — keeps the recorded PoC a valid seed. */
    if (size > 32767)
        size = 32767;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* ---- EXPLORE BEFORE THE ANCHOR ----
     * Route the SAME input through lwan_tpl_compile_string (the public wrapper,
     * an uncovered route-in) against an ALTERNATE descriptor set, so the stack
     * into post_process_template differs from the already-walked path and a
     * different chunk layout is produced by parser_identifier/emit_chunk. */
    struct lwan_tpl *tpl_alt =
        lwan_tpl_compile_string(copy, simple_desc);

    bool alt_ok = (tpl_alt != NULL);

    /* Metamorphic invariant: compiling the SAME string with the SAME descriptor
     * a second time must yield the SAME success/failure.  A correct compiler is
     * a pure function of (string, descriptor); if post_process_template's
     * chunk-walk corrupts shared/static descriptor state or depends on freed
     * memory, the two outcomes can diverge where no sanitizer would complain. */
    if (alt_ok) {
        struct lwan_tpl *tpl_alt2 = lwan_tpl_compile_string(copy, simple_desc);
        bool alt_ok2 = (tpl_alt2 != NULL);
        if (alt_ok2 != alt_ok) {
            fprintf(stderr,
                    "[oracle:compile_determinism] same (string,descriptor) "
                    "gave different success results: %d vs %d\n",
                    (int)alt_ok, (int)alt_ok2);
            std::abort();
        }
        if (tpl_alt2)
            lwan_tpl_free(tpl_alt2);
    }

    if (tpl_alt)
        lwan_tpl_free(tpl_alt);

    /* ---- ANCHOR ----
     * The original path: full_full compile with the rich descriptor and the
     * CONST_TEMPLATE flag.  On the vulnerable build the recorded PoC faults
     * here; on a fixed build this runs and we cross-check it against the alt
     * route above. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    bool main_ok = (tpl != NULL);

    /* Cross-descriptor invariant: the simple descriptor is a strict subset of
     * the names the rich descriptor knows (rel_path, full_path both exist in
     * both).  If the simple-descriptor compile SUCCEEDED, the rich-descriptor
     * compile of the identical syntax must not FAIL with an "unknown variable"
     * style rejection for a name present in both — a divergence here points at
     * descriptor-dependent chunk mishandling in the same post_process region.
     * We only assert the weak direction that avoids false positives: if the
     * richer descriptor (superset of names) rejects what the poorer one
     * accepted, something is inconsistent. */
    if (alt_ok && !main_ok) {
        fprintf(stderr,
                "[oracle:descriptor_superset] richer descriptor rejected a "
                "template that the subset descriptor accepted\n");
        std::abort();
    }

    if (tpl) {
        /* Recompile once more with the same flags; must agree. */
        struct lwan_tpl *tpl2 = lwan_tpl_compile_string_full(
            copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
        if ((tpl2 != NULL) != main_ok) {
            fprintf(stderr,
                    "[oracle:compile_determinism_full] non-deterministic "
                    "full compile result\n");
            std::abort();
        }
        if (tpl2)
            lwan_tpl_free(tpl2);
        lwan_tpl_free(tpl);
    }

    free(copy);
    return main_ok ? 1 : 0;
}