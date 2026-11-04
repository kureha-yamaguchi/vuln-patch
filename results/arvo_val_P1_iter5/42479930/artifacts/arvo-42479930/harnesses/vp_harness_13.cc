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

/* A second, completely different struct + descriptor table. The ?-branch and
 * iter-branch root cause depends on chunk->data equality against THIS table and
 * on identifier names matching entries here. Driving the same bytes through a
 * table with different field names exercises H2/H5: closing tags whose
 * identifiers do not match any descriptor, so no match is ever found and
 * post_process_template relies entirely on the (missing) ACTION_LAST sentinel. */
struct alt_rec {
    const char *alpha;
    const char *beta;
    struct {
        coro_function_t generator;
        const char *inner;
        int count;
    } items;
};

extern "C" int alt_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct alt_rec
static const struct lwan_var_descriptor alt_desc[] = {
    TPL_VAR_STR(alpha),
    TPL_VAR_STR(beta),
    TPL_VAR_SEQUENCE(items,
                     alt_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.inner),
                         TPL_VAR_INT(items.count),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

/* An empty descriptor table: every identifier is unknown. With this table the
 * ?-branch comparison chunk->data == prev_chunk->data can still fire inside
 * post_process_template, but the variable-descriptor lookups differ, opening a
 * different internal path through parser_identifier / symtab. */
static const struct lwan_var_descriptor empty_desc[] = {
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
     * PoC still drives the anchored call the same way. */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /* ---- NEW ROUTE 1: lwan_tpl_compile_string (2-arg public entry) with the
     * ALTERNATE descriptor table. Different identifier/descriptor matching means
     * the ?-branch and iter-branch scans in post_process_template take a
     * different decision about chunk->data equality, so this reaches
     * parser_shutdown/post_process_template along a path the file_list_desc
     * harnesses do not. Driven BEFORE the anchored call so that on the fixed
     * build the whole exploration runs. */
    struct lwan_tpl *ta = lwan_tpl_compile_string(copy, alt_desc);

    /* ---- NEW ROUTE 2: empty descriptor table. Every variable name is unknown;
     * this exercises the symtab / descriptor-lookup path with no matches. */
    struct lwan_tpl *te = lwan_tpl_compile_string(copy, empty_desc);

    /* ---- Metamorphic oracle: compiling the same bytes with the alternate and
     * empty descriptor tables must agree on compile SUCCESS when the template
     * contains no '{{' variable/block openers at all (pure text). For pure text
     * neither descriptor table is consulted, so a correct implementation must
     * yield the same success/failure regardless of the table. A divergence
     * means descriptor handling corrupted a text-only parse -- a relation no
     * sanitizer checks. */
    bool has_opener = (strstr(copy, "{{") != NULL);
    if (!has_opener) {
        bool ok_a = (ta != NULL);
        bool ok_e = (te != NULL);
        if (ok_a != ok_e) {
            fprintf(stderr,
                    "[oracle:text-desc-invariance] pure-text template compiled "
                    "differently under different descriptor tables (alt=%d "
                    "empty=%d)\n",
                    (int)ok_a, (int)ok_e);
            std::abort();
        }
    }

    if (ta)
        lwan_tpl_free(ta);
    if (te)
        lwan_tpl_free(te);

    /* ---- ANCHOR: reproduce the recorded PoC's own call path, driving the same
     * bytes through lwan_tpl_compile_string_full with the file_list descriptor.
     * This keeps the PoC a valid seed, but it now runs AFTER two genuinely new
     * routes (compile_string with alt/empty descriptors) have already processed
     * the same bytes. The flags choice is fixed by the harness, not the data. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    return tpl ? 1 : 0;
}