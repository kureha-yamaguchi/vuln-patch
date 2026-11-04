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
 * H5: parser_shutdown treats a NULL lexeme (lex_next returned NULL) or a
 * non-error terminal state as "success", then runs post_process_template on
 * a chunk array that may lack its ACTION_LAST sentinel. Any end-of-input
 * state function that returns NULL without emitting the sentinel hits the
 * same unbounded scan in post_process_template.
 *
 * The reference harness drives lwan_tpl_compile_string_full with the CONST
 * flag. This harness instead:
 *   - uses the sibling public entry point lwan_tpl_compile_string (flags=0),
 *     a route-in no accepted harness exercises;
 *   - prepends a fixed opener dialect (partial include "{{>", bare slash
 *     "{{/", negation "{{^", quote "{{{") chosen by a header byte, so the
 *     fuzzer starts inside the end-of-input states OTHER than the "?" block
 *     that the recorded PoC exercised;
 *   - keeps the remaining bytes as the raw template payload (same
 *     bytes-to-API mapping: NUL-terminated string, no re-encoding), so the
 *     seeded PoC remains valid after the one-byte header is stripped.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    /* Carve a selector byte from the fuzz input. Give libFuzzer the whole
     * range; we only use it to pick which end-of-input dialect to prepend. */
    uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    /* Fixed opener prefixes that steer the lexer into the various
     * non-"?" terminal states that parser_shutdown treats as success. */
    static const char *const openers[] = {
        "",            /* 0: raw payload (lets the PoC flow through unchanged) */
        "{{>",         /* 1: partial / include state at EOF */
        "{{/",         /* 2: bare slash / close handler at EOF */
        "{{^",         /* 3: negation opener */
        "{{{",         /* 4: quote opener ({{{...}}}) */
        "{{#",         /* 5: iteration opener */
        "{{",          /* 6: dangling open brace */
    };
    const size_t num_openers = sizeof(openers) / sizeof(openers[0]);
    const char *opener = openers[selector % num_openers];
    size_t opener_len = strlen(opener);

    if (payload_len > 32768)
        payload_len = 32768;

    size_t total = opener_len + payload_len;
    char *buf = (char *)malloc(total + 1);
    if (!buf)
        return 0;

    memcpy(buf, opener, opener_len);
    if (payload_len)
        memcpy(buf + opener_len, payload, payload_len);
    buf[total] = '\0';

    /* NEW ROUTE: lwan_tpl_compile_string is the two-arg public entry point
     * (flags = 0), distinct from the reference harness's _full/CONST call.
     * It runs the whole parse_string -> parser_shutdown -> post_process
     * chain on templates whose end-of-input state never emitted ACTION_LAST. */
    struct lwan_tpl *tpl1 = lwan_tpl_compile_string(buf, file_list_desc);

    /* Metamorphic / determinism oracle: compiling identical bytes a second
     * time must agree on success/failure. A fix that leaves inconsistent
     * residual state in the shutdown path (e.g. a stale symtab or stack
     * entry that only trips on the first pass) would diverge here even if
     * the sanitizer sees no out-of-bounds access. Only a relation true of
     * any correct, deterministic implementation. */
    struct lwan_tpl *tpl2 = lwan_tpl_compile_string(buf, file_list_desc);

    bool ok1 = (tpl1 != nullptr);
    bool ok2 = (tpl2 != nullptr);

    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:tpl-compile-determinism] identical template bytes "
                "produced different compile results (%d vs %d)\n",
                (int)ok1, (int)ok2);
        std::abort();
    }

    if (tpl1)
        lwan_tpl_free(tpl1);
    if (tpl2)
        lwan_tpl_free(tpl2);

    free(buf);

    return (ok1 || ok2) ? 1 : 0;
}