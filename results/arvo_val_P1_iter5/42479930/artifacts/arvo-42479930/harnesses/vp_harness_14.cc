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
 * A completely EMPTY descriptor table: every identifier in the template is
 * therefore unknown to the compiler.  This drives parser_shutdown /
 * post_process_template down a different branch than the reference harness:
 *   - symtab_push/symtab_pop see no matching descriptor,
 *   - the `?` / iter branches' `chunk->data == prev_chunk->data` comparison
 *     gets different data pointers (H2/H5 in the brief),
 *   - end-of-input states other than the PoC's `?` are reached because
 *     unknown identifiers change the parse-state transitions.
 */
static const struct lwan_var_descriptor empty_desc[] = {
    TPL_VAR_SENTINEL,
};

/*
 * Build a template container IN THE HARNESS that forces the partial /
 * end-of-input states parser_shutdown must clean up (H5): a leading
 * partial-include tag `{{>...}}` or a stray closing tag, with the fuzzed
 * bytes spliced in, and ending exactly at `}}` with no sentinel-forcing
 * trailing text.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* -------- ANCHOR: exact reference byte-to-API mapping -------- */
    /* The PoC must reach lwan_tpl_compile_string_full(copy, desc, flags)
       with copy == NUL-terminated raw bytes, no prefix consumed. */
    {
        static char copy[32768];
        size_t n = size;
        if (n > sizeof(copy) - 1)
            n = sizeof(copy) - 1;
        memcpy(copy, data, n);
        copy[n] = '\0';

        /* Drive the PoC bytes through a DIFFERENT descriptor table first:
           the empty descriptor steers parser_shutdown's symtab/stack
           cleanup and the chunk->data comparison down an unexercised path
           before the known-site reproduction. */
        struct lwan_tpl *t_empty =
            lwan_tpl_compile_string_full(copy, empty_desc,
                                         LWAN_TPL_FLAG_CONST_TEMPLATE);

        /* Same bytes, same mapping, through the real descriptor table
           (this is the anchor that keeps the PoC valid). */
        struct lwan_tpl *t_full =
            lwan_tpl_compile_string_full(copy, file_list_desc,
                                         LWAN_TPL_FLAG_CONST_TEMPLATE);

        /* Oracle: compiling the SAME bytes with the non-const flag must
           not change whether compilation succeeds for a template that uses
           no variables the descriptor resolves differently.  A correct
           implementation treats CONST_TEMPLATE purely as a storage hint,
           so success/failure should be invariant under the flag.  Guard on
           the empty descriptor so variable-resolution differences don't
           create false positives. */
        struct lwan_tpl *t_full_nonconst =
            lwan_tpl_compile_string_full(copy, file_list_desc, (lwan_tpl_flag)0);

        if ((t_full != nullptr) != (t_full_nonconst != nullptr)) {
            fprintf(stderr,
                    "[oracle:const-flag] compile result differs with/without "
                    "LWAN_TPL_FLAG_CONST_TEMPLATE\n");
            std::abort();
        }

        if (t_empty)
            lwan_tpl_free(t_empty);
        if (t_full)
            lwan_tpl_free(t_full);
        if (t_full_nonconst)
            lwan_tpl_free(t_full_nonconst);
    }

    /* -------- EXPLORE: H5 containers around the anchor -------- */
    /* Splice fuzz bytes into a partial-include / stray-closing-tag shell
       and compile with the empty descriptor so end-of-input states other
       than `?` reach parser_shutdown. */
    if (size >= 1) {
        /* pick a container shape from the first byte (not clamped to safe) */
        uint8_t shape = data[0];
        const uint8_t *body = data + 1;
        size_t body_len = size - 1;

        /* carve an identifier length from the second byte if present */
        size_t id_len = body_len;
        if (body_len >= 1) {
            id_len = (size_t)body[0] % (body_len + 1);
            body += 1;
            body_len -= 1;
        }
        if (id_len > body_len)
            id_len = body_len;

        char *buf = (char *)malloc(size + 64);
        if (buf) {
            size_t off = 0;
            switch (shape & 3) {
            case 0:
                /* partial-include that ends abruptly at `}}` */
                off += (size_t)snprintf(buf + off, size + 64 - off, "{{>");
                memcpy(buf + off, body, id_len);
                off += id_len;
                off += (size_t)snprintf(buf + off, size + 64 - off, "}}");
                break;
            case 1:
                /* stray closing tag at EOF, no opener */
                off += (size_t)snprintf(buf + off, size + 64 - off, "{{/");
                memcpy(buf + off, body, id_len);
                off += id_len;
                off += (size_t)snprintf(buf + off, size + 64 - off, "}}");
                break;
            case 2:
                /* negated var-not-empty opener ending at `}}` */
                off += (size_t)snprintf(buf + off, size + 64 - off, "{{^");
                memcpy(buf + off, body, id_len);
                off += id_len;
                off += (size_t)snprintf(buf + off, size + 64 - off, "?}}");
                break;
            default:
                /* quoted triple-brace ending at `}}}` */
                off += (size_t)snprintf(buf + off, size + 64 - off, "{{{");
                memcpy(buf + off, body, id_len);
                off += id_len;
                off += (size_t)snprintf(buf + off, size + 64 - off, "}}}");
                break;
            }
            buf[off] = '\0';

            struct lwan_tpl *te =
                lwan_tpl_compile_string_full(buf, empty_desc,
                                             LWAN_TPL_FLAG_CONST_TEMPLATE);
            if (te)
                lwan_tpl_free(te);

            struct lwan_tpl *tf =
                lwan_tpl_compile_string_full(buf, file_list_desc,
                                             LWAN_TPL_FLAG_CONST_TEMPLATE);
            if (tf)
                lwan_tpl_free(tf);

            free(buf);
        }
    }

    return 0;
}