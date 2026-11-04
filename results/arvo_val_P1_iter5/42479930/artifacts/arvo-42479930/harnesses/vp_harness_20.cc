#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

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
 * H6: file-based compilation route.
 *
 * lwan_tpl_compile_file() is a distinct public entry point. It reads the file
 * contents and funnels them into the same lwan_tpl_compile_string_full /
 * parse_string / parser_shutdown / post_process_template chain that the
 * recorded PoC exercises. The root-cause assumption (chunks always end with
 * ACTION_LAST; every opener has a matching closer before that sentinel) is
 * unchanged on this path, so a template that ends right after a closing "}}"
 * with no trailing text drives post_process_template to over-scan here too.
 *
 * The fuzz bytes are written verbatim into the file (no re-encoding, no length
 * prefix), preserving the PoC's bytes-to-template mapping: the recorded PoC
 * "{{rel_path?}}{{/rel_path}}" written to a file produces exactly the same
 * template text the string path would see.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep per-input work bounded. */
    if (size > 32768)
        size = 32768;

    char path[] = "/tmp/lwan_tpl_fuzz_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0)
        return 0;

    /* Write the raw fuzz bytes as-is; the fuzzer owns the file contents. */
    size_t off = 0;
    bool write_ok = true;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) {
            write_ok = false;
            break;
        }
        off += (size_t)w;
    }

    close(fd);

    if (!write_ok) {
        unlink(path);
        return 0;
    }

    /*
     * Route into the region through the file-based public API. This reaches
     * parse_string -> parser_shutdown -> post_process_template along a path no
     * accepted harness has taken; on a FIXED build the whole harness runs and
     * the fuzzer explores file compilation from here, while on the vulnerable
     * build the same missing-sentinel over-read is reachable via this route.
     */
    struct lwan_tpl *tpl =
        lwan_tpl_compile_file(path, file_list_desc);

    if (tpl) {
        /*
         * If compilation succeeded on a possibly-unterminated chunk array,
         * drive the execution stage too so a chunk-walk that runs past the
         * array (interpreter following cd->chunk / ACTION_LAST) is exercised
         * on this route as well.
         */
        struct file_list vars = {};
        vars.full_path = "x";
        vars.rel_path = "y";
        vars.readme = "z";

        struct lwan_strbuf buf;
        if (lwan_strbuf_init(&buf)) {
            lwan_tpl_apply_with_buffer(tpl, &buf, &vars);
            lwan_strbuf_free(&buf);
        }

        lwan_tpl_free(tpl);
    }

    unlink(path);
    return tpl ? 1 : 0;
}