#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

#include <stdlib.h>
#include <unistd.h>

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

static char tmp_path[64];
static int tmp_fd = -1;

static void init_tmp(void)
{
    static bool done = false;
    if (done)
        return;
    done = true;
    snprintf(tmp_path, sizeof(tmp_path), "/tmp/lwan_tpl_fuzz_XXXXXX");
    tmp_fd = mkstemp(tmp_path);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];
    struct lwan_tpl *tpl;

    init_tmp();

    if (size > sizeof(copy))
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    size_t len = strlen(copy);

    /* New route: the file-based compile entry point, same template text. */
    if (tmp_fd >= 0 && len > 0) {
        if (ftruncate(tmp_fd, 0) == 0) {
            ssize_t w = pwrite(tmp_fd, copy, len, 0);
            if (w == (ssize_t)len) {
                struct lwan_tpl *ftpl =
                    lwan_tpl_compile_file(tmp_path, file_list_desc);
                if (ftpl)
                    lwan_tpl_free(ftpl);
            }
        }
    }

    /* Non-const template mode: text chunks are copied/freed differently. */
    struct lwan_tpl *tpl_nonconst =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     (enum lwan_tpl_flag)0);
    bool ok_nonconst = tpl_nonconst != NULL;
    if (tpl_nonconst)
        lwan_tpl_free(tpl_nonconst);

    /* Public convenience entry point. */
    struct lwan_tpl *tpl_pub = lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_pub = tpl_pub != NULL;
    if (tpl_pub)
        lwan_tpl_free(tpl_pub);

    /* Anchored call, same mapping as the reference harness. */
    tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                       LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_const = tpl != NULL;
    if (tpl)
        lwan_tpl_free(tpl);

    /* Oracle: the const flag only changes ownership of text, never whether
     * a template is syntactically/semantically accepted. */
    if (ok_const != ok_nonconst) {
        fprintf(stderr,
                "[oracle:tpl-flag-acceptance] const=%d nonconst=%d disagree\n",
                (int)ok_const, (int)ok_nonconst);
        abort();
    }
    if (ok_nonconst != ok_pub) {
        fprintf(stderr,
                "[oracle:tpl-entry-acceptance] full(0)=%d compile_string=%d "
                "disagree\n",
                (int)ok_nonconst, (int)ok_pub);
        abort();
    }

    return 0;
}