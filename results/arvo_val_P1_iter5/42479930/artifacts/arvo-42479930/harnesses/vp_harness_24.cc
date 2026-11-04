#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <fcntl.h>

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
 * H1 harness: iteration-block variant, file-based entry point.
 *
 * Route divergence from the accepted set:
 *   - Reaches post_process_template through lwan_tpl_compile_FILE, which
 *     mmaps/reads a file and routes into lwan_tpl_compile_string_full ->
 *     parse_string -> parser_shutdown -> post_process_template. No accepted
 *     harness drives the file path in the H1 (iteration-block) dialect.
 *   - Constructs the ACTION_START_ITER branch scaffold ({{#file_list}}...{{/...}})
 *     so the START_ITER unbounded scan (a distinct loop from the PoC's
 *     ACTION_IF_VARIABLE_NOT_EMPTY scan) runs when the sentinel is missing.
 *
 * Oracle (not performed by any sanitizer):
 *   A correct compiler must agree on the two spellings of the SAME template
 *   that differ only in whether trailing text forces ACTION_LAST to be
 *   emitted. If the "bare" form (ending exactly at a closing }}) compiles
 *   while the "padded" form (identical template + harmless trailing text)
 *   fails to compile, that divergence exposes the missing-sentinel
 *   assumption directly: the opener/closer structure is identical, so a
 *   well-formed compiler must accept or reject both for the same reason.
 */

static char g_path[] = "/tmp/lwan_tpl_h1_XXXXXX";
static bool g_have_path = false;

static struct lwan_tpl *compile_from_file(const char *contents, size_t len)
{
    int fd;

    if (!g_have_path) {
        fd = mkstemp(g_path);
        if (fd < 0)
            return nullptr;
        g_have_path = true;
    } else {
        fd = open(g_path, O_WRONLY | O_TRUNC, 0600);
        if (fd < 0)
            return nullptr;
    }

    if (ftruncate(fd, 0) != 0) {
        /* best effort */
    }
    ssize_t off = 0;
    while ((size_t)off < len) {
        ssize_t w = write(fd, contents + off, len - (size_t)off);
        if (w <= 0)
            break;
        off += w;
    }
    close(fd);

    return lwan_tpl_compile_file(g_path, file_list_desc);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Carve a single control byte that selects the iteration identifier and
     * whether to wrap the raw fuzz bytes in the iteration-block scaffold.
     * Give the fuzzer the full range; do not clamp to "safe" values. */
    if (size == 0)
        return 0;

    uint8_t mode = data[0];
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    /* Cap body to keep per-input work small and fast. */
    if (body_len > 8192)
        body_len = 8192;

    /* Build the H1 iteration-block template in memory.
     * Fixed scaffold: the sequence var is "file_list" (TPL_VAR_SEQUENCE).
     * We splice the fuzz body between {{#file_list}} and {{/file_list}}.
     * Depending on `mode` we either (a) end exactly at the closing }}
     * (no trailing text -> sentinel likely absent, exercises the
     * unbounded START_ITER scan), or we use the raw fuzz bytes as a
     * free-form template so mutation can discover other iteration shapes. */

    static char tpl_bare[16384];
    static char tpl_padded[16384];

    size_t n = 0;
    auto emit = [&](char *buf, const char *s, size_t sl) {
        if (n + sl >= sizeof(tpl_bare))
            sl = sizeof(tpl_bare) - 1 - n;
        memcpy(buf + n, s, sl);
        n += sl;
    };

    if (mode & 0x01) {
        /* Free-form: feed raw fuzz bytes as the template, anchored by the
         * PoC-compatible bytes-to-API mapping. This lets the recorded PoC
         * (a `?` block) and iteration blocks both appear. */
        n = 0;
        emit(tpl_bare, (const char *)body, body_len);
        tpl_bare[n] = '\0';
    } else {
        /* Scaffolded iteration block: {{#file_list}}<body>{{/file_list}}
         * ending exactly at the closing }} so no trailing text is present.
         * This drives ACTION_START_ITER with a potentially missing
         * ACTION_LAST sentinel. */
        n = 0;
        emit(tpl_bare, "{{#file_list}}", 14);
        emit(tpl_bare, (const char *)body, body_len);
        emit(tpl_bare, "{{/file_list}}", 14);
        tpl_bare[n] = '\0';
    }

    size_t bare_len = n;

    /* Build the "padded" twin: identical template + a plain trailing text
     * byte. Trailing literal text forces the parser back to the text state,
     * which normally results in ACTION_LAST being emitted. A correct
     * compiler's accept/reject decision for the opener/closer structure must
     * not hinge on this trailing literal. */
    n = 0;
    {
        size_t copy = bare_len;
        if (copy >= sizeof(tpl_padded) - 2)
            copy = sizeof(tpl_padded) - 2;
        memcpy(tpl_padded, tpl_bare, copy);
        n = copy;
        tpl_padded[n++] = 'x';
        tpl_padded[n] = '\0';
    }
    size_t padded_len = n;

    /* First drive the NEW route (file-based compile) with the bare form.
     * On the fixed build this runs fully and the fuzzer explores from here;
     * on the vulnerable build the over-read in the START_ITER scan fires. */
    struct lwan_tpl *tpl_bare_c = compile_from_file(tpl_bare, bare_len);

    /* Then compile the padded twin via the file path as well. */
    struct lwan_tpl *tpl_padded_c = compile_from_file(tpl_padded, padded_len);

    /* Metamorphic oracle: the two templates share identical opener/closer
     * structure; they differ only by a trailing literal. If one compiles and
     * the other does not, the compiler's handling of the block structure is
     * sensitive to sentinel emission driven by trailing text -- exactly the
     * missing-ACTION_LAST assumption this root cause describes. Only report
     * when the bare form (no trailing text) is accepted but the padded form
     * is rejected, which is the direction that reveals a template accepted
     * despite an absent sentinel. */
    if (tpl_bare_c && !tpl_padded_c) {
        fprintf(stderr,
                "[oracle:sentinel-sensitivity] iteration-block template "
                "accepted without trailing text but rejected with it "
                "(bare_len=%zu padded_len=%zu)\n",
                bare_len, padded_len);
        if (tpl_bare_c)
            lwan_tpl_free(tpl_bare_c);
        if (tpl_padded_c)
            lwan_tpl_free(tpl_padded_c);
        std::abort();
    }

    if (tpl_bare_c)
        lwan_tpl_free(tpl_bare_c);
    if (tpl_padded_c)
        lwan_tpl_free(tpl_padded_c);

    return 0;
}