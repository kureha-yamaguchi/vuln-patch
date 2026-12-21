#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <string.h>

static void
process_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    (void)text;
    (void)size;
    (void)userdata;
}

struct fuzz_case {
    const uint8_t *original;
    size_t original_size;
    const MD_CHAR *bom_link;
    size_t bom_link_size;
    unsigned int parser_flags;
    unsigned int renderer_flags;
    int ran;
};

static void
run_cases(struct fuzz_case *f)
{
    if (f->ran)
        return;
    f->ran = 1;

    /* Exercise the BOM-rebased buffer before replaying the original input.
       Its destination is entirely fuzz-controlled; no ')' or sentinel is added. */
    md_html(f->bom_link, f->bom_link_size, process_output, NULL,
            f->parser_flags,
            f->renderer_flags | MD_HTML_FLAG_SKIP_UTF8_BOM);

    md_html((const MD_CHAR *)f->original, f->original_size,
            process_output, NULL, f->parser_flags, f->renderer_flags);
}

static void
reentrant_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    struct fuzz_case *f = (struct fuzz_case *)userdata;

    /* Enter the fuzzed parses from an inline-text output callback, while
       the outer md_html parse is still processing its inline content. */
    if (!f->ran && size == 1 && text[0] == 'x')
        run_cases(f);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const MD_CHAR warmup[] = { 0xef, 0xbb, 0xbf, 'x' };
    static const uint8_t prefix[] = {
        0xef, 0xbb, 0xbf, '[', 'a', ']', '('
    };
    struct fuzz_case f;
    MD_CHAR *bom_link;
    size_t destination_size;

    if (size < 8 || sizeof(MD_CHAR) != 1)
        return 0;

    destination_size = size - 8;
    if (destination_size > SIZE_MAX - sizeof(prefix))
        return 0;

    bom_link = (MD_CHAR *)malloc(sizeof(prefix) + destination_size);
    if (bom_link == NULL)
        return 0;

    memcpy(bom_link, prefix, sizeof(prefix));
    memcpy(bom_link + sizeof(prefix), data + 8, destination_size);

    memset(&f, 0, sizeof(f));
    memcpy(&f.parser_flags, data, sizeof(f.parser_flags));
    memcpy(&f.renderer_flags, data + 4, sizeof(f.renderer_flags));
    f.original = data + 8;
    f.original_size = destination_size;
    f.bom_link = bom_link;
    f.bom_link_size = sizeof(prefix) + destination_size;

    md_html(warmup, sizeof(warmup), reentrant_output, &f, 0,
            MD_HTML_FLAG_SKIP_UTF8_BOM);

    /* Retain the exact reference-harness call even if an implementation
       changes how it chunks output callbacks. */
    run_cases(&f);

    free(bom_link);
    return 0;
}