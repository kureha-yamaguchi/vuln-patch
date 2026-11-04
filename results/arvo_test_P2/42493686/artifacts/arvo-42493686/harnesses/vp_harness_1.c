#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stddef.h>
#include <string.h>

static void
process_output(const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    /* Touch the output so the renderer path is fully exercised. */
    size_t* acc = (size_t*) userdata;
    if (acc != NULL && text != NULL && size > 0)
        *acc += (size_t) (unsigned char) text[size - 1] + size;
}

/* Run md_html over an exactly-sized heap copy so any read past the end of
 * the document (the bug class the fix addressed) is caught by ASan. */
static void
run_exact(const uint8_t* buf, size_t len, unsigned pflags, unsigned rflags)
{
    char* copy = (char*) malloc(len > 0 ? len : 1);
    size_t acc = 0;
    if (copy == NULL)
        return;
    if (len > 0)
        memcpy(copy, buf, len);
    md_html(copy, (MD_SIZE) len, process_output, &acc, pflags, rflags);
    free(copy);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    unsigned int parser_flags;
    unsigned int renderer_flags;
    memcpy(&parser_flags, data, 4);
    data += 4; size -= 4;
    memcpy(&renderer_flags, data, 4);
    data += 4; size -= 4;

    /* 1) Anchor: identical mapping to the reference harness. */
    {
        size_t acc = 0;
        md_html((const MD_CHAR*) data, (MD_SIZE) size, process_output, &acc,
                parser_flags, renderer_flags);
    }

    /* 2) Same document, but with all trailing newlines stripped so that the
     *    last line ends exactly at ctx->size. This is the condition under
     *    which md_is_inline_link_spec / md_is_link_reference_definition /
     *    html-block end checks peek one past the buffer. */
    {
        size_t len = size;
        while (len > 0 && (data[len - 1] == '\n' || data[len - 1] == '\r'))
            len--;
        if (len != size)
            run_exact(data, len, parser_flags, renderer_flags);
    }

    /* 3) Same bytes with link-heavy extension flags forced on, steering into
     *    md_resolve_links (wiki-links) and the permissive autolink analyzers
     *    that the fix touched, without disturbing the byte mapping. */
    {
        unsigned extra = MD_FLAG_WIKILINKS | MD_FLAG_PERMISSIVEWWWAUTOLINKS |
                         MD_FLAG_UNDERLINE;
        if ((parser_flags | extra) != parser_flags)
            run_exact(data, size, parser_flags | extra, renderer_flags);
    }

    /* 4) Every prefix ending just after a '(' or ')' that follows ']' — puts
     *    the end of the buffer right inside an inline link spec. Bounded to
     *    keep execution fast. */
    {
        size_t i;
        int budget = 4;
        for (i = 1; i < size && budget > 0; i++) {
            if (data[i - 1] == ']' && data[i] == '(') {
                /* cut right after '(' and also after following whitespace/dest */
                run_exact(data, i + 1, parser_flags, renderer_flags);
                if (i + 2 <= size)
                    run_exact(data, i + 2, parser_flags, renderer_flags);
                budget--;
            }
        }
    }

    return 0;
}