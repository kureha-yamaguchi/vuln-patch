#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

/* These helpers are declared in the sdp parser headers and are public
 * entry points into the exact region that crashed. */
char *find_sdp_line_delimiter(char* p, char* plimit, str delimiter);
char *find_next_sdp_line_delimiter(char* p, char* plimit, str delimiter, char* defptr);
int get_mixed_part_delimiter(str* body, str *mp_delimiter);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    /* Carve: first byte is the delimiter length (bounded by remaining data),
     * the delimiter bytes come next, and the rest is the "mixed body".
     * This lets the fuzzer independently vary delimiter.len vs. how close
     * the "--" + delimiter match sits to the buffer end -- the precise
     * relation that find_sdp_line_delimiter mishandles (it strncmp's
     * delimiter.len bytes past a "--" match without re-checking plimit). */
    size_t dlen = data[0];
    const uint8_t *p = data + 1;
    size_t avail = size - 1;

    if (dlen > avail)
        dlen = avail;

    /* Allocate the delimiter in its own buffer so that ASan can catch any
     * read past its declared length (the strncmp reads delimiter.len bytes). */
    char *delim_buf = (char*)malloc(dlen ? dlen : 1);
    if (!delim_buf)
        return 0;
    if (dlen)
        memcpy(delim_buf, p, dlen);

    str delimiter;
    delimiter.s = delim_buf;
    delimiter.len = (int)dlen;

    /* The remainder is the body. Put it in its own exact-sized buffer so the
     * buffer boundary (plimit) is a real heap boundary that ASan guards --
     * this is what makes the under-checked strncmp(cp1+2, ...) overflow
     * observable when "--<delim>" lands near the end. */
    size_t blen = avail - dlen;
    const uint8_t *bptr = p + dlen;

    char *body_buf = (char*)malloc(blen ? blen : 1);
    if (!body_buf) {
        free(delim_buf);
        return 0;
    }
    if (blen)
        memcpy(body_buf, bptr, blen);

    char *plimit = body_buf + blen;

    /* Route 1: direct call into find_sdp_line_delimiter -- the crash frame --
     * via a path no existing harness takes (not through parse_mixed_content). */
    char *d1 = find_sdp_line_delimiter(body_buf, plimit, delimiter);

    /* Route 2: if a delimiter line was found, walk to the next one using
     * find_next_sdp_line_delimiter (uncovered function, also reaches the
     * same under-checked strncmp internally). */
    if (d1 != NULL && d1 < plimit) {
        (void)find_next_sdp_line_delimiter(d1, plimit, delimiter, plimit);
    }

    free(body_buf);
    free(delim_buf);

    /* Route 3: exercise get_mixed_part_delimiter (uncovered) on a Content-Type
     * style value carved from the same bytes -- this is the function parse_sdp
     * uses to produce the delimiter that later feeds the crash frame, so
     * fuzzing it directly probes whether a malformed boundary= value yields a
     * delimiter whose length then over-reads downstream. */
    {
        char *ct = (char*)malloc(size);
        if (ct) {
            memcpy(ct, data, size);
            str ctbody;
            ctbody.s = ct;
            ctbody.len = (int)size;
            str mp_delim;
            memset(&mp_delim, 0, sizeof(mp_delim));
            if (get_mixed_part_delimiter(&ctbody, &mp_delim) > 0
                    && mp_delim.s != NULL && mp_delim.len >= 0) {
                /* Feed the extracted delimiter back into the crash frame on an
                 * independent body carved from the tail -- re-entrant use of
                 * the same region with a library-produced (not fuzz-raw)
                 * delimiter. */
                char *b2 = (char*)malloc(size ? size : 1);
                if (b2) {
                    memcpy(b2, data, size);
                    (void)find_sdp_line_delimiter(b2, b2 + size, mp_delim);
                    free(b2);
                }
            }
            free(ct);
        }
    }

    return 0;
}