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

/* These helpers are declared in the sdp parser internal headers that
 * sdp.h pulls in for this project's build. */
char *find_sdp_line_delimiter(char* p, char* plimit, str delimiter);
char *find_next_sdp_line_delimiter(char* p, char* plimit, str delimiter, char* defptr);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    /* Carve: first byte = delimiter length, rest split into
     * delimiter bytes then the body that find_sdp_line_delimiter scans. */
    size_t dlen = data[0];
    const uint8_t *rest = data + 1;
    size_t restlen = size - 1;

    if (dlen > restlen)
        dlen = restlen;

    /* Copy the delimiter into its own non-NUL-terminated buffer so the
     * ASAN redzone right after it catches any over-read by strncmp. */
    char *dbuf = (char*)malloc(dlen ? dlen : 1);
    if (!dbuf)
        return 0;
    if (dlen)
        memcpy(dbuf, rest, dlen);

    /* Body is the remaining bytes, again in a tightly-sized buffer so a
     * read past plimit lands in the redzone. */
    size_t blen = restlen - dlen;
    char *bbuf = NULL;
    if (blen) {
        bbuf = (char*)malloc(blen);
        if (!bbuf) {
            free(dbuf);
            return 0;
        }
        memcpy(bbuf, rest + dlen, blen);
    }

    str delimiter;
    delimiter.s = dbuf;
    delimiter.len = (int)dlen;

    char *p = bbuf;
    char *plimit = bbuf + blen;

    /* Route 1: direct drive of find_sdp_line_delimiter - exercises the
     * exact boundary arithmetic the fix touched, but reached straight from
     * the public helper rather than through parse_sdp/parse_mixed_content. */
    char *d1p = find_sdp_line_delimiter(p, plimit, delimiter);

    /* Route 2 (NEW, uncovered): if the first helper found a delimiter,
     * push that pointer into find_next_sdp_line_delimiter, whose own
     * bounds handling the patch never touched. This is the sibling entry
     * into the same region. */
    if (d1p != NULL && d1p < plimit) {
        char *d2p = find_next_sdp_line_delimiter(d1p, plimit, delimiter, plimit);
        (void)d2p;
    }

    /* Also chain it on the raw start, independent of route 1, so the
     * fuzzer can explore find_next_sdp_line_delimiter's path even when
     * find_sdp_line_delimiter returns NULL. */
    if (blen) {
        char *d3p = find_next_sdp_line_delimiter(p, plimit, delimiter, plimit);
        (void)d3p;
    }

    free(dbuf);
    if (bbuf)
        free(bbuf);

    return 0;
}