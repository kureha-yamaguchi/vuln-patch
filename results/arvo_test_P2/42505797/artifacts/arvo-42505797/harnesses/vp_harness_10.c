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

/* Declarations for the touched region helpers (defined in sdp_helpr_funcs.c,
 * declared in the project's sdp parser headers that sdp.h pulls in). */
char *find_sdp_line_delimiter(char* p, char* plimit, str delimiter);
char *find_next_sdp_line_delimiter(char* p, char* plimit, str delimiter, char* defptr);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Carve: first byte -> delimiter length, rest split into delimiter + body.
     * This drives the exact bytes of the PoC into the touched function along a
     * route that constructs the delimiter independently of the parsed
     * Content-Type header (unlike the parse_sdp -> parse_mixed_content path). */
    if (size < 2)
        return 0;

    size_t dlen = (size_t)data[0];
    const uint8_t *rest = data + 1;
    size_t rest_len = size - 1;

    if (dlen > rest_len)
        dlen = rest_len;

    /* Copy delimiter into its own allocation so ASan can police its bounds. */
    char *dbuf = (char*)malloc(dlen ? dlen : 1);
    if (!dbuf)
        return 0;
    if (dlen)
        memcpy(dbuf, rest, dlen);

    str delimiter;
    delimiter.s = dbuf;
    delimiter.len = (int)dlen;

    /* Remainder is the multipart body; copy into its own allocation so that
     * any over-read past plimit lands in ASan redzone, mirroring the original
     * heap-buffer-overflow but reached via a direct, independent entry. */
    size_t blen = rest_len - dlen;
    char *bbuf = (char*)malloc(blen ? blen : 1);
    if (!bbuf) {
        free(dbuf);
        return 0;
    }
    if (blen)
        memcpy(bbuf, rest + dlen, blen);

    char *plimit = bbuf + blen;

    /* Primary direct call into the touched function. */
    char *d1 = find_sdp_line_delimiter(bbuf, plimit, delimiter);

    /* Oracle: any non-NULL return MUST point inside [bbuf, plimit).
     * A correct implementation never returns a pointer outside the body it
     * was given; a fix that merely suppressed the symptom but still walked
     * past the limit could return an out-of-range pointer. */
    if (d1 != NULL) {
        if (d1 < bbuf || d1 >= plimit) {
            fprintf(stderr,
                "[oracle:delim-oob] find_sdp_line_delimiter returned %p outside [%p,%p)\n",
                (void*)d1, (void*)bbuf, (void*)plimit);
            abort();
        }

        /* Exercise the sibling route-in on the same state. */
        char *d2 = find_next_sdp_line_delimiter(d1, plimit, delimiter, plimit);
        if (d2 != NULL && (d2 < bbuf || d2 > plimit)) {
            fprintf(stderr,
                "[oracle:next-delim-oob] find_next_sdp_line_delimiter returned %p outside [%p,%p]\n",
                (void*)d2, (void*)bbuf, (void*)plimit);
            abort();
        }
    }

    free(bbuf);
    free(dbuf);
    return 0;
}