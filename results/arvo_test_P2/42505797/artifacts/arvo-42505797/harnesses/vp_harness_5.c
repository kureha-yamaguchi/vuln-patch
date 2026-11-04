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

/* These helpers live in sdp_helpr_funcs.c and are declared via sdp.h /
 * its includes; we reach the touched region directly instead of only
 * going through parse_sdp -> parse_mixed_content. */
extern char *find_sdp_line_delimiter(char* p, char* plimit, str delimiter);
extern char *find_next_sdp_line_delimiter(char* p, char* plimit, str delimiter, char* defptr);
extern int get_mixed_part_delimiter(str* body, str *mp_delimiter);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

/*
 * NEW ROUTE:
 *   Instead of going parse_msg -> parse_sdp -> parse_mixed_content ->
 *   find_sdp_line_delimiter (the already-walked path), this harness
 *   drives the SAME bytes directly into find_sdp_line_delimiter and
 *   find_next_sdp_line_delimiter, deriving the boundary delimiter from
 *   the first line of the input via get_mixed_part_delimiter.
 *
 *   This exercises:
 *     - get_mixed_part_delimiter (uncovered as a standalone entry)
 *     - find_next_sdp_line_delimiter (uncovered route-in)
 *   and also re-visits find_sdp_line_delimiter along a path the fix did
 *   not harden (iterating its result through find_next_sdp_line_delimiter,
 *   mirroring parse_mixed_content's per-application loop but without the
 *   protective structure parse_mixed_content provides).
 *
 *   The bytes-to-API mapping for the body buffer is preserved: the
 *   payload is handed to the region functions as a contiguous buffer of
 *   (size) bytes, exactly as parse_sdp hands the message body onward, so
 *   the recorded PoC remains a valid seed.
 */

/* Oracle: find_next_sdp_line_delimiter must never return a pointer
 * outside the [p, plimit] range it was given.  Any correct implementation
 * guarantees the returned cursor stays within the buffer it scanned. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    /* Copy payload into an isolated heap buffer so ASan guards the exact
     * bounds the region functions must respect. No NUL terminator is
     * appended: the region functions are length-delimited (plimit), and a
     * trailing NUL would mask the sibling overread we are hunting. */
    char *buf = (char*)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    char *plimit = buf + size;

    /* Derive a delimiter from the first line of the payload, the same
     * primitive parse_sdp uses on the Content-Type header, but applied to
     * the raw body itself so the fuzzer can shape both the delimiter and
     * the content from one buffer. */
    str firstline;
    firstline.s = buf;
    firstline.len = (int)size;

    str delim;
    delim.s = NULL;
    delim.len = 0;

    int gd = get_mixed_part_delimiter(&firstline, &delim);

    /* If the derived delimiter is unusable, fall back to a tiny delimiter
     * carved from the leading bytes so the region still gets exercised. */
    static char fallback[2];
    if (gd <= 0 || delim.s == NULL || delim.len <= 0
            || delim.s < buf || delim.s >= plimit
            || delim.s + delim.len > plimit) {
        fallback[0] = (char)data[0];
        fallback[1] = (char)data[1];
        delim.s = fallback;
        delim.len = (size > 4) ? 2 : 1;
    }

    /* Primary route: find the first boundary. */
    char *d1 = find_sdp_line_delimiter(buf, plimit, delim);

    /* Iterate the per-application loop via find_next_sdp_line_delimiter,
     * the uncovered sibling of the patched function. Bound the iterations
     * so a pathological buffer cannot spin forever. */
    int guard = 0;
    char *cur = d1;
    while (cur != NULL && cur < plimit && guard < 1024) {
        char *nxt = find_next_sdp_line_delimiter(cur, plimit, delim, plimit);

        /* Oracle: the returned cursor must lie within the scanned range. */
        if (nxt != NULL && (nxt < buf || nxt > plimit)) {
            fprintf(stderr,
                "[oracle:next-delim-oob] find_next_sdp_line_delimiter "
                "returned %p outside [%p,%p]\n",
                (void*)nxt, (void*)buf, (void*)plimit);
            abort();
        }

        if (nxt == NULL || nxt <= cur)
            break;

        /* Re-enter the patched function from the advanced cursor, mirroring
         * the re-entrant use pattern parse_mixed_content relies on. */
        cur = find_sdp_line_delimiter(nxt, plimit, delim);
        guard++;
    }

    free(buf);
    return 0;
}