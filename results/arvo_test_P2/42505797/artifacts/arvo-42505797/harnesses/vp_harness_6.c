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

/* Declarations of the SDP delimiter helpers (public within the project,
 * not called by any accepted harness in these combinations). */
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

	/* Carve the input into two logical pieces, but keep the whole buffer
	 * usable as the SDP-like body so the recorded PoC still flows through
	 * the delimiter scanner unchanged.
	 *
	 * We take a small "delimiter length" nibble from the first byte to
	 * drive the boundary matching with lengths the parse_sdp path does
	 * not naturally produce, then exercise find_sdp_line_delimiter and
	 * find_next_sdp_line_delimiter directly over the raw bytes — a route
	 * that reaches the touched strncmp site WITHOUT going through
	 * parse_sdp / parse_mixed_content. */

	/* Copy the body into an owned, non-NUL-terminated buffer of exact len
	 * so ASAN redzones sit right past plimit (matches the original bug's
	 * read-past-end condition). */
	size_t blen = size;
	char *buf = (char*)malloc(blen);
	if (!buf)
		return 0;
	memcpy(buf, data, blen);

	str body;
	body.s = buf;
	body.len = (int)blen;
	char *plimit = buf + blen;

	/* ---- Route A: derive the delimiter from the body itself via the
	 * project's own extractor, so the delimiter string points INTO the
	 * same buffer (this is how parse_sdp builds it, but we invoke the
	 * scanners directly rather than through parse_mixed_content). */
	str mp_delim;
	memset(&mp_delim, 0, sizeof(mp_delim));
	int gd = get_mixed_part_delimiter(&body, &mp_delim);

	if (gd > 0 && mp_delim.s != NULL && mp_delim.len >= 0) {
		/* Drive find_sdp_line_delimiter directly with the extracted
		 * delimiter over the raw body. */
		char *d1 = find_sdp_line_delimiter(body.s, plimit, mp_delim);

		if (d1 != NULL) {
			/* Oracle: a returned delimiter pointer must lie within the
			 * body bounds. Any correct implementation can only point to
			 * a position inside [body.s, plimit). */
			if (d1 < body.s || d1 >= plimit) {
				fprintf(stderr,
					"[oracle:delim-oob] find_sdp_line_delimiter returned "
					"pointer outside body (%p not in [%p,%p))\n",
					(void*)d1, (void*)body.s, (void*)plimit);
				abort();
			}

			/* Now walk the "next" delimiter helper from that anchor —
			 * this is the uncovered route-in function. */
			char *d2 = find_next_sdp_line_delimiter(d1, plimit, mp_delim, plimit);
			if (d2 != NULL) {
				if (d2 < body.s || d2 > plimit) {
					fprintf(stderr,
						"[oracle:next-delim-oob] "
						"find_next_sdp_line_delimiter returned pointer "
						"outside body (%p not in [%p,%p])\n",
						(void*)d2, (void*)body.s, (void*)plimit);
					abort();
				}
				/* Monotonicity oracle: the "next" delimiter must not
				 * precede the anchor for any sane scan forward. */
				if (d2 < d1) {
					fprintf(stderr,
						"[oracle:next-delim-backwards] next delimiter "
						"(%p) precedes anchor (%p)\n",
						(void*)d2, (void*)d1);
					abort();
				}
			}
		}
	}

	/* ---- Route B: synthesize a delimiter from the leading bytes with a
	 * length the normal content-type path would not yield, and point it at
	 * a freshly owned buffer so the delimiter and body live in separate
	 * allocations (stresses the plimit arithmetic in find_sdp_line_delimiter
	 * independently of get_mixed_part_delimiter). */
	{
		size_t dlen = (size_t)(data[0] & 0x1f); /* 0..31 */
		if (dlen > blen)
			dlen = blen;

		char *dbuf = (char*)malloc(dlen ? dlen : 1);
		if (dbuf) {
			if (dlen)
				memcpy(dbuf, data, dlen);

			str synth;
			synth.s = dbuf;
			synth.len = (int)dlen;

			char *r = find_sdp_line_delimiter(body.s, plimit, synth);
			if (r != NULL && (r < body.s || r >= plimit)) {
				fprintf(stderr,
					"[oracle:synth-delim-oob] find_sdp_line_delimiter "
					"with synthesized delimiter returned OOB pointer\n");
				abort();
			}
			if (r != NULL) {
				char *rn = find_next_sdp_line_delimiter(r, plimit, synth, plimit);
				if (rn != NULL && (rn < body.s || rn > plimit)) {
					fprintf(stderr,
						"[oracle:synth-next-delim-oob] "
						"find_next_sdp_line_delimiter with synthesized "
						"delimiter returned OOB pointer\n");
					abort();
				}
			}
			free(dbuf);
		}
	}

	free(buf);
	return 0;
}