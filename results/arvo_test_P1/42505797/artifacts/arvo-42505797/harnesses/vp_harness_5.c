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

/* These live in sdp_helpr_funcs.c and are declared via sdp.h / project headers. */
char *find_sdp_line_delimiter(char *p, char *plimit, str delimiter);
char *find_next_sdp_line_delimiter(char *p, char *plimit, str delimiter, char *defptr);
int get_mixed_part_delimiter(str *body, str *mp_delimiter);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	ksr_hname_init_index();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 2)
		return 0;

	/*
	 * ROUTE 1 (new entry point): treat the whole input as a raw multipart
	 * body and attempt to directly derive a boundary delimiter from it, then
	 * walk the body with find_sdp_line_delimiter / find_next_sdp_line_delimiter.
	 *
	 * This reaches find_sdp_line_delimiter WITHOUT going through parse_sdp /
	 * parse_mixed_content, exercising the uncovered sibling entry points
	 * get_mixed_part_delimiter and find_next_sdp_line_delimiter, and letting
	 * us control delimiter.len independently of the body contents.
	 */

	/* Copy the fuzz bytes into an owned, bounded buffer (no NUL assumption). */
	char *body_buf = (char *)malloc(size);
	if (!body_buf)
		return 0;
	memcpy(body_buf, data, size);

	str body;
	body.s = body_buf;
	body.len = (int)size;

	char *bodylimit = body.s + body.len;

	/*
	 * Try to parse a real "boundary=..." delimiter out of the first line of
	 * the body, as the production code does from the Content-Type header.
	 * get_mixed_part_delimiter is one of the uncovered functions.
	 */
	str mp_delimiter;
	mp_delimiter.s = NULL;
	mp_delimiter.len = 0;

	/* get_mixed_part_delimiter scans for "boundary=" inside the given str. */
	str ct_probe;
	ct_probe.s = body.s;
	ct_probe.len = body.len;
	int got = get_mixed_part_delimiter(&ct_probe, &mp_delimiter);

	if (got > 0 && mp_delimiter.s != NULL && mp_delimiter.len >= 0) {
		/*
		 * Drive the exact root-cause function with the *parsed* delimiter.
		 * find_sdp_line_delimiter will scan for "--" then strncmp the
		 * delimiter past it with no plimit bound on the strncmp length.
		 */
		char *d1 = find_sdp_line_delimiter(body.s, bodylimit, mp_delimiter);

		/* ORACLE: any correct delimiter search must return a pointer that
		 * lies strictly inside [body.s, bodylimit) or NULL. A pointer past
		 * the limit (or before the buffer) means the scan walked OOB. */
		if (d1 != NULL && (d1 < body.s || d1 >= bodylimit)) {
			fprintf(stderr,
				"[oracle:delim-oob] find_sdp_line_delimiter returned "
				"out-of-bounds pointer (parsed delimiter len=%d)\n",
				mp_delimiter.len);
			abort();
		}

		if (d1 != NULL && d1 < bodylimit) {
			char *d2 = find_next_sdp_line_delimiter(d1, bodylimit,
					mp_delimiter, bodylimit);
			if (d2 != NULL && (d2 < body.s || d2 > bodylimit)) {
				fprintf(stderr,
					"[oracle:delim-oob] find_next_sdp_line_delimiter "
					"returned out-of-bounds pointer\n");
				abort();
			}
		}
	}

	/*
	 * ROUTE 2 (same root cause, attacker-controlled delimiter length):
	 * Use the first byte to pick a delimiter length and the second byte to
	 * pick a delimiter-start offset *inside* the body. This forces the
	 * strncmp(cp1+2, delimiter.s, delimiter.len) to run with a length that
	 * the body's own tail may be too short to satisfy after a matched "--",
	 * which is precisely the unbounded read the fix must address. The PoC's
	 * own "--" tail seeds this; mutations vary len/offset freely.
	 */
	if (size >= 3) {
		int dlen = (int)data[0];           /* 0..255 */
		int doff = (int)data[1] % size;    /* delimiter source offset */

		str syn_delim;
		syn_delim.s = body.s + doff;
		/* clamp so syn_delim.s + len does not obviously exceed the buffer at
		 * setup time, but still allow it to exceed plimit relative to a late
		 * "--" match inside the body (that is the bug we are probing). */
		if (dlen > body.len)
			dlen = body.len;
		if (syn_delim.s + dlen > bodylimit)
			dlen = (int)(bodylimit - syn_delim.s);
		if (dlen < 0)
			dlen = 0;
		syn_delim.len = dlen;

		char *ds = find_sdp_line_delimiter(body.s, bodylimit, syn_delim);
		if (ds != NULL && (ds < body.s || ds >= bodylimit)) {
			fprintf(stderr,
				"[oracle:delim-oob] synthetic delimiter scan returned "
				"out-of-bounds pointer (len=%d off=%d)\n", dlen, doff);
			abort();
		}
	}

	free(body_buf);

	/*
	 * ROUTE 3 (anchor): still drive the recorded PoC through the original
	 * full-message path so the seed remains valid and, on a fixed build, the
	 * fuzzer continues exploring from the parse_sdp entry too.
	 */
	sip_msg_t msg = { 0 };
	msg.buf = (char *)data;
	msg.len = (int)size;
	if (parse_msg(msg.buf, msg.len, &msg) >= 0) {
		parse_sdp(&msg);
	}
	free_sip_msg(&msg);

	return 0;
}