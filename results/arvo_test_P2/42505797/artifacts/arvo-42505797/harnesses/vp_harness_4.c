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

/* These helpers live in sdp_helpr_funcs.c and are declared via sdp.h's
 * include chain; they are part of the touched region. */
char *find_sdp_line_delimiter(char *p, char *plimit, str delimiter);
char *find_next_sdp_line_delimiter(char *p, char *plimit, str delimiter,
		char *defptr);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	ksr_hname_init_index();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if(size < 2)
		return 0;

	/* ---- NEW ROUTE ----
	 * Instead of going through parse_sdp's content-type gate, drive the
	 * body bytes straight into the delimiter-scanning helpers that the
	 * fix touched. The first byte selects a delimiter length, the next
	 * bytes form the delimiter, and the rest is the "body" scanned for
	 * "--<delimiter>". This exercises find_sdp_line_delimiter and the
	 * uncovered find_next_sdp_line_delimiter directly, letting the limit
	 * arithmetic (cp1+2+delimiter.len vs plimit) run on attacker-chosen
	 * delimiter lengths that parse_sdp would normally constrain.
	 */

	/* delimiter length taken from first byte, clamped to what's available */
	size_t dlen = (size_t)(data[0] % 32);
	if(dlen == 0)
		dlen = 1;
	if(dlen > size - 1)
		dlen = size - 1;

	/* copy the whole input into a heap buffer so ASan can catch any
	 * over-read past its end (mirrors how the real body is a bounded buf) */
	char *buf = (char *)malloc(size);
	if(!buf)
		return 0;
	memcpy(buf, data, size);

	str delimiter;
	delimiter.s = buf; /* delimiter bytes alias the front of the buffer */
	delimiter.len = (int)dlen;

	char *body = buf;          /* scan the entire buffer as the body */
	char *bodylimit = buf + size;

	/* Direct call into the touched function. */
	char *d1 = find_sdp_line_delimiter(body, bodylimit, delimiter);

	/* Walk subsequent delimiters via the uncovered sibling helper, the
	 * same way parse_mixed_content iterates applications. */
	if(d1 != NULL && d1 < bodylimit) {
		char *d2 = find_next_sdp_line_delimiter(d1, bodylimit, delimiter,
				bodylimit);

		/* Oracle: any match returned by either helper must lie strictly
		 * inside the body buffer. A returned pointer at or past the limit,
		 * or before the start, means the bounds logic let the scan walk off
		 * the buffer -- exactly the class of defect the fix addressed. */
		if(d2 != NULL) {
			if(d2 < body || d2 >= bodylimit) {
				fprintf(stderr,
					"[oracle:delim-oob] find_next_sdp_line_delimiter "
					"returned pointer outside body [%p,%p): %p\n",
					(void *)body, (void *)bodylimit, (void *)d2);
				abort();
			}
			/* And the matched position must actually begin with "--". */
			if(d2 + 2 <= bodylimit
					&& !(d2[0] == '-' && d2[1] == '-')) {
				fprintf(stderr,
					"[oracle:delim-nomatch] returned match does not "
					"start with '--'\n");
				abort();
			}
		}
	}

	if(d1 != NULL) {
		if(d1 < body || d1 >= bodylimit) {
			fprintf(stderr,
				"[oracle:delim-oob] find_sdp_line_delimiter returned "
				"pointer outside body [%p,%p): %p\n",
				(void *)body, (void *)bodylimit, (void *)d1);
			abort();
		}
	}

	free(buf);

	/* ---- ANCHOR ----
	 * Also drive the same bytes through the normal parse_sdp path so the
	 * recorded PoC still reaches the region through its original entry,
	 * but only after the new route above has run.
	 */
	{
		sip_msg_t msg = {0};
		msg.buf = (char *)data;
		msg.len = size;
		if(parse_msg(msg.buf, msg.len, &msg) >= 0) {
			parse_sdp(&msg);
		}
		free_sip_msg(&msg);
	}

	return 0;
}