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

/* These region helpers are declared in sdp.h / sdp_helpr_funcs.h (pulled in
 * transitively by sdp.h). We call them directly to open a new route into
 * find_sdp_line_delimiter that does not go through parse_sdp/parse_mixed_content. */
char *find_sdp_line_delimiter(char* p, char* plimit, str delimiter);
char *find_next_sdp_line_delimiter(char* p, char* plimit, str delimiter, char* defptr);
int get_mixed_part_delimiter(str* body, str *mp_delimiter);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	ksr_hname_init_index();
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	sip_msg_t orig_inv = { };

	if (size == 0)
		return 0;

	orig_inv.buf = (char*)data;
	orig_inv.len = size;

	if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0) {
		goto cleanup;
	}

	/* Parse the Content-Type header so we can derive the multipart delimiter
	 * exactly the way parse_sdp does, but drive the delimiter matching through
	 * a DIFFERENT entry sequence: call get_mixed_part_delimiter and then
	 * find_next_sdp_line_delimiter / find_sdp_line_delimiter directly against
	 * the raw message body. These region functions are not exercised by the
	 * existing parse_sdp path with an attacker-controlled delimiter driven in
	 * isolation, so this reaches the same strncmp over-read via a new route. */
	if (parse_content_type_hdr(&orig_inv) > 0
			&& orig_inv.content_type != NULL
			&& orig_inv.content_type->body.s != NULL) {

		str mp_delimiter = {0, 0};

		if (get_mixed_part_delimiter(&(orig_inv.content_type->body),
					&mp_delimiter) > 0
				&& mp_delimiter.s != NULL) {

			/* Obtain the body region directly. */
			str body = {0, 0};
			body.s = get_body(&orig_inv);
			if (body.s != NULL) {
				body.len = orig_inv.len - (int)(body.s - orig_inv.buf);
				if (body.len > 0) {
					char *bodylimit = body.s + body.len;

					/* Direct drive #1: find_sdp_line_delimiter with the
					 * attacker-controlled delimiter. This is the exact
					 * frame that over-reads in strncmp(cp1+2, delimiter.s,
					 * delimiter.len) when the '--' match lands near the end
					 * of the body and delimiter.len runs past bodylimit. */
					char *d1 = find_sdp_line_delimiter(body.s, bodylimit,
							mp_delimiter);

					/* Oracle: a returned delimiter pointer must lie strictly
					 * inside the body buffer. find_sdp_line_delimiter returns
					 * the start of a matched '--<delim>' which must be at or
					 * before bodylimit - 2 - delimiter.len; a pointer outside
					 * [body.s, bodylimit] signals the match was validated
					 * against bytes past the end of the buffer. */
					if (d1 != NULL) {
						if (d1 < body.s || d1 >= bodylimit) {
							fprintf(stderr,
								"[oracle:delim-oob] find_sdp_line_delimiter "
								"returned pointer outside body buffer "
								"(d1=%p body=[%p,%p) dlen=%d)\n",
								(void*)d1, (void*)body.s,
								(void*)bodylimit, mp_delimiter.len);
							abort();
						}
						if (bodylimit - d1 < 2 + mp_delimiter.len) {
							fprintf(stderr,
								"[oracle:delim-short] matched delimiter at "
								"end of body without room for '--'+delimiter "
								"(remain=%ld need=%d)\n",
								(long)(bodylimit - d1),
								2 + mp_delimiter.len);
							abort();
						}

						/* Direct drive #2: iterate subsequent delimiters via
						 * find_next_sdp_line_delimiter, an uncovered region
						 * function that re-enters find_sdp_line_delimiter. */
						char *cur = d1;
						int guard = 0;
						while (cur != NULL && cur < bodylimit && guard < 64) {
							char *nxt = find_next_sdp_line_delimiter(cur,
									bodylimit, mp_delimiter, bodylimit);
							if (nxt == NULL)
								break;
							if (nxt <= cur || nxt > bodylimit)
								break;
							cur = nxt;
							guard++;
						}
					}
				}
			}
		}
	}

	/* Finally, also run the original path so the recorded PoC still anchors
	 * the known crash on the vulnerable build. */
	parse_sdp(&orig_inv);

cleanup:
	free_sip_msg(&orig_inv);

	return 0;
}