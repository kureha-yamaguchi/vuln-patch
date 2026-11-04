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

/* declarations for the sdp helper routines we drive directly */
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

	/* keep the reference harness's bytes-to-API mapping so the recorded
	 * PoC remains a valid seed: feed (data,size) straight into parse_msg. */
	orig_inv.buf = (char*)data;
	orig_inv.len = size;

	if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0) {
		goto cleanup;
	}

	/* ---- NEW ROUTE -------------------------------------------------------
	 * Before the anchored parse_sdp() call, drive the same message body
	 * directly through the sdp line-delimiter scanners. This opens an
	 * independent entry into find_sdp_line_delimiter and, crucially, into
	 * find_next_sdp_line_delimiter (not reached by any accepted harness),
	 * both of which perform the same unchecked strncmp(cp1+2, delimiter.s,
	 * delimiter.len) past plimit that is the root cause.
	 *
	 * We derive the delimiter either from a real Content-Type multipart
	 * boundary (via get_mixed_part_delimiter) or, when that is absent,
	 * synthesize one from the fuzz bytes so mutations can grow the
	 * delimiter length and push the strncmp read further out of bounds.
	 */
	{
		char *body_s = get_body(&orig_inv);
		if (body_s != NULL) {
			str body;
			body.s = body_s;
			body.len = orig_inv.len - (int)(body_s - orig_inv.buf);

			if (body.len > 0) {
				char *bodylimit = body.s + body.len;
				str mp_delimiter;
				int have_delim = 0;

				/* try the genuine multipart boundary first */
				if (orig_inv.content_type && orig_inv.content_type->body.s) {
					if (get_mixed_part_delimiter(&orig_inv.content_type->body,
							&mp_delimiter) > 0) {
						have_delim = 1;
					}
				}

				/* otherwise carve a delimiter out of the fuzz input so the
				 * fuzzer can explore varying delimiter lengths */
				char synth[64];
				if (!have_delim && size > 2) {
					size_t dl = data[0] % 48;      /* 0..47 bytes */
					if (dl > size - 1) dl = size - 1;
					if (dl > sizeof(synth)) dl = sizeof(synth);
					memcpy(synth, data + 1, dl);
					mp_delimiter.s = synth;
					mp_delimiter.len = (int)dl;
					have_delim = 1;
				}

				if (have_delim) {
					/* direct scan from body start */
					char *d1 = find_sdp_line_delimiter(body.s, bodylimit,
							mp_delimiter);
					/* follow the sibling scanner from whatever we found
					 * (or body start) - this is the uncovered entry point */
					char *from = (d1 != NULL) ? d1 : body.s;
					if (from < bodylimit) {
						find_next_sdp_line_delimiter(from, bodylimit,
								mp_delimiter, bodylimit);
					}
				}
			}
		}
	}

	/* ---- ANCHOR ----------------------------------------------------------
	 * reproduce the known path; on the fixed build this runs clean and the
	 * fuzzer continues exploring the new route above. */
	parse_sdp(&orig_inv);

	parse_headers(&orig_inv, HDR_TO_F, 0);

cleanup:
	free_sip_msg(&orig_inv);

	return 0;
}