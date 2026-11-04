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

#include "../../core/parser/parse_content.h"
#include "../../core/parser/parse_cseq.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	ksr_hname_init_index();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	/* ------------------------------------------------------------------
	 * NEW ROUTE 1: drive the carved bytes directly through parse_cseq /
	 * free_cseq (sibling depth-1 parsers under get_hdr_field that no
	 * accepted harness calls).  This exercises the same "pointer vs end"
	 * walking idiom that parse_content_length shares, along a path that
	 * does NOT go through parse_msg at all.
	 * ------------------------------------------------------------------ */
	if (size > 0) {
		char *buf = (char *)malloc(size);
		if (buf) {
			memcpy(buf, data, size);
			char *end = buf + size;

			struct cseq_body cb;
			memset(&cb, 0, sizeof(cb));
			char *r = parse_cseq(buf, end, &cb);
			/* oracle: a correct parser must never return a pointer past end */
			if (r != 0 && r > end) {
				fprintf(stderr,
					"[oracle:cseq_past_end] parse_cseq returned %p > end %p\n",
					(void*)r, (void*)end);
				abort();
			}
			free_cseq(&cb);
			free(buf);
		}
	}

	/* ------------------------------------------------------------------
	 * NEW ROUTE 2: direct invocation of parse_content_length on a
	 * header-value-shaped slice of the carved bytes, with an oracle that
	 * checks the function's contract independently of ASan.  This reaches
	 * the touched function via a standalone call site rather than through
	 * the parse_msg -> parse_headers -> get_hdr_field chain.
	 * ------------------------------------------------------------------ */
	if (size > 0) {
		char *buf2 = (char *)malloc(size);
		if (buf2) {
			memcpy(buf2, data, size);
			char *end2 = buf2 + size;
			int clen = -1;
			char *rc = parse_content_length(buf2, end2, &clen);
			if (rc != 0) {
				/* oracle A: on success, the return pointer must stay within
				 * [buf2, end2]; stepping past end2 means an over-read. */
				if (rc > end2) {
					fprintf(stderr,
						"[oracle:cl_ret_past_end] parse_content_length "
						"returned %p > end %p (len=%d)\n",
						(void*)rc, (void*)end2, clen);
					abort();
				}
				/* oracle B: a successfully parsed Content-Length must be
				 * non-negative for any correct implementation. */
				if (clen < 0) {
					fprintf(stderr,
						"[oracle:cl_negative] parse_content_length "
						"produced negative length %d\n", clen);
					abort();
				}
			}
			free(buf2);
		}
	}

	/* ------------------------------------------------------------------
	 * ANCHOR: keep the reference harness's exact byte-to-API mapping so
	 * the recorded PoC still reaches the original crash site on the
	 * vulnerable build.  On the fixed build this runs to completion and
	 * the new routes above get explored.
	 * ------------------------------------------------------------------ */
	sip_msg_t orig_inv = { };
	orig_inv.buf = (char *)data;
	orig_inv.len = size;
	if (parse_msg(orig_inv.buf, orig_inv.len, &orig_inv) < 0) {
		goto cleanup;
	}

	parse_headers(&orig_inv, HDR_EOH_F, 0);

cleanup:
	free_sip_msg(&orig_inv);
	return 0;
}