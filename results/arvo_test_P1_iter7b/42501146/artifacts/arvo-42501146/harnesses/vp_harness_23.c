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

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		ksr_hname_init_index();
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* Copy fuzz bytes into a private, non-NUL-padded buffer so that a
	 * message ending inside a header body ends exactly at msg->buf+msg->len,
	 * preserving the PoC's bytes-to-API mapping (no re-encoding). */
	char *buf = (char *)malloc(size);
	if (!buf)
		return 0;
	memcpy(buf, data, size);

	sip_msg_t msg;
	memset(&msg, 0, sizeof(msg));
	msg.buf = buf;
	msg.len = (unsigned int)size;

	if (parse_msg(msg.buf, msg.len, &msg) < 0) {
		free_sip_msg(&msg);
		free(buf);
		return 0;
	}

	char *end = msg.buf + msg.len;

	/* NEW ROUTE: re-entrant parse pass (next=1) requesting Content-Length.
	 * This re-walks the header loop from msg->unparsed over the same
	 * unterminated buffer through a call mode the accepted set does not use.
	 * Drive real work here BEFORE the anchored call so that on a fixed build
	 * the whole harness runs and the fuzzer can explore from here. */
	parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

	/* ORACLE: any correct header parse must leave every parsed header body
	 * fully inside the message buffer. The reported sanitizer crash is a
	 * one-byte over-read; a fix that merely suppresses the read but still
	 * lets a body pointer/length straddle 'end' would pass ASan yet be wrong.
	 * Check the relation the sanitizer does not: body.s + body.len <= end,
	 * and body.s >= buf, for the Content-Length header once parsed. */
	if (msg.content_length) {
		char *bs = msg.content_length->body.s;
		int bl = msg.content_length->body.len;
		if (bs) {
			if (bs < msg.buf || bs > end) {
				fprintf(stderr,
					"[oracle:clen-body-start] Content-Length body.s outside buffer\n");
				abort();
			}
			if (bl < 0) {
				fprintf(stderr,
					"[oracle:clen-body-neg] Content-Length body.len negative: %d\n", bl);
				abort();
			}
			if (bs + bl > end) {
				fprintf(stderr,
					"[oracle:clen-body-end] Content-Length body extends past buffer end\n");
				abort();
			}
		}
	}

	/* unparsed must never advance past end */
	if (msg.unparsed && (msg.unparsed < msg.buf || msg.unparsed > end)) {
		fprintf(stderr, "[oracle:unparsed-oob] msg->unparsed outside buffer\n");
		abort();
	}

	/* Second re-entrant pass requesting end-of-headers: another path that
	 * drives get_hdr_field/parse_content_length over the live buffer. */
	parse_headers(&msg, HDR_EOH_F, 1);

	/* Repeat the body-bounds oracle after the full header walk: a header
	 * that only becomes the final/unterminated one after more parsing is
	 * still subject to the same invariant. */
	if (msg.content_length) {
		char *bs = msg.content_length->body.s;
		int bl = msg.content_length->body.len;
		if (bs && (bs + bl > end || bs < msg.buf)) {
			fprintf(stderr,
				"[oracle:clen-body-end2] Content-Length body past end after EOH parse\n");
			abort();
		}
	}

	free_sip_msg(&msg);
	free(buf);
	return 0;
}