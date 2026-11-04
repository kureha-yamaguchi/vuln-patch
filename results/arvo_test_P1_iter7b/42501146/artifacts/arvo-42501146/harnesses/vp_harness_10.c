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

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	ksr_hname_init_index();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	sip_msg_t msg = { };

	/* Keep the reference harness byte-to-API mapping exactly:
	 * pass (data,size) straight to parse_msg over the raw, unpadded buffer.
	 * This is what makes the recorded PoC a valid seed. */
	msg.buf = (char *)data;
	msg.len = size;

	if (parse_msg(msg.buf, msg.len, &msg) < 0) {
		goto cleanup;
	}

	/* NEW ROUTE: explicitly request Content-Length parsing.
	 * The reference harness requests HDR_TO_F and generic parsers only; it
	 * never drives parse_headers with HDR_CONTENTLENGTH_F. Doing so forces
	 * the header loop to walk all the way to a final, possibly unterminated
	 * Content-Length header and invoke parse_content_length on the raw buf,
	 * reaching the same under-read along a path the reference harness does
	 * not take. We deliberately avoid parse_contact_header / parse_sdp /
	 * to-body parsing so any crash comes from the Content-Length region and
	 * not the unrelated Contact body parser. */
	parse_headers(&msg, HDR_CONTENTLENGTH_F, 0);

	/* Re-entrant pass (next=1): re-walk the same final header from
	 * msg->unparsed, a second route into the same scanning helpers that a
	 * fix hardening only the first pass could still miss. */
	parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

	/* Also exercise the end-of-headers walk, which drives the whole header
	 * loop (and thus parse_content_length for a Content-Length header) to
	 * the very end of the buffer. */
	parse_headers(&msg, HDR_EOH_F, 0);

	/* Oracle: if a Content-Length header was parsed, its recorded body must
	 * lie fully inside the message buffer. Any correct parser guarantees the
	 * body slice [body.s, body.s+body.len) is within [buf, buf+len). A value
	 * that violates this means parse_content_length walked past end. */
	if (msg.content_length && msg.content_length->body.s) {
		char *bs = msg.content_length->body.s;
		int blen = msg.content_length->body.len;
		char *bufstart = msg.buf;
		char *bufend = msg.buf + msg.len;
		if (blen < 0 || bs < bufstart || bs > bufend
				|| bs + blen > bufend || bs + blen < bs) {
			fprintf(stderr,
				"[oracle:clen-body-oob] Content-Length body slice "
				"escapes message buffer: body.s=%p body.len=%d "
				"buf=[%p,%p)\n",
				(void *)bs, blen, (void *)bufstart, (void *)bufend);
			abort();
		}
	}

cleanup:
	free_sip_msg(&msg);
	return 0;
}