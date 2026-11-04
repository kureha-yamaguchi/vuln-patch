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
	if (size == 0)
		return 0;

	/* ---- Anchor: same bytes->API mapping as the reference harness ---- */
	/* Keep an independent, non-NUL-terminated copy so the parser sees the
	 * exact end boundary (end == buf+len). The crash is a READ at `end`, so
	 * giving the parser a buffer whose last valid byte is at len-1 (no extra
	 * trailing NUL in-bounds) keeps the overflow observable. */
	char *buf = (char *)malloc(size);
	if (!buf)
		return 0;
	memcpy(buf, data, size);

	sip_msg_t msg;
	memset(&msg, 0, sizeof(msg));
	msg.buf = buf;
	msg.len = (unsigned int)size;

	if (parse_msg(msg.buf, msg.len, &msg) < 0) {
		goto cleanup;
	}

	/* Primary route into parse_content_length: force a full-header parse so
	 * every header field (Content-Length included) is dispatched through
	 * get_hdr_field -> parse_content_length. HDR_EOH_F requires reaching
	 * end-of-headers, which walks all intervening headers. */
	parse_headers(&msg, HDR_EOH_F, 0);

	/* Sibling route: explicitly request the Content-Length flag. This drives
	 * parse_headers down the HDR_CONTENTLENGTH_T arm independently of whatever
	 * the first_line parse selected, re-entering get_hdr_field with the same
	 * unparsed tail. */
	parse_headers(&msg, HDR_CONTENTLENGTH_F, 0);

	/* Re-entrant pass: next=1 clears the parsed flags and re-walks headers,
	 * exercising parse_content_length again on the same buffer with different
	 * msg->unparsed state. */
	parse_headers(&msg, HDR_CONTENTLENGTH_F, 1);

cleanup:
	free_sip_msg(&msg);
	free(buf);

	/* ---- Second, independent copy: fresh parse driving the same region ----
	 * A distinct sip_msg over a freshly allocated buffer, parsed from scratch
	 * and then flagged for every well-known header, so mutations that reshape
	 * the Content-Length body reach parse_content_length via a clean path. */
	{
		char *buf2 = (char *)malloc(size);
		if (!buf2)
			return 0;
		memcpy(buf2, data, size);

		sip_msg_t msg2;
		memset(&msg2, 0, sizeof(msg2));
		msg2.buf = buf2;
		msg2.len = (unsigned int)size;

		if (parse_msg(msg2.buf, msg2.len, &msg2) >= 0) {
			parse_headers(&msg2, HDR_VIA_F | HDR_CONTENTLENGTH_F
					| HDR_CSEQ_F | HDR_TO_F, 0);
		}

		free_sip_msg(&msg2);
		free(buf2);
	}

	return 0;
}