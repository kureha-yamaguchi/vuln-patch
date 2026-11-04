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

/* Drive one buffer straight through parse_msg + parse_sdp, which is the
 * direct route into parse_mixed_content -> find_sdp_line_delimiter ->
 * strncmp. The boundary= delimiter is read past plimit when "--" lands
 * near the end of the multipart body. */
static void run_once(const char *buf, size_t len)
{
	sip_msg_t msg;
	memset(&msg, 0, sizeof(msg));
	msg.buf = (char *)buf;
	msg.len = (int)len;

	if (parse_msg(msg.buf, msg.len, &msg) < 0) {
		free_sip_msg(&msg);
		return;
	}

	/* Primary route into the touched region. */
	parse_sdp(&msg);

	/* Re-entrant use: parse_sdp short-circuits when _m->body is set, so
	 * clear it and re-run to exercise the delimiter scan again against
	 * the same body buffer (free_sdp may already have run on failure). */
	if (msg.body == NULL) {
		parse_sdp(&msg);
	}

	/* Also exercise neighbouring header parsers over the same state. */
	parse_headers(&msg, HDR_TO_F, 0);
	parse_contact_header(&msg);

	free_sip_msg(&msg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size == 0)
		return 0;

	/* ANCHOR: feed the PoC bytes to the API exactly as the reference
	 * harness does (raw buffer, no re-encoding). */
	run_once((const char *)data, size);

	/* EXPLORE: build a sibling buffer that keeps the same multipart
	 * shape but appends dangling "--boundary" fragments right at the
	 * tail. This makes ser_memmem find "--" with little room left,
	 * forcing find_sdp_line_delimiter's unchecked strncmp(cp1+2,
	 * delimiter.s, delimiter.len) to run flush against plimit along a
	 * different allocation layout than the recorded PoC. */
	if (size <= (size_t)-16) {
		static const char tail[] = "\r\n--";
		size_t extra = sizeof(tail) - 1;
		char *buf2 = (char *)malloc(size + extra);
		if (buf2) {
			memcpy(buf2, data, size);
			memcpy(buf2 + size, tail, extra);
			run_once(buf2, size + extra);
			free(buf2);
		}
	}

	return 0;
}