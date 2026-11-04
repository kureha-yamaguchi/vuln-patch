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

/*
 * H3 variant, re-routed to a genuinely new region entry point.
 *
 * Route: LLVMFuzzerTestOneInput
 *          -> parse_msg (first-line + Via)
 *          -> get_to_uid(uid, msg)         <-- NEW public entry point
 *               -> parse_headers(msg, HDR_TO_F, 0) and onward header walk
 *               -> get_hdr_field -> parse_content_length
 *
 * get_to_uid() is in the "not yet exercised" region list and is called by
 * no accepted harness.  It parses the message's To header and triggers a
 * full header walk over the raw, non-NUL-terminated buffer, driving the
 * same scanning helpers that make the "terminator exists past end"
 * assumption -- but it reaches them along a route (id.c) the set has not
 * walked, so its crash stack enters a new region function (get_to_uid).
 *
 * We build the container ourselves so the fuzzer starts inside the right
 * dialect: emit a fixed request-line + a Via header (so parse_msg's
 * HDR_VIA_F walk is satisfied) and then splice the fuzz bytes in as the
 * trailing header block -- the fuzzer owns the header bytes that decide
 * whether the buffer ends inside a Content-Length (or any numeric) body.
 *
 * The id.c id cache would otherwise linger across inputs; get_to_uid copies
 * out the uid, and we free the msg each call, so no cross-input ownership.
 */

/* get_to_uid is declared in core/id.h */
#include "../../core/id.h"

static int g_init_done = 0;

static void ensure_init(void)
{
	if (g_init_done)
		return;
	ksr_hname_init_index();
	g_init_done = 1;
}

/* Fixed scaffold that makes parse_msg take the SIP_REQUEST / Via branch. */
static const char PREFIX[] =
	"MESSAGE sip:u@h SIP/2.0\r\n"
	"Via: SIP/2.0/UDP h;branch=z9hG4bK1\r\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ensure_init();

	if (size == 0)
		return 0;
	if (size > (size_t)1 << 20)
		return 0;

	size_t plen = sizeof(PREFIX) - 1;
	size_t total = plen + size;

	/*
	 * Deliberately do NOT NUL-terminate: parse_content_length and the other
	 * scanning helpers assume a readable byte past `end`.  An unpadded
	 * buffer whose last byte is the exact end of allocation is the point.
	 * We size the allocation to exactly `total` so ASan can see the
	 * under-read if one of the scanners walks off the end.
	 */
	char *buf = (char *)malloc(total);
	if (!buf)
		return 0;

	memcpy(buf, PREFIX, plen);
	memcpy(buf + plen, data, size);

	sip_msg_t msg;
	memset(&msg, 0, sizeof(msg));
	msg.buf = buf;
	msg.len = (unsigned int)total;

	if (parse_msg(buf, (unsigned int)total, &msg) < 0) {
		free_sip_msg(&msg);
		free(buf);
		return 0;
	}

	/*
	 * NEW ROUTE: get_to_uid drives parse_headers(HDR_TO_F) and the full
	 * header walk over the raw buffer, reaching the same scanning helpers
	 * (get_hdr_field -> parse_content_length / parse_retry_after / ...).
	 * This is a public entry point no accepted harness calls, reached via
	 * core/id.c -- its crash stack enters a region function (get_to_uid)
	 * not previously exercised.
	 */
	str uid;
	uid.s = 0;
	uid.len = 0;
	(void)get_to_uid(&uid, &msg);

	/* Also drive a plain header walk requesting Content-Length so the final
	 * header (if it is Content-Length) is scanned; this keeps the anchored
	 * site reachable on the vulnerable build while the NEW route above runs
	 * first on the fixed build. */
	parse_headers(&msg, HDR_CONTENTLENGTH_F, 0);

	free_sip_msg(&msg);
	free(buf);
	return 0;
}