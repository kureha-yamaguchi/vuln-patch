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

/* H3 route: drive the untrusted, non-NUL-terminated message buffer into
 * parse_content_length through a DIFFERENT public entry point than the
 * reference harness / the other accepted harnesses.
 *
 * Instead of calling parse_msg + parse_headers directly (the already-walked
 * path), we open a new route through get_hdr_field() invoked DIRECTLY on a
 * carved header-name/body slice. get_hdr_field is a public entry point in the
 * region; none of the accepted harnesses call it directly (they reach it only
 * indirectly via parse_headers over a full parsed message). Driving it
 * directly with an attacker-chosen hdr_field lets the fuzzer put the
 * Content-Length (or Retry-After) body at the very end of a tight heap buffer,
 * exercising the "terminator exists past end" assumption on a buffer whose
 * end is exactly the allocation boundary.
 *
 * We additionally add an ORACLE: a correct parse of a header must never return
 * a 'tmp' pointer beyond 'end'. If get_hdr_field/parse_content_length walks
 * past end without reporting an error, that is a relation violation that no
 * sanitizer flags unless it happens to touch an unmapped byte.
 */

static int g_init = 0;

static void ensure_init(void)
{
	if (!g_init) {
		ksr_hname_init_index();
		g_init = 1;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ensure_init();

	if (size < 1)
		return 0;

	/* First byte selects which well-known header name we prepend, so the
	 * fuzzer can steer get_hdr_field's switch into the Content-Length or
	 * Retry-After numeric-scan helpers. The rest is the raw header line. */
	uint8_t sel = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Choose a header name to prefix. Keep both compact and long forms so
	 * the parse_hname path exercises different lengths. */
	const char *hname;
	switch (sel & 0x7) {
		case 0: hname = "l:";              break; /* compact Content-Length */
		case 1: hname = "Content-Length:"; break;
		case 2: hname = "Retry-After:";    break; /* sibling numeric scan */
		case 3: hname = "Content-Length :";break;
		case 4: hname = "l :";             break;
		case 5: hname = "Content-Length:\t";break;
		case 6: hname = "l:";              break;
		default: hname = "Content-Length:";break;
	}
	size_t hlen = strlen(hname);

	/* Build a tightly-sized heap buffer: [hname][payload] with NO trailing
	 * NUL and NO trailing CRLF unless the fuzzer supplies them. The buffer
	 * ends exactly at hlen+plen so any read past that is a heap overflow,
	 * matching the PoC's "message ends inside a Content-Length body". */
	size_t total = hlen + plen;
	if (total == 0)
		return 0;

	char *buf = (char *)malloc(total);
	if (!buf)
		return 0;

	memcpy(buf, hname, hlen);
	if (plen)
		memcpy(buf + hlen, payload, plen);

	char *end = buf + total;

	struct hdr_field hdr;
	memset(&hdr, 0, sizeof(hdr));
	hdr.type = HDR_ERROR_T;

	/* NEW ROUTE: direct call into get_hdr_field (public region entry point
	 * not called directly by any accepted harness) over a buffer whose end
	 * is the exact allocation boundary. This drives parse_hname ->
	 * (parse_content_length | parse_retry_after) along a path that the
	 * full-message parse_headers walk never takes (no first line, no Via,
	 * no preceding headers, buffer sized to the header alone). */
	char *rest = get_hdr_field(buf, end, &hdr);

	/* ORACLE: a correct header parse must not return a cursor beyond end.
	 * get_hdr_field returns 0 on error; on success 'rest' is the start of
	 * the next header and must satisfy buf <= rest <= end. */
	if (rest != 0) {
		if (rest > end || rest < buf) {
			fprintf(stderr,
				"[oracle:hdr-cursor-oob] get_hdr_field returned cursor "
				"out of [buf,end]: rest=%p buf=%p end=%p type=%d\n",
				(void *)rest, (void *)buf, (void *)end, (int)hdr.type);
			abort();
		}
		/* body must also stay within bounds for recognised types */
		if (hdr.body.s != 0) {
			if (hdr.body.s < buf || hdr.body.s > end ||
			    hdr.body.len < 0 ||
			    hdr.body.s + hdr.body.len > end) {
				fprintf(stderr,
					"[oracle:hdr-body-oob] get_hdr_field produced body "
					"outside buffer: body.s=%p len=%d buf=%p end=%p\n",
					(void *)hdr.body.s, hdr.body.len,
					(void *)buf, (void *)end);
				abort();
			}
		}
	}

	/* Clean up any sub-parsed structure get_hdr_field attached. */
	hdr_free_parsed(&hdr.parsed);

	free(buf);
	return 0;
}