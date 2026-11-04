#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * H2: parse_mixed_content -- delimiter positioned at end of body.
 *
 * Root cause: find_sdp_line_delimiter / parse_mixed_content assume that
 * delimiter.len + 2 readable bytes follow every '--' boundary found in the
 * multipart body. parse_mixed_content then does:
 *      eat_line(d1p + delimiter.len + 2, d2p - d1p - delimiter.len - 2)
 * which over-reads / underflows if the boundary line sits at (or near) the
 * very end of the body slice.
 *
 * Strategy: synthesise a complete SIP message whose Content-Type is
 * multipart/mixed with a fuzzer-controlled boundary string, and whose body
 * ends in a boundary delimiter line with nothing (or almost nothing) after
 * it. The library parses the Content-Type header, extracts the delimiter,
 * and routes into parse_mixed_content via parse_sdp -- exactly the assigned
 * site. The boundary length and body tail are driven by the fuzzer so the
 * delimiter can land right at the body limit.
 *
 * We build the fixed SIP container ourselves (so the fuzzer starts inside the
 * multipart/mixed dialect) and splice fuzz bytes into the boundary field and
 * the body. We do NOT clamp the controlling fields to "safe" values.
 */

static int initialized = 0;

/* Fixed SIP request line + mandatory headers, everything up to (not
 * including) the Content-Type boundary value. */
static const char msg_head[] =
	"INVITE sip:a@b SIP/2.0\r\n"
	"Via: SIP/2.0/UDP h:5060\r\n"
	"From: <sip:a@b>;tag=1\r\n"
	"To: <sip:c@d>\r\n"
	"Call-ID: x@y\r\n"
	"CSeq: 1 INVITE\r\n"
	"Max-Forwards: 70\r\n"
	"Content-Type: multipart/mixed;boundary=";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if(!initialized) {
		ksr_hname_init_index();
		initialized = 1;
	}

	if(size < 2)
		return 0;

	/* Carve: first byte controls the boundary length; remaining bytes are
	 * the raw multipart body payload. The fuzzer owns both. */
	size_t blen = (size_t)data[0]; /* boundary length, 0..255 */
	const uint8_t *body_src = data + 1;
	size_t body_len = size - 1;

	/* Clamp boundary length only to what we have available for its own
	 * bytes so we don't read OOB from `data` itself; otherwise unclamped. */
	if(blen > body_len)
		blen = body_len;

	/* Boundary bytes come from the front of the payload region. Must avoid
	 * bytes that would terminate the header (CR/LF/;) to keep a parseable
	 * boundary token; but allow anything else so the fuzzer explores odd
	 * delimiter contents. If a disallowed byte appears, substitute 'b'. */
	char *bnd = (char *)malloc(blen + 1);
	if(!bnd)
		return 0;
	for(size_t i = 0; i < blen; i++) {
		uint8_t c = body_src[i];
		if(c == '\r' || c == '\n' || c == ';' || c == ' '
				|| c == '\t' || c == 0)
			c = 'b';
		bnd[i] = (char)c;
	}
	bnd[blen] = 0;
	if(blen == 0) {
		/* need a non-empty boundary to take the SUBTYPE_MIXED path */
		free(bnd);
		bnd = strdup("b");
		blen = 1;
	}

	/*
	 * Assemble the full message:
	 *   <head>BOUNDARY\r\n
	 *   \r\n                (end of headers -> body starts)
	 *   <fuzz body bytes>
	 *
	 * The fuzz body bytes typically end in "--BOUNDARY" or "\n--BOUNDARY"
	 * with nothing after -> delimiter at end of body -> exercises the
	 * delimiter.len + 2 arithmetic in parse_mixed_content at the body limit.
	 *
	 * To keep the fuzzer close to the vulnerable dialect, we also append a
	 * minimal closing delimiter sequence derived from the fuzz body only
	 * when the fuzzer hasn't provided one; but we leave the raw body as-is
	 * so mutations freely control the terminal '--BOUNDARY'. */
	size_t head_len = sizeof(msg_head) - 1;

	/* worst case size: head + boundary + "\r\n\r\n" + body */
	size_t cap = head_len + blen + 4 + body_len + 1;
	char *buf = (char *)malloc(cap);
	if(!buf) {
		free(bnd);
		return 0;
	}

	size_t off = 0;
	memcpy(buf + off, msg_head, head_len);
	off += head_len;
	memcpy(buf + off, bnd, blen);
	off += blen;
	buf[off++] = '\r';
	buf[off++] = '\n';
	buf[off++] = '\r';
	buf[off++] = '\n';
	/* splice the raw fuzz body (which contains the terminal delimiter) */
	memcpy(buf + off, body_src, body_len);
	off += body_len;

	/* parse_msg works on a buffer+len; it is not required to be NUL
	 * terminated, but the parser scans up to len. Do NOT add a trailing NUL
	 * inside the counted region -- keeping the body unterminated is part of
	 * the root cause we want to exercise. */

	sip_msg_t msg;
	memset(&msg, 0, sizeof(msg));
	msg.buf = buf;
	msg.len = (unsigned int)off;

	if(parse_msg(msg.buf, msg.len, &msg) >= 0) {
		/* Drive the assigned region: multipart/mixed -> parse_mixed_content
		 * -> find_sdp_line_delimiter at the body limit. */
		parse_sdp(&msg);

		/* Re-entrant / idempotent call: parse_sdp should early-return
		 * (msg->body already set), but exercise it to catch state bugs. */
		parse_sdp(&msg);
	}

	free_sip_msg(&msg);
	free(buf);
	free(bnd);
	return 0;
}