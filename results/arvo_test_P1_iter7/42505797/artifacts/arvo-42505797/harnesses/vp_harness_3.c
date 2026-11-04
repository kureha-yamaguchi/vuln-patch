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

/*
 * H3 route: drive the multipart-delimiter extraction + mixed-content scan
 * through a self-built multipart/mixed container, and ALSO call
 * get_mixed_part_delimiter() directly on the carved Content-Type body -- a
 * public SDP helper no accepted harness calls. This opens a new route into
 * find_sdp_line_delimiter's unchecked strncmp assumption without routing
 * through the unrelated Content-Length header parser bug.
 *
 * Input layout carved from (data, size):
 *   byte 0        : delimiter length selector (0..255 -> clamped to body)
 *   bytes 1..     : [delimiter bytes][body bytes] -- the fuzzer controls both
 *                   the boundary delimiter and the body that may end in '--'.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 2)
		return 0;

	/* Carve the delimiter: give libFuzzer the full range of lengths. */
	size_t dlen = data[0];
	const uint8_t *rest = data + 1;
	size_t rest_len = size - 1;

	if (dlen == 0)
		dlen = 1;
	if (dlen > rest_len)
		dlen = rest_len;
	if (dlen == 0)
		return 0;

	size_t body_len = rest_len - dlen;
	const uint8_t *delim_bytes = rest;
	const uint8_t *body_bytes = rest + dlen;

	/* ------------------------------------------------------------------
	 * ROUTE 1 (new, not called by any accepted harness):
	 * call get_mixed_part_delimiter() directly on a crafted Content-Type
	 * body "multipart/mixed;boundary=<delim>". This exercises the delimiter
	 * extraction helper independently of parse_sdp, and lets us assert a
	 * metamorphic relation on its output.
	 * ------------------------------------------------------------------ */
	{
		const char *ct_prefix = "multipart/mixed;boundary=";
		size_t ct_prefix_len = strlen(ct_prefix);
		size_t ct_len = ct_prefix_len + dlen;
		char *ct_buf = (char *)malloc(ct_len + 1);
		if (ct_buf) {
			memcpy(ct_buf, ct_prefix, ct_prefix_len);
			memcpy(ct_buf + ct_prefix_len, delim_bytes, dlen);
			ct_buf[ct_len] = '\0';

			str ct_body;
			ct_body.s = ct_buf;
			ct_body.len = (int)ct_len;

			str mp_delim;
			memset(&mp_delim, 0, sizeof(mp_delim));
			int gr = get_mixed_part_delimiter(&ct_body, &mp_delim);

			/* Oracle: when extraction succeeds, the reported delimiter
			 * must point strictly inside the Content-Type body and its
			 * length must not run past the buffer end. A correct
			 * implementation never hands back an out-of-range slice. */
			if (gr > 0) {
				if (mp_delim.s < ct_body.s ||
						mp_delim.s > ct_body.s + ct_body.len ||
						mp_delim.len < 0 ||
						mp_delim.s + mp_delim.len > ct_body.s + ct_body.len) {
					fprintf(stderr,
						"[oracle:mp_delimiter_range] delimiter slice "
						"escapes Content-Type body\n");
					abort();
				}
			}
			free(ct_buf);
		}
	}

	/* ------------------------------------------------------------------
	 * ROUTE 2: build a complete, well-formed multipart/mixed SIP message
	 * in the harness with an EXPLICIT, correct Content-Length so the
	 * Content-Length parser never reads past the buffer (steers away from
	 * the unrelated parse_content_length overrun). The body is the fuzzed
	 * slice, which can end in a truncated '--' boundary -- exactly the
	 * condition that overruns find_sdp_line_delimiter's strncmp.
	 * ------------------------------------------------------------------ */
	{
		const char *req_line =
			"INVITE sip:a@b SIP/2.0\r\n"
			"Via: SIP/2.0/UDP h\r\n"
			"From: <sip:a@b>;tag=1\r\n"
			"To: <sip:a@b>\r\n"
			"Call-ID: 1@h\r\n"
			"CSeq: 1 INVITE\r\n"
			"Max-Forwards: 70\r\n"
			"Content-Type: multipart/mixed;boundary=";

		/* Compose body (separated from headers by CRLF CRLF). */
		/* body = raw fuzzed body slice */
		size_t rl_len = strlen(req_line);

		/* Content-Length header value = length of body section. */
		char clbuf[64];
		int cl_n = snprintf(clbuf, sizeof(clbuf),
				"\r\nContent-Length: %zu\r\n\r\n", body_len);
		if (cl_n < 0)
			return 0;

		/* Total message = req_line + delimiter + CL header + body */
		size_t total = rl_len + dlen + (size_t)cl_n + body_len;
		char *msg = (char *)malloc(total + 1);
		if (!msg)
			return 0;

		size_t off = 0;
		memcpy(msg + off, req_line, rl_len);              off += rl_len;
		memcpy(msg + off, delim_bytes, dlen);             off += dlen;
		memcpy(msg + off, clbuf, (size_t)cl_n);           off += (size_t)cl_n;
		memcpy(msg + off, body_bytes, body_len);          off += body_len;
		msg[off] = '\0';

		sip_msg_t m;
		memset(&m, 0, sizeof(m));
		m.buf = msg;
		m.len = (int)total;

		if (parse_msg(m.buf, m.len, &m) >= 0) {
			/* Drive the multipart SDP parser: this reaches
			 * parse_mixed_content -> find_sdp_line_delimiter with the
			 * attacker-controlled delimiter and a body that may end in
			 * '--', the root-cause condition. */
			parse_sdp(&m);
		}

		free_sip_msg(&m);
		free(msg);
	}

	return 0;
}