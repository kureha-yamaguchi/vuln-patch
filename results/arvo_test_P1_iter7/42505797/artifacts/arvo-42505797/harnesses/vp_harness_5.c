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
#include <stdio.h>
#include <string.h>

/*
 * H5: sca_call_is_held route.
 *
 * sca_call_is_held(msg) -> parse_sdp -> parse_mixed_content ->
 * find_sdp_line_delimiter -> strncmp overrun.
 *
 * The sca module function is not linked into the fuzz build, so we cannot
 * call it directly. Instead we open the SAME NEW ROUTE it would take by
 * faithfully reproducing its body: parse_sdp(msg) followed by the
 * get_sdp_session / get_sdp_stream iteration over the parsed SDP, reading
 * stream->is_on_hold exactly as sca_call_is_held does.
 *
 * That exercises the parsed-SDP accessor path (get_sdp_session /
 * get_sdp_stream) and the is_on_hold field read, which no accepted harness
 * drives. We build a multipart/mixed container in the harness so the fuzzer
 * starts inside the right dialect, and splice the fuzz bytes into the body
 * and boundary so they reach find_sdp_line_delimiter.
 */

static int init_done = 0;

/* Mirror of sca_call_is_held's post-parse iteration, driven on our msg. */
static int sca_call_is_held_local(sip_msg_t *msg)
{
	sdp_session_cell_t *session;
	sdp_stream_cell_t *stream;
	int n_sess;
	int n_str;
	int is_held = 0;
	int rc;

	rc = parse_sdp(msg);
	if(rc != 0) {
		return 0;
	}

	for(n_sess = 0, session = get_sdp_session(msg, n_sess); session != NULL;
			n_sess++, session = get_sdp_session(msg, n_sess)) {

		for(n_str = 0, stream = get_sdp_stream(msg, n_sess, n_str);
				stream != NULL;
				n_str++, stream = get_sdp_stream(msg, n_sess, n_str)) {
			if(stream->is_on_hold) {
				is_held = 1;
				goto done;
			}
		}
	}
done:
	return is_held;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if(!init_done) {
		ksr_hname_init_index();
		init_done = 1;
	}

	if(size < 1)
		return 0;

	/*
	 * Carve a boundary token from the first fuzz byte's worth of length,
	 * then let the rest of the fuzz bytes be the body. The fuzzer owns the
	 * boundary string and the terminal body bytes (including a trailing
	 * '--' sequence like the PoC), which is what controls the overrun in
	 * find_sdp_line_delimiter.
	 *
	 * Boundary length is derived from the first byte, clamped only enough
	 * to keep the container well-formed; the boundary content itself is
	 * fuzzer-controlled.
	 */
	size_t blen = (size_t)(data[0] % 8) + 1; /* 1..8 */
	const uint8_t *rest = data + 1;
	size_t rest_len = size - 1;

	if(blen > rest_len)
		blen = rest_len;
	if(blen == 0)
		blen = 1; /* must have at least something */

	const uint8_t *boundary = rest;
	size_t boundary_len = blen;
	const uint8_t *body = rest + blen;
	size_t body_len = (rest_len > blen) ? rest_len - blen : 0;

	/* Build the SIP message in-memory:
	 *   INVITE line
	 *   Content-Type: multipart/mixed;boundary=<boundary>
	 *   empty line
	 *   <body>
	 */
	static const char req_line[] =
		"INVITE sip:a@b SIP/2.0\r\n"
		"Via: SIP/2.0/UDP h\r\n"
		"From: <sip:a@b>;tag=1\r\n"
		"To: <sip:a@b>\r\n"
		"Call-ID: 1@h\r\n"
		"CSeq: 1 INVITE\r\n"
		"Content-Type: multipart/mixed;boundary=";

	static const char hdr_tail[] = "\r\n\r\n";

	size_t total = sizeof(req_line) - 1 + boundary_len
		+ sizeof(hdr_tail) - 1 + body_len + 1;

	char *buf = (char *)malloc(total);
	if(!buf)
		return 0;

	size_t off = 0;
	memcpy(buf + off, req_line, sizeof(req_line) - 1);
	off += sizeof(req_line) - 1;
	memcpy(buf + off, boundary, boundary_len);
	off += boundary_len;
	memcpy(buf + off, hdr_tail, sizeof(hdr_tail) - 1);
	off += sizeof(hdr_tail) - 1;
	if(body_len) {
		memcpy(buf + off, body, body_len);
		off += body_len;
	}
	/* NUL for safety; parser uses len, not NUL, but keep tail clean. */
	buf[off] = '\0';

	sip_msg_t msg = { 0 };
	msg.buf = buf;
	msg.len = (unsigned int)off;

	if(parse_msg(msg.buf, msg.len, &msg) < 0) {
		goto cleanup;
	}

	/* New route: the sca_call_is_held body — parse_sdp then iterate the
	 * parsed SDP via get_sdp_session / get_sdp_stream and read is_on_hold. */
	sca_call_is_held_local(&msg);

cleanup:
	free_sip_msg(&msg);
	free(buf);
	return 0;
}