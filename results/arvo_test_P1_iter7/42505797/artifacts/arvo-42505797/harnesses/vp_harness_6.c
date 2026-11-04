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
 * H5 route: drive a multipart/mixed SIP message into sca_call_is_held(),
 * which calls parse_sdp() -> parse_mixed_content() -> find_sdp_line_delimiter().
 *
 * sca_call_is_held is internal to the sca module and not linkable from this
 * fuzz target, so we reproduce its exact reachable path through parse_sdp()
 * followed by the same get_sdp_session()/get_sdp_stream() + stream->is_on_hold
 * walk it performs. This exercises the sca-style consumption of parsed SDP
 * (a route no accepted harness takes) while reaching the same vulnerable
 * delimiter scan through the multipart/mixed dialect.
 *
 * We BUILD the container here: a minimal SIP request with a
 * Content-Type: multipart/mixed;boundary=<fuzzed> header and a body whose
 * tail is controlled by the fuzzer (so it can end in "--<boundary>" and
 * overrun past plimit). The boundary bytes and the body tail are carved
 * from (data, size) and handed to the fuzzer in full.
 */

static int initialized = 0;

/* Mimic sca_call_is_held's post-parse SDP walk using public accessors. */
static int sca_like_walk(sip_msg_t *msg)
{
	sdp_session_cell_t *session;
	sdp_stream_cell_t *stream;
	int n_sess, n_str;
	int is_held = 0;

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
	if(!initialized) {
		ksr_hname_init_index();
		initialized = 1;
	}

	/* Need at least 1 boundary byte and 1 body byte to be meaningful. */
	if(size < 2)
		return 0;

	/* Carve: first byte selects the boundary length, remainder split
	 * between boundary bytes and body tail bytes. Give the fuzzer the
	 * whole range for both. */
	size_t avail = size - 1;
	const uint8_t *rest = data + 1;

	/* boundary length in [1 .. min(32, avail-1)] so at least 1 body byte
	 * remains. */
	size_t max_blen = avail - 1;
	if(max_blen > 32)
		max_blen = 32;
	if(max_blen < 1)
		return 0;

	size_t blen = ((size_t)data[0] % max_blen) + 1; /* 1..max_blen */

	const uint8_t *bptr = rest;
	const uint8_t *body_tail = rest + blen;
	size_t body_tail_len = avail - blen;

	/* Build the SIP message in a heap buffer we own and keep for the
	 * lifetime of the parse (we only free it after all parsing). */
	static const char *req_head =
		"INVITE sip:a@b SIP/2.0\r\n"
		"Via: SIP/2.0/UDP h\r\n"
		"From: <sip:a@b>;tag=1\r\n"
		"To: <sip:c@d>\r\n"
		"Call-ID: 1@h\r\n"
		"CSeq: 1 INVITE\r\n"
		"Content-Type: multipart/mixed;boundary=";

	size_t head_len = strlen(req_head);

	/* Compose: head + boundary + "\r\n\r\n" + body_tail */
	const char *sep = "\r\n\r\n";
	size_t sep_len = 4;

	size_t total = head_len + blen + sep_len + body_tail_len;
	char *buf = (char *)malloc(total);
	if(!buf)
		return 0;

	size_t off = 0;
	memcpy(buf + off, req_head, head_len);
	off += head_len;
	memcpy(buf + off, bptr, blen);
	off += blen;
	memcpy(buf + off, sep, sep_len);
	off += sep_len;
	if(body_tail_len > 0) {
		memcpy(buf + off, body_tail, body_tail_len);
		off += body_tail_len;
	}

	sip_msg_t msg = {0};
	msg.buf = buf;
	msg.len = (int)total;

	if(parse_msg(msg.buf, msg.len, &msg) < 0) {
		goto cleanup;
	}

	/* Reproduce sca_call_is_held's sequence: parse_sdp then the SDP walk. */
	if(parse_sdp(&msg) == 0) {
		(void)sca_like_walk(&msg);
	}

cleanup:
	free_sip_msg(&msg);
	free(buf);
	return 0;
}