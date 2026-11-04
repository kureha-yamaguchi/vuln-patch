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

/* These two live in sdp_helpr_funcs.c and are declared via sdp internal
 * headers pulled in by sdp.h; they are the sibling H1 delimiter scanners. */
char *find_sdp_line_delimiter(char* p, char* plimit, str delimiter);
char *find_next_sdp_line_delimiter(char* p, char* plimit, str delimiter,
		char* defptr);
int get_mixed_part_delimiter(str* body, str *mp_delimiter);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	ksr_hname_init_index();
	return 0;
}

/*
 * Route taken:
 *   - Build a SIP INVITE (fixed scaffold) whose body is a fuzzer-controlled
 *     multipart/mixed body ending in '--<boundary>' with no trailing NUL.
 *   - parse_msg + parse_content_type_hdr to obtain the Content-Type header,
 *     then get_mixed_part_delimiter to parse the boundary delimiter exactly
 *     as parse_sdp would.
 *   - Drive the SAME body slice and delimiter directly into
 *     find_next_sdp_line_delimiter (H1 sibling), which no accepted harness
 *     calls standalone, then also parse_sdp for the anchored path.
 *
 * The body bytes AND the boundary are fuzzer-owned; nothing is clamped.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	/* Fixed INVITE scaffold. The fuzzer owns everything after the blank
	 * line (the multipart body) plus, via the boundary= field, part of
	 * the Content-Type. We splice fuzz bytes into the body region. */
	static const char hdr[] =
		"INVITE sip:b@h SIP/2.0\r\n"
		"Via: SIP/2.0/UDP h\r\n"
		"From: <sip:a@h>;tag=1\r\n"
		"To: <sip:b@h>\r\n"
		"Call-ID: c@h\r\n"
		"CSeq: 1 INVITE\r\n"
		"Max-Forwards: 70\r\n"
		"Content-Type: multipart/mixed;boundary=";
	/* We derive the boundary from the first few fuzz bytes, then use the
	 * remainder as the raw multipart body. */
	if (size < 2)
		return 0;

	/* Carve a short boundary token from the leading bytes (keep it simple
	 * alphanumeric-ish; the fuzzer still controls length/content). */
	size_t bnd_len = (size_t)(data[0] & 0x0f); /* 0..15 */
	if (bnd_len > size - 1)
		bnd_len = size - 1;
	const uint8_t *bnd = data + 1;
	const uint8_t *body = data + 1 + bnd_len;
	size_t body_len = size - 1 - bnd_len;

	/* Build: hdr + <boundary> + "\r\n\r\n" + body (raw fuzz bytes) */
	size_t need = (sizeof(hdr) - 1) + bnd_len + 4 + body_len;
	char *buf = (char *)malloc(need);
	if (!buf)
		return 0;

	size_t off = 0;
	memcpy(buf + off, hdr, sizeof(hdr) - 1);
	off += sizeof(hdr) - 1;
	/* sanitise boundary bytes to token chars so Content-Type stays valid,
	 * but the length is still fuzzer-chosen (empty boundary allowed) */
	for (size_t i = 0; i < bnd_len; i++) {
		unsigned char c = bnd[i];
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
					|| (c >= '0' && c <= '9')))
			c = 'b';
		buf[off++] = (char)c;
	}
	memcpy(buf + off, "\r\n\r\n", 4);
	off += 4;
	/* raw multipart body: fuzzer-owned, deliberately NOT NUL terminated */
	memcpy(buf + off, body, body_len);
	off += body_len;
	/* off == need */

	sip_msg_t msg = { };
	msg.buf = buf;
	msg.len = (int)off;

	if (parse_msg(msg.buf, msg.len, &msg) < 0)
		goto cleanup;

	/* Parse Content-Type and extract the delimiter the same way parse_sdp
	 * does, then run the H1 sibling scanner directly on the body slice. */
	if (parse_content_type_hdr(&msg) > 0 && msg.content_type != NULL) {
		str mp_delim = { 0, 0 };
		if (get_mixed_part_delimiter(&msg.content_type->body, &mp_delim) > 0) {
			str b;
			b.s = get_body(&msg);
			if (b.s != NULL) {
				b.len = msg.len - (int)(b.s - msg.buf);
				if (b.len > 0) {
					char *limit = b.s + b.len;

					/* NEW ROUTE: drive the sibling H1 delimiter
					 * scanners on the same unchecked body slice. */
					char *d1 = find_sdp_line_delimiter(b.s, limit,
							mp_delim);
					if (d1 != NULL && d1 < limit) {
						char *d2 = find_next_sdp_line_delimiter(
								d1, limit, mp_delim, limit);

						/* Oracle: any returned delimiter
						 * pointer must lie within the body
						 * slice [b.s, limit]. A pointer past
						 * the end means the scanner walked
						 * off the buffer. */
						if (d2 != NULL
							&& (d2 < b.s || d2 > limit)) {
							fprintf(stderr,
								"[oracle:delim-oob] "
								"find_next_sdp_line_delimiter "
								"returned pointer outside body\n");
							abort();
						}
						if (d1 < b.s || d1 > limit) {
							fprintf(stderr,
								"[oracle:delim-oob] "
								"find_sdp_line_delimiter "
								"returned pointer outside body\n");
							abort();
						}
					}
				}
			}
		}
	}

	/* Anchored path: the real public parse that reproduces the original
	 * crash route (parse_sdp -> parse_mixed_content -> find_sdp_line_delimiter). */
	parse_sdp(&msg);

cleanup:
	free_sip_msg(&msg);
	free(buf);
	return 0;
}