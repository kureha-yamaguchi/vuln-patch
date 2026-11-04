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

/* Declarations for SDP line/field helpers that are NOT called by any
 * accepted harness. These live in src/core/parser/sdp/sdp_helpr_funcs.c
 * and are declared in the project's SDP helper header, reached through
 * the sdp.h include chain. They all operate on a raw str body slice and
 * rely on body->len bounding the readable memory -- the same root-cause
 * assumption that find_sdp_line_delimiter violates. */
char *find_sdp_line(char *p, char *plimit, char linechar);
char *find_next_sdp_line(char *p, char *plimit, char linechar, char *defptr);
char *find_first_sdp_line(char *pstart, char *plimit, char linechar, char *defptr);
int extract_mediaip(str *body, str *mediaip, int *pf, char *line);
int extract_media_attr(str *body, str *mediamedia, str *mediaport,
		str *mediatransport, str *mediapayload, int *is_rtp);
int extract_sess_version(str *oline, str *sess_version);
int extract_bwidth(str *body, str *bwtype, str *bwwitdth);
int extract_ptime(str *body, str *ptime);
int extract_rtcp(str *body, str *rtcp);
int extract_sendrecv_mode(str *body, str *sendrecv_mode, int *is_on_hold);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	ksr_hname_init_index();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if(size < 2)
		return 0;

	/* Keep the PoC bytes-to-API mapping: the raw fuzz bytes become the
	 * body slice, exactly as parse_sdp would hand a non-NUL-terminated
	 * message-buffer slice to the SDP line/field helpers. We carve the
	 * body WITHOUT a trailing NUL into a heap buffer so ASan has a hard
	 * redzone immediately after body.len bytes -- this is what exposes
	 * any helper that reads past body->len (the same assumption as the
	 * terminal '--' overrun in find_sdp_line_delimiter). */
	char *buf = (char *)malloc(size);
	if(!buf)
		return 0;
	memcpy(buf, data, size);

	str body;
	body.s = buf;
	body.len = (int)size;

	char *plimit = buf + size;

	/* Route 1: line scanning helpers over the raw slice. These walk from
	 * p to plimit looking for linechar; a body whose contents push the
	 * scan to the final byte with no terminator exercises the same
	 * end-of-buffer read as the delimiter scan, but at a different frame
	 * (find_sdp_line / find_next_sdp_line / find_first_sdp_line), none of
	 * which any accepted harness drives. */
	{
		char linechar = (char)data[0];
		char *l = find_first_sdp_line(buf, plimit, linechar, NULL);
		if(l && l < plimit) {
			char *n = find_next_sdp_line(l, plimit, linechar, NULL);
			(void)n;
		}
		char *m = find_sdp_line(buf, plimit, 'm');
		(void)m;
	}

	/* Route 2: field extractors over the raw slice. Each of these reads
	 * body->s[...] bounded only by body->len, assuming the token it is
	 * scanning fits inside the slice -- the same unbounded-read pattern
	 * that the strncmp in find_sdp_line_delimiter embodies, but reached
	 * through public per-field parsers the fix did not touch. We give the
	 * fuzzer the whole range for the slice and do not clamp lengths. */
	{
		str mediaip = {0, 0};
		int pf = 0;
		str local = body;
		/* 'line' is the expected prefix char the extractor looks for;
		 * drive it from the input so mutations can land on/off it. */
		extract_mediaip(&local, &mediaip, &pf, "c=");
	}
	{
		str local = body;
		str media = {0, 0}, port = {0, 0}, transport = {0, 0};
		str payload = {0, 0};
		int is_rtp = 0;
		extract_media_attr(&local, &media, &port, &transport, &payload,
				&is_rtp);
	}
	{
		str local = body;
		str sess_version = {0, 0};
		extract_sess_version(&local, &sess_version);
	}
	{
		str local = body;
		str bwtype = {0, 0}, bwwidth = {0, 0};
		extract_bwidth(&local, &bwtype, &bwwidth);
	}
	{
		str local = body;
		str ptime = {0, 0};
		extract_ptime(&local, &ptime);
	}
	{
		str local = body;
		str rtcp = {0, 0};
		extract_rtcp(&local, &rtcp);
	}
	{
		str local = body;
		str mode = {0, 0};
		int on_hold = 0;
		extract_sendrecv_mode(&local, &mode, &on_hold);
	}

	free(buf);
	return 0;
}