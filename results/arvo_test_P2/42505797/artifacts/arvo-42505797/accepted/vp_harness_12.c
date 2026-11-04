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

/* Declarations for helper functions in the touched region that are not
 * necessarily pulled in by the public sdp.h but are real project symbols. */
char *find_sdp_line_delimiter(char *p, char *plimit, str delimiter);
char *find_next_sdp_line_delimiter(char *p, char *plimit, str delimiter, char *defptr);
char *find_sdp_line(char *p, char *plimit, char linechar);
char *find_next_sdp_line(char *p, char *plimit, char linechar, char *defptr);
char *find_first_sdp_line(char *pstart, char *plimit, char linechar, char *defptr);
char *get_sdp_hdr_field(char *buf, char *end, struct hdr_field *hdr);
char *decode_mime_type(char *const start, const char *const end,
		unsigned int *const mime_type);
int extract_mediaip(str *body, str *mediaip, int *pf, char *line);
int extract_media_attr(str *body, str *mediamedia, str *mediaport,
		str *mediatransport, str *mediapayload, int *is_rtp);
int extract_bwidth(str *body, str *bwtype, str *bwwitdth);
int extract_ptime(str *body, str *ptime);
int extract_rtcp(str *body, str *rtcp);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	ksr_hname_init_index();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if(size < 4)
		return 0;

	/* Carve a delimiter length from the first byte, bounded sanely. */
	size_t dlen = data[0] & 0x1f; /* 0..31 */
	/* The remainder of the input is the "body" we scan, exactly as the
	 * PoC's bytes become the SDP body when fed through parse_sdp — here
	 * we pass the same raw bytes directly into the delimiter scanner,
	 * a different entry point into the touched region. */

	/* Build a NUL-terminated copy of the body region (bytes after the
	 * first) — never assume data is NUL-terminated. */
	size_t blen = size - 1;
	char *buf = (char *)malloc(blen + 1);
	if(!buf)
		return 0;
	memcpy(buf, data + 1, blen);
	buf[blen] = '\0';

	char *bstart = buf;
	char *blimit = buf + blen;

	/* Derive delimiter string from a slice of the body so mutations of
	 * the PoC (which carries 'boundary=' bytes) can steer matches. */
	str delimiter;
	if(dlen > blen)
		dlen = blen;
	delimiter.s = buf;
	delimiter.len = (int)dlen;

	/* Route 1: direct call into find_sdp_line_delimiter — the touched
	 * function — with a body/delimiter pair carved independently of the
	 * parse_sdp framing. This reaches strncmp along a path that does not
	 * go through parse_mixed_content / get_mixed_part_delimiter. */
	char *d1 = find_sdp_line_delimiter(bstart, blimit, delimiter);

	/* Oracle: any pointer returned by the scanner must lie within the
	 * body buffer [bstart, blimit). A correct implementation never hands
	 * back an out-of-range pointer. This catches a fix that merely
	 * suppressed the crash symptom but still mis-tracks the limit. */
	if(d1 != NULL) {
		if(d1 < bstart || d1 >= blimit) {
			fprintf(stderr,
				"[oracle:sdp_delim_range] find_sdp_line_delimiter "
				"returned out-of-range pointer\n");
			abort();
		}

		/* Route 2: chain into find_next_sdp_line_delimiter from the
		 * result, exercising the sibling scanner with a live offset. */
		char *d2 = find_next_sdp_line_delimiter(d1, blimit, delimiter, blimit);
		if(d2 != NULL && (d2 < bstart || d2 > blimit)) {
			fprintf(stderr,
				"[oracle:sdp_next_delim_range] "
				"find_next_sdp_line_delimiter out-of-range\n");
			abort();
		}

		/* Route 3: parse an SDP header field from the region between
		 * delimiters, driving get_sdp_hdr_field / decode_mime_type. */
		char *hstart = d1 + 2 + delimiter.len;
		if(hstart < blimit) {
			struct hdr_field hf;
			memset(&hf, 0, sizeof(hf));
			char *hend = (d2 && d2 <= blimit) ? d2 : blimit;
			char *r = get_sdp_hdr_field(hstart, hend, &hf);
			if(r != NULL && hf.type == HDR_CONTENTTYPE_T
					&& hf.body.s != NULL && hf.body.len > 0) {
				unsigned int mime = 0;
				decode_mime_type(hf.body.s, hf.body.s + hf.body.len, &mime);
			}
		}
	}

	/* Route 4: line-oriented scanners over the same body, reaching the
	 * find_sdp_line family (uncovered) and extraction helpers. */
	char *mline = find_first_sdp_line(bstart, blimit, 'm', NULL);
	if(mline != NULL && mline >= bstart && mline < blimit) {
		str mbody;
		mbody.s = mline;
		mbody.len = (int)(blimit - mline);
		str media, port, transport, payload;
		int is_rtp = 0;
		memset(&media, 0, sizeof(media));
		memset(&port, 0, sizeof(port));
		memset(&transport, 0, sizeof(transport));
		memset(&payload, 0, sizeof(payload));
		extract_media_attr(&mbody, &media, &port, &transport, &payload, &is_rtp);

		char *nline = find_next_sdp_line(mline, blimit, 'm', blimit);
		(void)nline;
	}

	char *cline = find_sdp_line(bstart, blimit, 'c');
	if(cline != NULL && cline >= bstart && cline < blimit) {
		str cbody;
		cbody.s = cline;
		cbody.len = (int)(blimit - cline);
		str mediaip;
		int pf = 0;
		memset(&mediaip, 0, sizeof(mediaip));
		extract_mediaip(&cbody, &mediaip, &pf, (char *)"c=");
	}

	char *bwl = find_sdp_line(bstart, blimit, 'b');
	if(bwl != NULL && bwl >= bstart && bwl < blimit) {
		str bbody;
		bbody.s = bwl;
		bbody.len = (int)(blimit - bwl);
		str bwtype, bwwidth, ptime, rtcp;
		memset(&bwtype, 0, sizeof(bwtype));
		memset(&bwwidth, 0, sizeof(bwwidth));
		memset(&ptime, 0, sizeof(ptime));
		memset(&rtcp, 0, sizeof(rtcp));
		extract_bwidth(&bbody, &bwtype, &bwwidth);
		extract_ptime(&bbody, &ptime);
		extract_rtcp(&bbody, &rtcp);
	}

	free(buf);
	return 0;
}