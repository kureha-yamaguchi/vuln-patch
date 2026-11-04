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

/* Prototypes of real project functions (same signatures as in the sources). */
char *get_sdp_hdr_field(char *buf, char *end, struct hdr_field *hdr);
char *eat_line(char *buffer, unsigned int len);
char *decode_mime_type(char *const start, const char *const end,
		unsigned int *const mime_type);
void *ser_memmem(const void *b1, const void *b2, size_t len1, size_t len2);
char *find_first_sdp_line(char *pstart, char *plimit, char linechar,
		char *defptr);
char *find_next_sdp_line(char *p, char *plimit, char linechar, char *defptr);
int get_mixed_part_delimiter(str *body, str *mp_delimiter);
void free_sdp(sdp_info_t **_sdp);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	ksr_hname_init_index();
	return 0;
}

/* Bounds-safe search for "--<delim>" starting at p, never reading past lim. */
static char *safe_find_delim(char *p, char *lim, str d)
{
	while (p < lim) {
		char *c = (char *)ser_memmem(p, "--", (size_t)(lim - p), 2);
		if (c == NULL)
			return NULL;
		if ((lim - (c + 2)) >= d.len && memcmp(c + 2, d.s, d.len) == 0)
			return c;
		p = c + 2;
	}
	return NULL;
}

/* Drive the per-part header / sdp-line helpers over one multipart section. */
static void walk_part(char *p, char *pend)
{
	struct hdr_field hf;
	char *rest;
	int it;

	if (p >= pend)
		return;
	rest = eat_line(p, (unsigned int)(pend - p));
	if (rest == NULL || rest > pend)
		return;
	for (it = 0; it < 64 && rest < pend; it++) {
		memset(&hf, 0, sizeof(hf));
		char *nr = get_sdp_hdr_field(rest, pend, &hf);
		if (nr == NULL || nr == rest)
			break;
		rest = nr;
		if (hf.type == HDR_EOH_T || hf.type == HDR_ERROR_T)
			break;
		if (hf.type == HDR_CONTENTTYPE_T && hf.body.s && hf.body.len > 0) {
			unsigned int m = 0;
			decode_mime_type(hf.body.s, hf.body.s + hf.body.len, &m);
		}
	}
	if (rest >= pend)
		return;
	char *ml = find_first_sdp_line(rest, pend, 'm', NULL);
	for (it = 0; ml && it < 32; it++) {
		char *nx = find_next_sdp_line(ml, pend, 'm', NULL);
		if (nx == NULL || nx <= ml)
			break;
		ml = nx;
	}
	find_first_sdp_line(rest, pend, 'c', NULL);
	find_first_sdp_line(rest, pend, 'v', NULL);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	sip_msg_t msg = { };
	msg.buf = (char *)data;
	msg.len = size;

	if (parse_msg(msg.buf, msg.len, &msg) < 0)
		goto cleanup;

	/* New route: decode Content-Type ourselves and walk the multipart body
	 * with the per-part helpers before the anchored parse_sdp call. */
	{
		char *bs = get_body(&msg);
		if (bs != NULL && parse_content_type_hdr(&msg) > 0
				&& msg.content_type != NULL
				&& msg.content_type->body.s != NULL
				&& msg.content_type->body.len > 0) {
			unsigned int mime = 0;
			str ct = msg.content_type->body;
			decode_mime_type(ct.s, ct.s + ct.len, &mime);
			int blen = msg.len - (int)(bs - msg.buf);
			str delim;
			if (blen > 0 && get_mixed_part_delimiter(&ct, &delim) > 0
					&& delim.s && delim.len > 0) {
				char *lim = bs + blen;
				char *d1 = safe_find_delim(bs, lim, delim);
				int parts = 0;
				while (d1 && parts < 16) {
					char *ps = d1 + 2 + delim.len;
					char *d2 = safe_find_delim(ps, lim, delim);
					char *pe = d2 ? d2 : lim;
					walk_part(ps, pe);
					d1 = d2;
					parts++;
				}
			}
		}
	}

	/* Anchored call. */
	int res1 = parse_sdp(&msg);

	if (res1 == 0 && msg.body != NULL) {
		sdp_info_t *sdp = (sdp_info_t *)msg.body;
		if (sdp->raw_sdp.s != NULL) {
			if (sdp->raw_sdp.len < 0
					|| sdp->raw_sdp.s < msg.buf
					|| sdp->raw_sdp.s + sdp->raw_sdp.len > msg.buf + msg.len) {
				fprintf(stderr, "[oracle:raw_sdp_bounds] raw_sdp outside msg"
						" buffer (len=%d)\n", sdp->raw_sdp.len);
				abort();
			}
		}
		/* Re-entrant use: free the parsed sdp and parse again. */
		free_sdp((sdp_info_t **)(void *)&msg.body);
		msg.body = NULL;
		int res2 = parse_sdp(&msg);
		if (res2 != res1) {
			fprintf(stderr, "[oracle:sdp_reparse] parse_sdp %d then %d\n",
					res1, res2);
			abort();
		}
	}

	parse_headers(&msg, HDR_TO_F, 0);
	parse_to_header(&msg);

cleanup:
	free_sip_msg(&msg);
	return 0;
}