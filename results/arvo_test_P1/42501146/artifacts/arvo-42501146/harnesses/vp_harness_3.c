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

/* build_sip_msg_from_buf is a public entry point in msg_translator that
 * parses a raw buffer into a sip_msg.  It is declared via the core headers
 * pulled in transitively above (msg_translator.h). */
extern int build_sip_msg_from_buf(struct sip_msg *msg, char *buf, int len,
		unsigned int id);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	ksr_hname_init_index();
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > 65535) {
		return 0;
	}

	/* Copy the fuzzed bytes verbatim into a mutable, NUL-terminated buffer.
	 * Same bytes-to-API mapping as the reference harness: the raw SIP message
	 * is (data, size) with no re-encoding, so the recorded PoC remains valid. */
	char *buf = (char *)malloc(size + 1);
	if (!buf) {
		return 0;
	}
	memcpy(buf, data, size);
	buf[size] = '\0';

	/* NEW ROUTE: drive the same bytes through build_sip_msg_from_buf, a
	 * public entry point that internally calls parse_msg -> parse_headers ->
	 * get_hdr_field -> parse_content_length.  This reaches the crash region
	 * along the msg_translator caller chain that no accepted harness walks. */
	struct sip_msg msg;
	memset(&msg, 0, sizeof(msg));

	int rc = build_sip_msg_from_buf(&msg, buf, (int)size, 0);

	if (rc == 0) {
		/* Force all remaining header fields to be parsed through the same
		 * region, so Content-Length (and siblings) get driven even if the
		 * first-Via scan stopped early. */
		parse_headers(&msg, HDR_EOH_F, 0);

		/* Metamorphic / consistency oracle on parse_content_length output.
		 * If the message carried a Content-Length header that parsed cleanly,
		 * its stored integer value (hdr->parsed) must be non-negative and must
		 * be reproducible by re-scanning the stored header body as a plain
		 * decimal.  Any correct implementation agrees on this; a fix that
		 * merely clamps/truncates the overflow path without fixing the value
		 * would disagree. */
		if (msg.content_length != NULL
				&& msg.content_length->type == HDR_CONTENTLENGTH_T) {
			long parsed_val = (long)(msg.content_length->parsed);

			/* Independently sum the leading decimal digits found in the
			 * header body, mirroring parse_content_length's own loop but
			 * strictly bounded by body.len. */
			long recomputed = 0;
			int saw_digit = 0;
			int i;
			char *b = msg.content_length->body.s;
			int blen = msg.content_length->body.len;
			if (b != NULL && blen > 0) {
				/* skip leading whitespace */
				i = 0;
				while (i < blen && (b[i] == ' ' || b[i] == '\t')) {
					i++;
				}
				while (i < blen && b[i] >= '0' && b[i] <= '9') {
					recomputed = recomputed * 10 + (b[i] - '0');
					saw_digit = 1;
					i++;
				}
			}

			if (saw_digit) {
				/* Both sides use the same int arithmetic, so they must match
				 * exactly for a well-formed, in-range Content-Length. */
				if ((long)(int)recomputed == recomputed
						&& parsed_val != recomputed) {
					fprintf(stderr,
						"[oracle:content_length_value] parse_content_length "
						"stored %ld but header body decodes to %ld\n",
						parsed_val, recomputed);
					abort();
				}
				/* A parsed Content-Length must not be negative. */
				if (parsed_val < 0) {
					fprintf(stderr,
						"[oracle:content_length_sign] parse_content_length "
						"stored negative value %ld\n", parsed_val);
					abort();
				}
			}
		}
	}

	free_sip_msg(&msg);
	free(buf);
	return 0;
}