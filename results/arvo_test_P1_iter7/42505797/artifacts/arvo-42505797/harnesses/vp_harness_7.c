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

#ifndef AUDIO_STR
#define AUDIO_STR "audio"
#endif
#ifndef AUDIO_STR_LEN
#define AUDIO_STR_LEN (sizeof(AUDIO_STR)-1)
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	ksr_hname_init_index();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	sip_msg_t msg = { };

	/* Keep the reference harness bytes-to-API mapping intact: the whole
	 * buffer IS the SIP message, exactly as parse_msg/parse_sdp expect. This
	 * is what makes the recorded PoC a valid seed. */
	msg.buf = (char*)data;
	msg.len = (int)size;

	if (parse_msg(msg.buf, msg.len, &msg) < 0) {
		goto cleanup;
	}

	/* Route into the multipart/mixed delimiter scan exactly like
	 * ki_is_audio_on_hold does: parse_sdp first. This drives the same
	 * body slice through parse_mixed_content -> find_sdp_line_delimiter. */
	if (0 == parse_sdp(&msg)) {
		/* Replicate the textops ki_is_audio_on_hold traversal using the
		 * public get_sdp_session / get_sdp_stream entry points. No accepted
		 * harness combines this iteration with the parallel unbounded
		 * strncmp on sdp_stream->media.s (the H6 parallel-compare site).
		 * ki_is_audio_on_hold itself is static and cannot be called, so we
		 * drive the same parsed state and perform the same comparison. */
		int sdp_session_num = 0, sdp_stream_num;
		sdp_session_cell_t *sdp_session;
		sdp_stream_cell_t *sdp_stream;

		for (;;) {
			sdp_session = get_sdp_session(&msg, sdp_session_num);
			if (!sdp_session)
				break;
			sdp_stream_num = 0;
			for (;;) {
				sdp_stream = get_sdp_stream(&msg, sdp_session_num,
						sdp_stream_num);
				if (!sdp_stream)
					break;

				/* Same compare pattern as ki_is_audio_on_hold: this reads
				 * media.len bytes from media.s, a raw non-NUL-terminated
				 * slice of the message buffer. If media.len == AUDIO_STR_LEN
				 * but media.s sits near the end of the buffer, strncmp walks
				 * off the end the same way find_sdp_line_delimiter does. */
				if (sdp_stream->media.len == (int)AUDIO_STR_LEN &&
						sdp_stream->media.s != NULL &&
						strncmp(sdp_stream->media.s, AUDIO_STR,
								AUDIO_STR_LEN) == 0) {
					/* Touch the follow-on fields the real function reads so
					 * the same state dependence is exercised. */
					volatile int sink = 0;
					sink += sdp_stream->sendrecv_mode.len;
					sink += sdp_stream->is_on_hold;
					sink += sdp_session->sendrecv_mode.len;
					sink += sdp_session->is_on_hold;
					(void)sink;
				}

				/* Oracle: a parsed stream media token must either be empty or
				 * point inside the message buffer. A correct parser never
				 * yields a non-empty slice whose bytes lie outside the buffer
				 * it parsed. If it does, the subsequent strncmp above reads
				 * out of bounds for the same root cause. */
				if (sdp_stream->media.len > 0 && sdp_stream->media.s != NULL) {
					char *s = sdp_stream->media.s;
					char *e = s + sdp_stream->media.len;
					if (s < msg.buf || e > msg.buf + msg.len) {
						fprintf(stderr,
							"[oracle:media-oob] parsed media slice outside "
							"message buffer: s=%p e=%p buf=[%p,%p)\n",
							(void*)s, (void*)e, (void*)msg.buf,
							(void*)(msg.buf + msg.len));
						abort();
					}
				}

				sdp_stream_num++;
			}
			sdp_session_num++;
		}
	}

cleanup:
	free_sip_msg(&msg);
	return 0;
}