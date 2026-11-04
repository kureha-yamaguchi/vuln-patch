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

/*
 * H6: ki_is_audio_on_hold route.
 *
 * Reference harness drives (data,size) straight into parse_sdp via the generic
 * parser. Here we open a NEW route into the SAME region: after a successful
 * parse_sdp, we walk the parsed SDP session/stream cells ourselves via the
 * public get_sdp_session / get_sdp_stream accessors and perform the SAME
 * unbounded media-field comparison that ki_is_audio_on_hold performs
 * (strncmp(sdp_stream->media.s, AUDIO_STR, AUDIO_STR_LEN)). That is the
 * parallel unbounded-compare pattern flagged in H6 on parsed SDP fields.
 *
 * This re-implements the *harness driving* of the public accessors (not the
 * library parse), reaching the region through get_sdp_session/get_sdp_stream
 * plus a media-field strncmp on their output -- a call path the original
 * strncmp route (inside find_sdp_line_delimiter) does not walk.
 *
 * We also add an oracle that no sanitizer performs: a str field returned by
 * the SDP accessors must have (len >= 0) and, if len > 0, s must be non-NULL.
 * A parsed cell that reports a positive length with a NULL buffer, or a
 * negative length, is an invariant violation of any correct SDP parser and
 * signals the same end-of-buffer slice miscalculation the delimiter overrun
 * stems from.
 */

#ifndef AUDIO_STR
#define AUDIO_STR "audio"
#endif
#ifndef AUDIO_STR_LEN
#define AUDIO_STR_LEN (sizeof(AUDIO_STR) - 1)
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    ksr_hname_init_index();
    return 0;
}

/* Minimal invariant check on a parsed str field. */
static void check_str_field(const str *f, const char *what) {
    if (f == NULL)
        return;
    if (f->len < 0) {
        fprintf(stderr, "[oracle:sdp-neg-len] %s has negative len %d\n",
                what, f->len);
        abort();
    }
    if (f->len > 0 && f->s == NULL) {
        fprintf(stderr, "[oracle:sdp-null-ptr] %s has len %d but NULL s\n",
                what, f->len);
        abort();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    sip_msg_t msg = { };

    if (size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: raw buffer in. */
    msg.buf = (char *)data;
    msg.len = (int)size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* Drive the SAME multipart/mixed dialect into the SDP parser. */
    if (parse_sdp(&msg) == 0) {
        int sdp_session_num = 0;
        sdp_session_cell_t *sdp_session;

        /* NEW ROUTE: walk parsed cells via public accessors and perform the
         * ki_is_audio_on_hold-style unbounded media compare ourselves, so on
         * the fixed build this route is actually explored instead of only the
         * original find_sdp_line_delimiter path. */
        for (;;) {
            int sdp_stream_num;
            sdp_stream_cell_t *sdp_stream;

            sdp_session = get_sdp_session(&msg, sdp_session_num);
            if (!sdp_session)
                break;

            check_str_field(&sdp_session->sendrecv_mode, "session.sendrecv_mode");

            sdp_stream_num = 0;
            for (;;) {
                sdp_stream = get_sdp_stream(&msg, sdp_session_num,
                                            sdp_stream_num);
                if (!sdp_stream)
                    break;

                /* invariant checks on parsed stream fields */
                check_str_field(&sdp_stream->media, "stream.media");
                check_str_field(&sdp_stream->sendrecv_mode,
                                "stream.sendrecv_mode");
                check_str_field(&sdp_stream->port, "stream.port");
                check_str_field(&sdp_stream->transport, "stream.transport");

                /* The parallel unbounded-compare pattern from H6:
                 * compare the raw, possibly-truncated media token against
                 * AUDIO_STR. The length guard matches the library's own use. */
                if (sdp_stream->media.len == (int)AUDIO_STR_LEN &&
                        sdp_stream->media.s != NULL &&
                        strncmp(sdp_stream->media.s, AUDIO_STR,
                                AUDIO_STR_LEN) == 0) {
                    /* touch on-hold state like ki_is_audio_on_hold does */
                    volatile int hold = sdp_stream->is_on_hold;
                    (void)hold;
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