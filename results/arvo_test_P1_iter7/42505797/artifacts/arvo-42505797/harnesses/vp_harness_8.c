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

/* mirror textops AUDIO_STR semantics without re-implementing the module fn */
#define H6_AUDIO_STR "audio"
#define H6_AUDIO_STR_LEN 5

static int inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!inited) {
        ksr_hname_init_index();
        inited = 1;
    }

    if (size == 0)
        return 0;

    /* Reference-harness bytes-to-API mapping: the raw (data,size) IS the
     * SIP message buffer. Keep that exactly so the recorded PoC remains a
     * valid seed; the fuzzer mutates the Content-Type boundary and the
     * terminal '--' of the multipart body. */
    sip_msg_t msg = { };
    msg.buf = (char *)data;
    msg.len = (int)size;

    if (parse_msg(msg.buf, msg.len, &msg) < 0) {
        goto cleanup;
    }

    /* NEW ROUTE: replicate the ki_is_audio_on_hold path (textops H6):
     * parse_sdp -> (multipart/mixed) parse_mixed_content -> find_sdp_line_delimiter,
     * then walk sessions/streams the way ki_is_audio_on_hold does and run the
     * parallel strncmp-on-media pattern, but guarded by a provenance oracle
     * that no sanitizer performs. */
    if (parse_sdp(&msg) == 0) {
        int sess_num = 0;
        sdp_session_cell_t *sess;
        char *buf_start = msg.buf;
        char *buf_end = msg.buf + msg.len;

        for (;;) {
            sess = get_sdp_session(&msg, sess_num);
            if (!sess)
                break;

            int stream_num = 0;
            sdp_stream_cell_t *stream;
            for (;;) {
                stream = get_sdp_stream(&msg, sess_num, stream_num);
                if (!stream)
                    break;

                /* ORACLE: every parsed field must point inside the message
                 * buffer that produced it. The crash's root cause is parsed
                 * slices (delimiter, media token) assumed to have N readable
                 * bytes without checking they sit within [buf_start, buf_end).
                 * If media.len > 0 but its bytes are not fully contained in
                 * the buffer, the strncmp below (and the identical one inside
                 * ki_is_audio_on_hold) reads out of bounds. Flag it before
                 * the read happens. */
                if (stream->media.len > 0 && stream->media.s != NULL) {
                    char *m_s = stream->media.s;
                    char *m_e = stream->media.s + stream->media.len;
                    if (m_s < buf_start || m_e > buf_end || m_e < m_s) {
                        fprintf(stderr,
                            "[oracle:media-oob] parsed media slice "
                            "[%p,%p) escapes msg buffer [%p,%p) len=%d\n",
                            (void *)m_s, (void *)m_e,
                            (void *)buf_start, (void *)buf_end,
                            stream->media.len);
                        abort();
                    }
                }

                /* Same strncmp-on-media comparison ki_is_audio_on_hold runs.
                 * Reached only after the provenance oracle confirms it is
                 * safe, so a genuine overrun here means the parsed length and
                 * the buffer extent disagree in a way the oracle missed. */
                if (stream->media.len == H6_AUDIO_STR_LEN &&
                    stream->media.s != NULL &&
                    strncmp(stream->media.s, H6_AUDIO_STR,
                            H6_AUDIO_STR_LEN) == 0) {
                    /* touch the on-hold state exactly like the module fn */
                    volatile int hold = stream->is_on_hold;
                    (void)hold;
                    volatile int srm = stream->sendrecv_mode.len;
                    (void)srm;
                }

                stream_num++;
            }
            sess_num++;
        }
    }

cleanup:
    free_sip_msg(&msg);
    return 0;
}