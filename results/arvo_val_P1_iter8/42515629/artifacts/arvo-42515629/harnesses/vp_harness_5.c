#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/prefs.h>
#include <epan/exceptions.h>
#include <epan/packet_info.h>
#include <epan/frame_data.h>

#include <wsutil/privileges.h>
#include <wsutil/wslog.h>
#include <wiretap/wtap.h>

/*
 * H2 harness: tvb_get_utf_8_string.
 *
 * Root cause: get_utf_8_string (and its wrapper tvb_get_utf_8_string, reached
 * via proto_tree_add_item(..., ENC_UTF_8)) assumes the byte at *ptr is readable
 * for the full declared length; when the declared length extends to/past the
 * tvb end and a UTF-8 lead byte sits at the boundary, the scanner over-reads.
 *
 * Route: drive a dissector that calls proto_tree_add_item with ENC_UTF_8 over a
 * length-prefixed string field whose declared length reaches the tvb end.  We
 * build a minimal container, hand it to a real dissector via
 * call_dissector_with_data inside a proper epan_dissect_t, and let the fuzzer
 * own the string body and the length field.
 *
 * We reach tvb_get_utf_8_string through the same media-type / string-dispatch
 * machinery by dispatching the fuzz bytes to the "media_type" string dissector
 * table, which routes text payloads to dissectors using ENC_UTF_8 extraction
 * (including http-urlencoded itself and siblings).
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t urlenc_handle;
static dissector_table_t media_table;

static const nstime_t *
fuzz_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
    static nstime_t empty;
    return &empty;
}

static epan_t *
fuzz_epan_new(void)
{
    static const struct packet_provider_funcs funcs = {
        fuzz_get_frame_ts,
        NULL,
        NULL,
        NULL
    };
    return epan_new(NULL, &funcs);
}

static int
fuzz_init_once(void)
{
    static int initialized = 0;
    if (initialized)
        return 1;
    initialized = 1;

    /* Follow the stock fuzzshark init order. */
    ws_log_init("fuzzshark", NULL);

    init_process_policies();

    /* wiretap must be initialised before epan_init so the encapsulation
     * table exists when proto_register_frame runs. */
    wtap_init(FALSE);

    if (!epan_init(NULL, NULL, FALSE)) {
        return 0;
    }

    epan_load_settings();

    /* Apply default prefs. */
    prefs_apply_all();

    fuzz_epan = fuzz_epan_new();
    fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

    /* Resolve the http-urlencoded dissector directly: it is the PoC's own
     * UTF-8 extraction path and a direct, reliable route into the region. */
    urlenc_handle = find_dissector("urlencoded");

    /* The media_type string dissector table dispatches by content-type string
     * (same table that selects http-urlencoded and text/* decoders that use
     * ENC_UTF_8 string extraction). */
    media_table = find_dissector_table("media_type");

    return (fuzz_edt != NULL);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!fuzz_init_once())
        return 0;

    if (size < 1)
        return 0;

    /*
     * Carve: first byte selects which content-type string to dispatch under;
     * the remainder is the raw payload body that becomes the tvb the string
     * dissector decodes with ENC_UTF_8.  Give the fuzzer the whole payload so
     * it can place a UTF-8 lead byte at the very end.
     */
    guint8 sel = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    static const char *ctypes[] = {
        "application/x-www-form-urlencoded",
        "text/plain",
        "text/html",
        "application/json",
        "text/xml",
        "application/xml",
    };
    const char *ctype = ctypes[sel % (sizeof(ctypes) / sizeof(ctypes[0]))];

    /* Build a real tvb backed by our own buffer.  The epan_dissect object owns
     * the dissection scope; we must not free the tvb while the library holds
     * references during dissection. */
    tvbuff_t *tvb = tvb_new_real_data(payload, (guint)payload_len, (guint)payload_len);
    if (tvb == NULL)
        return 0;

    /* Reset the dissect object between runs (valid: it was created with
     * epan_dissect_new and belongs to us). */
    epan_dissect_reset(fuzz_edt);

    /* Minimal packet_info setup is done by epan; we drive the string-dispatch
     * directly.  Use TRY/ENDTRY so dissector exceptions (bounds errors raised
     * legitimately) don't propagate out as harness crashes. */
    volatile gboolean dispatched = FALSE;

    TRY {
        /* Attach the tvb as a data source so proto_tree_add_item works. */
        add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz payload");

        /* Set up pinfo minimally. */
        fuzz_edt->pi.can_desegment = 0;
        fuzz_edt->pi.fd = NULL;

        if (media_table != NULL) {
            /* Route via the media-type string table: this reaches the same
             * string-dispatch -> UTF-8 extraction region as the PoC, but
             * through tvb_get_utf_8_string in text/plain style decoders. */
            int r = dissector_try_string(media_table, ctype, tvb,
                                          &fuzz_edt->pi, fuzz_edt->tree, NULL);
            if (r > 0)
                dispatched = TRUE;
        }

        /* Also drive http-urlencoded directly, which exercises the value
         * branch (get_form_key_value('&') -> get_utf_8_string) that the PoC
         * hits; a value ending in a lead byte over-reads separately. */
        if (!dispatched && urlenc_handle != NULL) {
            call_dissector_with_data(urlenc_handle, tvb,
                                     &fuzz_edt->pi, fuzz_edt->tree, NULL);
        }
    }
    CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
        /* Legitimate dissector-raised exceptions: swallow, not a defect. */
    }
    ENDTRY;

    return 0;
}