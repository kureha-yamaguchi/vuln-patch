#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/packet_info.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/epan_dissect.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/charsets.h>
#include <epan/wmem_scopes.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/wslog.h>

/* -------------------------------------------------------------------------
 * One-time initialization of the epan/dissector machinery.
 * ------------------------------------------------------------------------- */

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

static int            g_initialized = 0;
static dissector_handle_t g_urlencoded_handle = NULL;
static dissector_table_t  g_media_type_table = NULL;

static void
fuzz_init_once(void)
{
    if (g_initialized)
        return;
    g_initialized = 1;

    ws_log_init("fuzzshark", NULL);

    /* We don't need the program dir for this harness; ignore failures. */
    init_process_policies();

    if (!epan_init(NULL, NULL, FALSE)) {
        fprintf(stderr, "epan_init failed\n");
        exit(2);
    }

    epan_load_settings();

    /* Apply default prefs. */
    prefs_apply_all();

    timestamp_set_type(TS_RELATIVE);
    timestamp_set_precision(TS_PREC_AUTO);
    timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

    /* Grab handles into the region we care about. */
    g_urlencoded_handle = find_dissector("urlencoded");
    g_media_type_table  = find_dissector_table("media_type");
}

/* -------------------------------------------------------------------------
 * Build a minimal packet_info + tvb and drive the urlencoded dissector
 * directly, which calls get_utf_8_string() -- the crash region.
 * ------------------------------------------------------------------------- */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_init_once();

    if (size == 0)
        return 0;

    /* Keep the PoC bytes-to-API mapping simple and faithful: the whole
     * input buffer becomes the tvb payload handed to the dissector, which
     * mirrors how fuzzshark feeds a single media_type payload into the
     * http-urlencoded dissector (match_string = media_type). */

    epan_t *session = fuzz_epan_new();
    if (session == NULL)
        return 0;

    epan_dissect_t *edt = epan_dissect_new(session, TRUE, TRUE);

    /* Copy input so the tvb owns a stable buffer. */
    guint8 *buf = (guint8 *) g_malloc(size);
    memcpy(buf, data, size);

    volatile gboolean threw = FALSE;

    TRY {
        tvbuff_t *tvb = tvb_new_real_data(buf, (guint) size, (gint) size);

        /* Primary anchor: run the urlencoded dissector directly via the
         * media_type dissector table, exactly the call path named in the
         * crash report (dissector_try_string -> call_dissector_work ->
         * dissect_form_urlencoded -> get_utf_8_string). */
        if (g_media_type_table != NULL) {
            /* First byte of the input selects which media subtype string
             * we try, letting the fuzzer explore sibling table entries. */
            const char *media_names[] = {
                "application/x-www-form-urlencoded",
                "text/plain",
                "application/octet-stream",
                "application/json",
            };
            const char *media = media_names[data[0] % (sizeof(media_names)/sizeof(media_names[0]))];

            dissector_try_string(g_media_type_table, media, tvb,
                                 &edt->pi, edt->tree, NULL);
        }

        /* Sibling entry point: call the urlencoded handle directly, with
         * NULL match_string so the data_name / message_info path is taken.
         * This reaches dissect_form_urlencoded -> get_utf_8_string by a
         * different route (call_dissector_only). */
        if (g_urlencoded_handle != NULL) {
            edt->pi.match_string = NULL;
            call_dissector_only(g_urlencoded_handle, tvb,
                                &edt->pi, edt->tree, NULL);
        }

        /* Explore the raw UTF-8 decoder directly as well: this is the
         * exact function that overflows. Vary length relative to buffer
         * so truncated multibyte sequences at the boundary are exercised. */
        {
            gint len = (gint) size;
            get_utf_8_string(edt->pi.pool, buf, len);
            if (len > 0)
                get_utf_8_string(edt->pi.pool, buf, len - 1);
            /* Length larger than available bytes stresses the loop's
             * assumption that 'length' bounds readable memory. */
            get_utf_8_string(edt->pi.pool, buf, len + 1);
        }
    }
    CATCH_ALL {
        threw = TRUE;
    }
    ENDTRY;

    (void) threw;

    epan_dissect_free(edt);
    epan_free(session);
    g_free(buf);

    return 0;
}