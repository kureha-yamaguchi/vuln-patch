#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/column-info.h>
#include <epan/packet.h>
#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>
#include <wiretap/wtap.h>

static int g_initialized = 0;
static epan_t *g_epan;

static const nstime_t *
get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
    static nstime_t empty;
    return &empty;
}

static epan_t *
make_epan(void)
{
    static const struct packet_provider_funcs funcs = {
        get_frame_ts, NULL, NULL, NULL
    };
    return epan_new(NULL, &funcs);
}

static void
ensure_init(void)
{
    if (g_initialized)
        return;
    g_initialized = 1;

    init_process_policies();

    timestamp_set_type(TS_RELATIVE);
    timestamp_set_precision(TS_PREC_AUTO);
    timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

    /* Minimal epan init; no wslua, no plugins needed for dissector table dispatch */
    if (!epan_init(NULL, NULL, FALSE)) {
        return;
    }

    /* Load default preferences */
    prefs_apply_all();

    g_epan = make_epan();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();
    if (g_epan == NULL)
        return 0;
    if (size < 1)
        return 0;

    /*
     * H2 route: reach tvb_get_utf_8_string / get_utf_8_string through the
     * media-type string dissector table (the SAME table that selects
     * http-urlencoded in the PoC), but entered directly via
     * dissector_try_string rather than through the WSP scaffold.
     *
     * We carve a short media-type name from the leading bytes of the fuzz
     * input (so libFuzzer can steer which string decoder runs, including
     * media types whose dissectors use proto_tree_add_item(..., ENC_UTF_8)
     * over a to-end length field), and feed the remainder as the raw tvb
     * body whose trailing bytes the fuzzer owns (a UTF-8 lead byte at the
     * tail is what violates the "readable for full length" assumption).
     *
     * Byte layout carved from (data,size):
     *   data[0]            = media-name length N (clamped to a small cap)
     *   data[1 .. 1+N-1]   = media-type string (NUL-terminated copy)
     *   data[1+N .. end]   = payload bytes -> tvb body
     * If there aren't enough bytes for a name we fall back to a fixed set
     * of candidate media strings so even the raw PoC body still dispatches.
     */

    static const char *fallback_names[] = {
        "application/x-www-form-urlencoded",
        "text/plain",
        "application/json",
        "application/xml",
        "text/xml",
    };

    guint8 name_len = data[0];
    if (name_len > 40)
        name_len = 40;

    const uint8_t *payload;
    size_t payload_len;
    char namebuf[48];
    const char *media_name;

    if ((size_t)(1 + name_len) <= size && name_len > 0) {
        memcpy(namebuf, data + 1, name_len);
        namebuf[name_len] = '\0';
        media_name = namebuf;
        payload = data + 1 + name_len;
        payload_len = size - 1 - name_len;
    } else {
        media_name = fallback_names[data[0] % (sizeof(fallback_names) / sizeof(fallback_names[0]))];
        payload = data + 1;
        payload_len = size - 1;
    }

    dissector_table_t media_table = find_dissector_table("media_type");
    if (media_table == NULL)
        return 0;

    /* Set up a dissection context so tvb allocation / exceptions work. */
    epan_dissect_t *edt = epan_dissect_new(g_epan, TRUE, TRUE);
    if (edt == NULL)
        return 0;

    volatile gboolean threw = FALSE;

    TRY {
        /*
         * Build a tvb directly from the payload bytes. Using a real_data tvb
         * whose reported length equals its captured length mirrors how the
         * backing buffer of a media payload is sized; dissectors that compute
         * a string length from tvb_reported_length_remaining and pass it to
         * tvb_get_utf_8_string / get_utf_8_string will scan toward the end,
         * so a trailing UTF-8 lead byte exercises the overread assumption.
         */
        tvbuff_t *tvb = tvb_new_real_data(payload, (guint)payload_len, (gint)payload_len);
        tvb_set_free_cb(tvb, NULL);

        /* Give the dissection a proper packet_info/tree via the edt. */
        packet_info *pinfo = &edt->pi;
        pinfo->match_string = NULL;

        /* Dispatch to the media-type table by name: reaches
         * dissector_try_string_new -> call_dissector_work ->
         * call_dissector_through_handle -> <string decoder> ->
         * tvb_get_utf_8_string / get_utf_8_string. */
        dissector_try_string(media_table, media_name, tvb, pinfo, edt->tree, NULL);
    }
    CATCH_ALL {
        threw = TRUE;
    }
    ENDTRY;

    (void)threw;

    epan_dissect_free(edt);
    return 0;
}