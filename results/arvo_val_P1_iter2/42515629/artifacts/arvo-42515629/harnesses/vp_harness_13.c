#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/packet_info.h>
#include <epan/epan_dissect.h>
#include <epan/tvbuff.h>
#include <epan/prefs.h>
#include <epan/proto.h>
#include <wsutil/wslog.h>

/*
 * Sibling-route harness for the get_utf_8_string heap-buffer-overflow.
 *
 * The recorded PoC reached get_utf_8_string via:
 *   dissect_wsp_fromudp -> dissect_wsp_common -> dissector_try_string
 *     -> dissect_form_urlencoded -> get_utf_8_string
 *
 * Existing accepted harnesses drive dissect_form_urlencoded directly.
 * This harness instead enters through the WSP dissector handle, so on the
 * vulnerable build the crash stack passes through dissector_try_uint /
 * dissect_wsp_common / dissector_try_string -- frames no accepted harness
 * traverses.  That exercises the SAME root cause (get_form_key_value
 * allocates a buffer of exactly next_offset-offset bytes with no trailing
 * byte, and get_utf_8_string reads one past the end on a truncated
 * multi-byte UTF-8 lead) along a different route into the region.
 */

static int    g_init_done = 0;
static epan_t *g_epan = NULL;
static dissector_handle_t g_wsp_handle = NULL;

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
		get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static void
do_init(void)
{
	ws_log_init("fuzzshark", NULL);

	if (!epan_init(NULL, NULL, FALSE)) {
		/* best effort; continue anyway */
	}

	prefs_apply_all();

	g_epan = make_epan();

	/* Prefer the wsp-over-udp entry point so we land in dissect_wsp_fromudp;
	 * fall back to the generic wsp dissector if that name is not present. */
	g_wsp_handle = find_dissector("wsp-udp");
	if (g_wsp_handle == NULL)
		g_wsp_handle = find_dissector("wsp");

	g_init_done = 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	epan_dissect_t *edt;
	tvbuff_t       *tvb;
	wtap_rec        rec;
	frame_data      fdata;

	if (!g_init_done)
		do_init();

	if (g_epan == NULL || g_wsp_handle == NULL)
		return 0;

	if (size == 0 || size > 65535)
		return 0;

	/* Keep the PoC bytes-to-API mapping: the fuzzed buffer is handed to the
	 * dissector verbatim as the packet payload, no length prefix, no
	 * re-encoding.  The WSP dissector parses it and, for the right content
	 * type, forwards the body to the urlencoded dissector exactly as in the
	 * recorded crash. */

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len    = (guint32)size;
	rec.presence_flags = 0;

	memset(&fdata, 0, sizeof(fdata));
	fdata.pkt_len     = (guint32)size;
	fdata.cap_len     = (guint32)size;
	fdata.num         = 1;
	fdata.has_ts      = 0;

	edt = epan_dissect_new(g_epan, TRUE, TRUE);
	if (edt == NULL)
		return 0;

	tvb = tvb_new_real_data(data, (guint)size, (gint)size);
	if (tvb == NULL) {
		epan_dissect_free(edt);
		return 0;
	}

	/* Prime packet-scope memory and the data source list for the dissectors
	 * that will run under the wsp handle. */
	edt->pi.epan = g_epan;
	edt->pi.rec  = &rec;
	edt->pi.fd   = &fdata;
	edt->pi.num  = fdata.num;

	TRY {
		add_new_data_source(&edt->pi, tvb, "WSP payload");

		/* Route in through the WSP dissector by handle.  This reaches
		 * dissect_wsp_fromudp / dissect_wsp_common, which call
		 * dissector_try_string to hand decoded bodies (e.g.
		 * application/x-www-form-urlencoded) to dissect_form_urlencoded,
		 * and from there into get_utf_8_string. */
		call_dissector(g_wsp_handle, tvb, &edt->pi, edt->tree);
	}
	CATCH_ALL {
		/* Dissector exceptions (bounds errors etc.) are expected noise;
		 * a real heap overflow in get_utf_8_string is caught by ASan
		 * before any Wireshark exception is thrown. */
	}
	ENDTRY;

	tvb_free(tvb);
	epan_dissect_free(edt);

	return 0;
}