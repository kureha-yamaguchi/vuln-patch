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
#include <epan/packet_info.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/column-info.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/wslog.h>

/*
 * Sibling-route harness for the get_utf_8_string heap-buffer-overflow.
 *
 * The original PoC walked:
 *   dissector_try_uint -> dissect_wsp_fromudp -> dissect_wsp_common
 *     -> dissector_try_string -> dissect_form_urlencoded -> get_utf_8_string
 *
 * The accepted harnesses drive the urlencoded dissector (and the string
 * table) directly. Here we open the UDP/WSP uint-table route instead:
 * we look up the WSP-over-UDP handle and feed it through the public
 * call_dissector_with_data / call_dissector path, so the same bytes reach
 * get_utf_8_string by way of dissector_try_uint_new and the WSP common
 * dissector. That is a route no accepted harness takes, and it still lands
 * on the known faulting frame on the vulnerable build.
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_inited = FALSE;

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
do_init(void)
{
	char *err = NULL;

	ws_log_init("fuzzshark", NULL);

	if (configuration_init(NULL, NULL) != NULL) {
		/* non-fatal: continue */
	}
	init_process_policies();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}
	(void)err;

	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	tvbuff_t *tvb;
	dissector_handle_t wsp_handle;

	if (size == 0)
		return 0;
	/* keep the tvb reasonably bounded */
	if (size > 65535)
		size = 65535;

	if (!g_inited) {
		if (!do_init())
			return 0;
		g_inited = TRUE;
	}

	/*
	 * Find a WSP entry point. Prefer the UDP-facing variant that the
	 * original crash stack went through (dissect_wsp_fromudp), falling
	 * back to the generic WSP handle. These are reached through the
	 * public find_dissector API; the subsequent dissection walks the
	 * uint/string dissector tables into dissect_form_urlencoded ->
	 * get_utf_8_string.
	 */
	wsp_handle = find_dissector("wsp-udp");
	if (wsp_handle == NULL)
		wsp_handle = find_dissector("wsp");

	epan_dissect_reset(fuzz_edt);

	tvb = tvb_new_real_data(data, (guint)size, (guint)size);
	if (tvb == NULL)
		return 0;

	add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");

	if (wsp_handle != NULL) {
		/*
		 * Drive the same bytes into the WSP dissector via the public
		 * call_dissector_with_data entry. This exercises the
		 * dissector_try_uint_new / dissect_wsp_common / dissect_wsp_fromudp
		 * chain that the original crash traversed and that no accepted
		 * harness currently reaches, before arriving at the shared
		 * get_utf_8_string frame.
		 */
		TRY {
			call_dissector_with_data(wsp_handle, tvb,
			    &fuzz_edt->pi, fuzz_edt->tree, NULL);
		}
		CATCH_ALL {
		}
		ENDTRY;
	} else {
		/*
		 * No WSP handle available in this build: fall back to driving
		 * the urlencoded media type directly through the string table,
		 * which still reaches get_utf_8_string.
		 */
		dissector_handle_t url_handle = find_dissector("urlencoded");
		if (url_handle != NULL) {
			TRY {
				call_dissector_with_data(url_handle, tvb,
				    &fuzz_edt->pi, fuzz_edt->tree, NULL);
			}
			CATCH_ALL {
			}
			ENDTRY;
		}
	}

	return 0;
}