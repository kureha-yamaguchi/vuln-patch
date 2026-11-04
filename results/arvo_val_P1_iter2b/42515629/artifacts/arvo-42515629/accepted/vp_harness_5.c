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
#include <epan/exceptions.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <wsutil/wslog.h>
#include <wiretap/wtap.h>

#include "FuzzerInterface.h"

static int initialized = 0;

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

static void
ensure_init(void)
{
	if (initialized)
		return;
	initialized = 1;

	ws_log_init("fuzzshark", NULL);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		exit(2);
	}

	epan_load_settings();
	prefs_apply_all();
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ensure_init();

	if (size == 0)
		return 0;

	/*
	 * Direct route into dissect_form_urlencoded:
	 *   find the urlencoded dissector handle and call it directly
	 *   on a tvb built from the raw PoC bytes.  This reaches
	 *   get_utf_8_string via call_dissector_only ->
	 *   call_dissector_work -> call_dissector_through_handle ->
	 *   dissect_form_urlencoded, a path no accepted harness drives.
	 */
	dissector_handle_t handle = find_dissector("urlencoded");
	if (handle == NULL)
		return 0;

	/* copy the fuzz bytes into a stable buffer for the tvb backing store */
	guint8 *buf = (guint8 *) g_malloc(size);
	memcpy(buf, data, size);

	epan_t *session = fuzz_epan_new();
	if (session == NULL) {
		g_free(buf);
		return 0;
	}

	epan_dissect_t *edt = epan_dissect_new(session, TRUE, TRUE);
	if (edt == NULL) {
		epan_free(session);
		g_free(buf);
		return 0;
	}

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

	/* exercise with no media_str (data == NULL path) */
	TRY {
		add_new_data_source(&edt->pi, tvb, "urlencoded");
		call_dissector_only(handle, tvb, &edt->pi, edt->tree, NULL);
	}
	CATCH_ALL {
	}
	ENDTRY;

	epan_dissect_free(edt);
	epan_free(session);
	tvb_free(tvb);
	g_free(buf);

	return 0;
}