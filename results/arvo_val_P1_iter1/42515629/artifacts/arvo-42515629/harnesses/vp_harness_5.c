#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>

#include <glib.h>

#include <epan/epan.h>

#include <ui/cmdarg_err.h>
#include <ui/failure_message.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>
#include <ui/version_info.h>

#include <wiretap/wtap.h>

#include <epan/color_filters.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/column.h>
#include <epan/column-info.h>
#include <epan/print.h>
#include <epan/epan_dissect.h>
#include <epan/disabled_protos.h>
#include <epan/packet.h>
#include <epan/exceptions.h>

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean fuzz_initialized = FALSE;

static dissector_handle_t urlencoded_handle;

static const nstime_t *
fuzzshark_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
fuzzshark_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		fuzzshark_get_frame_ts,
		NULL,
		NULL,
		NULL
	};

	return epan_new(NULL, &funcs);
}

static int
fuzzshark_pref_set(const char *name, const char *value)
{
	char pref[4096];
	char *errmsg = NULL;
	prefs_set_pref_e ret;

	snprintf(pref, sizeof(pref), "%s:%s", name, value);
	ret = prefs_set_pref(pref, &errmsg);
	g_free(errmsg);

	return (ret == PREFS_SET_OK);
}

static void
fuzz_prefs_apply(void)
{
	fuzzshark_pref_set("ip.defragment", "FALSE");
	fuzzshark_pref_set("ipv6.defragment", "FALSE");
	fuzzshark_pref_set("wlan.defragment", "FALSE");
	fuzzshark_pref_set("tcp.desegment_tcp_streams", "FALSE");
	prefs_apply_all();
}

static int
fuzz_init(void)
{
	char *configuration_init_error;
	static const struct report_message_routines fuzzshark_report_routines = {
		failure_message,
		failure_message,
		open_failure_message,
		read_failure_message,
		write_failure_message,
		cfile_open_failure_message,
		cfile_dump_open_failure_message,
		cfile_read_failure_message,
		cfile_write_failure_message,
		cfile_close_failure_message
	};
	e_prefs *prefs_p;

	ws_log_init("fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error) {
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzz_prefs_apply();

	urlencoded_handle = find_dissector("urlencoded");

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	fuzz_initialized = TRUE;
	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	tvbuff_t *tvb;
	http_message_info_t message_info;
	static const char *media_str = "application/x-www-form-urlencoded";

	if (!fuzz_initialized) {
		if (!fuzz_init()) {
			return 0;
		}
	}

	if (urlencoded_handle == NULL)
		return 0;

	if (size == 0)
		return 0;

	epan_dissect_reset(fuzz_edt);

	/* Build a tvb directly from the fuzzed bytes - same bytes-to-API
	 * mapping as feeding a packet payload to the urlencoded dissector. */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	message_info.type = HTTP_OTHERS;
	message_info.media_str = media_str;
	message_info.data = NULL;

	TRY {
		call_dissector_only(urlencoded_handle, tvb, &fuzz_edt->pi,
				    fuzz_edt->tree, &message_info);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERROR {
	}
	ENDTRY;

	/* Explore: drive the same input through with no match_string so the
	 * dissector takes the media_str path, and with NULL data. */
	TRY {
		call_dissector_only(urlencoded_handle, tvb, &fuzz_edt->pi,
				    fuzz_edt->tree, NULL);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERROR {
	}
	ENDTRY;

	tvb_free(tvb);

	return 0;
}