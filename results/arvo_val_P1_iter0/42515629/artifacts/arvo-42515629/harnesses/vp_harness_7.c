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
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/tvbuff.h>
#include <epan/exceptions.h>
#include <epan/wmem_scopes.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/wslog.h>

#include <wiretap/wtap.h>

/* http_message_info_t lives here */
#include <epan/dissectors/packet-http.h>

static int initialized = 0;
static dissector_handle_t urlencoded_handle = NULL;
static epan_t *fuzz_epan = NULL;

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
init_all(void)
{
	char *err_msg = NULL;

	/* Needed before epan_init */
	ws_log_init("fuzzshark", NULL);

	/* locate program files (correct signature: returns char* on error) */
	(void) configuration_init(NULL, NULL);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		exit(2);
	}

	epan_load_settings();

	/* Apply some prefs to reduce reassembly noise */
	{
		char *errmsg = NULL;
		prefs_set_pref("tcp.desegment_tcp_streams:FALSE", &errmsg);
		g_free(errmsg);
		errmsg = NULL;
		prefs_set_pref("ip.defragment:FALSE", &errmsg);
		g_free(errmsg);
	}
	prefs_apply_all();

	urlencoded_handle = find_dissector("urlencoded");

	fuzz_epan = fuzz_epan_new();

	(void) err_msg;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		init_all();
		initialized = 1;
	}

	if (urlencoded_handle == NULL)
		return 0;

	/* Build a tvb directly from the fuzz bytes, exactly as-is. */
	epan_dissect_t *edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	tvbuff_t *tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	/*
	 * Drive the urlencoded dissector directly with a media_str set in
	 * http_message_info_t, mirroring how the WSP/HTTP path reaches
	 * dissect_form_urlencoded -> get_utf_8_string.
	 *
	 * This is the sibling exploration: feed the same byte region through
	 * the key/value UTF-8 decoding with varying media_str and data.
	 */
	TRY {
		http_message_info_t mi;
		memset(&mi, 0, sizeof(mi));
		mi.media_str = "application/x-www-form-urlencoded";

		call_dissector_only(urlencoded_handle, tvb, &edt->pi, edt->tree, &mi);
	}
	CATCH_ALL {
		/* swallow dissector exceptions */
	}
	ENDTRY;

	/* Second path: no dissector data at all (data_name NULL branch). */
	TRY {
		call_dissector_only(urlencoded_handle, tvb, &edt->pi, edt->tree, NULL);
	}
	CATCH_ALL {
	}
	ENDTRY;

	/* Third path: match_string set, exercising the data_name branch. */
	TRY {
		edt->pi.match_string = "application/x-www-form-urlencoded";
		call_dissector_only(urlencoded_handle, tvb, &edt->pi, edt->tree, NULL);
	}
	CATCH_ALL {
	}
	ENDTRY;

	tvb_free(tvb);
	epan_dissect_free(edt);

	return 0;
}