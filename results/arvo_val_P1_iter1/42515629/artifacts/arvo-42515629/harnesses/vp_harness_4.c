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
#include <epan/prefs.h>
#include <epan/exceptions.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <epan/dissectors/packet-http.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/wslog.h>

#include <wiretap/wtap.h>

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_initialized = FALSE;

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
real_init(void)
{
	char *err_msg = NULL;
	char *configuration_init_error;

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error) {
		g_free(configuration_init_error);
	}

	(void)err_msg;

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static dissector_handle_t urlencoded_handle = NULL;

	if (!g_initialized) {
		if (!real_init())
			return 0;
		g_initialized = TRUE;
	}

	/* Find the urlencoded dissector (the one that calls get_utf_8_string). */
	if (urlencoded_handle == NULL) {
		urlencoded_handle = find_dissector("urlencoded");
		if (urlencoded_handle == NULL) {
			/* fall back to media_type table lookup */
			dissector_table_t t = find_dissector_table("media_type");
			if (t != NULL) {
				urlencoded_handle = dissector_get_string_handle(t,
				    "application/x-www-form-urlencoded");
			}
		}
		if (urlencoded_handle == NULL)
			return 0;
	}

	if (size == 0)
		return 0;

	/* Build a tvb directly from the fuzz input (anchor: pass (data,size)
	 * straight through to the dissector, same shape as the reference
	 * harness turns bytes into a packet buffer). */
	{
		tvbuff_t *tvb;
		http_message_info_t message_info;
		volatile int mode;

		/* Use the first byte to select an exploration mode, then feed
		 * the remainder as payload. On mode 0 feed the full buffer so
		 * the recorded PoC (used verbatim as a seed) still reaches the
		 * same path. */
		mode = (size > 0) ? (data[0] & 0x3) : 0;

		const uint8_t *payload = data;
		gint payload_len = (gint)size;

		if (mode != 0 && size > 1) {
			payload = data + 1;
			payload_len = (gint)(size - 1);
		}

		/* Reset per-packet state. */
		epan_dissect_reset(fuzz_edt);

		tvb = tvb_new_real_data(payload, payload_len, payload_len);
		if (tvb == NULL)
			return 0;

		memset(&message_info, 0, sizeof(message_info));
		message_info.type = HTTP_OTHERS;

		/* Explore different media_str values: NULL, empty, and a
		 * populated string. This varies the data_name path inside
		 * dissect_form_urlencoded while still reaching get_utf_8_string. */
		switch (mode) {
			case 0:
				message_info.media_str = NULL;
				break;
			case 1:
				message_info.media_str = "";
				break;
			case 2:
				message_info.media_str = "application/x-www-form-urlencoded";
				break;
			default:
				message_info.media_str = "charset=utf-8";
				break;
		}
		message_info.data = NULL;

		TRY {
			/* Drive the input into dissect_form_urlencoded ->
			 * get_utf_8_string through the real public dissector API. */
			call_dissector_with_data(urlencoded_handle, tvb,
			    &fuzz_edt->pi, fuzz_edt->tree, &message_info);
		}
		CATCH_BOUNDS_AND_DISSECTOR_ERROR {
			/* Swallow normal dissector exceptions; a genuine
			 * memory-safety bug is caught by ASan, not here. */
		}
		ENDTRY;

		tvb_free(tvb);
	}

	return 0;
}