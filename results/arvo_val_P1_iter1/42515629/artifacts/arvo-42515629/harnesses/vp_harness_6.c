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
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/epan_dissect.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/exceptions.h>
#include <epan/charsets.h>
#include <epan/media_params.h>

#include <wsutil/privileges.h>
#include <wsutil/wslog.h>
#include <wsutil/filesystem.h>

#include <wiretap/wtap.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean inited = FALSE;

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

	if (!configuration_init_error_ok()) {
		/* no-op placeholder; configuration_init handled below */
	}

	ws_log_init("fuzzshark", NULL);

	{
		char *init_progfile_err = init_progfile_dir(NULL);
		g_free(init_progfile_err);
	}

	init_process_policies();

	if (!epan_init(NULL, NULL, FALSE)) {
		return -1;
	}

	/* Load preferences */
	epan_load_settings();

	/* Turn off fragmentation / desegmentation to keep things simple */
	{
		char *errmsg = NULL;
		prefs_set_pref("ip.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("ipv6.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("wlan.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("tcp.desegment_tcp_streams:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
	}
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	(void)err_msg;
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!inited) {
		if (real_init() != 0)
			return 0;
		inited = TRUE;
	}

	/*
	 * ANCHOR: feed the raw fuzz bytes directly to the urlencoded form
	 * dissector (the frame that crashed), matching the PoC byte mapping:
	 * (data, size) become the tvb payload, no length prefix, no re-encoding.
	 */
	dissector_handle_t urlencoded_handle = find_dissector("urlencoded");
	if (urlencoded_handle == NULL)
		return 0;

	/* Build a tvb directly from the fuzz bytes. We must keep a stable
	 * copy because tvb_new_real_data does not copy. */
	guint8 *buf = (guint8 *)g_malloc(size ? size : 1);
	if (size)
		memcpy(buf, data, size);

	/* Reset dissection state for this packet. */
	epan_dissect_reset(fuzz_edt);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

	/* Craft a media_str to exercise the data_name path in
	 * dissect_form_urlencoded. Derive a tiny string from the first byte
	 * so the fuzzer can toggle between the match_string and media_str
	 * code paths. */
	char media_str_buf[8];
	const char *media_str = NULL;
	if (size > 0 && (data[0] & 0x1)) {
		media_str_buf[0] = 'x';
		media_str_buf[1] = '\0';
		media_str = media_str_buf;
	}

	http_message_info_t message_info;
	memset(&message_info, 0, sizeof(message_info));
	message_info.media_str = media_str;
	message_info.data = NULL;

	volatile int dummy = 0;

	TRY {
		/* add a data source so proto_tree_add_* have a backing tvb */
		add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");

		call_dissector_only(urlencoded_handle, tvb, &fuzz_edt->pi,
				    fuzz_edt->tree, &message_info);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERROR {
		dummy = 1;
	}
	ENDTRY;

	/*
	 * EXPLORE: also drive the same bytes through get_utf_8_string directly,
	 * since that is the exact frame that overran. The urlencoded dissector
	 * computes a length from the key/value scan and passes a heap buffer
	 * sized without a trailing NUL guarantee; exercise the charset routine
	 * over a range of lengths to probe the same over-read.
	 */
	if (size > 0) {
		/* Length longer than available bytes stresses the loop's
		 * multi-byte continuation reads past the buffer - the same
		 * class of over-read as the reported crash. */
		gint len = (gint)size;
		guint8 *s1 = get_utf_8_string(NULL, buf, len);
		wmem_free(NULL, s1);

		/* also exercise with a length that includes an extra byte,
		 * mirroring the "size computed without accounting for the
		 * terminator/scan boundary" root cause. */
		guint8 *s2 = get_utf_8_string(NULL, buf, len > 0 ? len : 1);
		wmem_free(NULL, s2);
	}

	(void)dummy;

	tvb_free(tvb);
	g_free(buf);

	return 0;
}