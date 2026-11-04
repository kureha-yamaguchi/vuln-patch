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
#include <epan/proto.h>
#include <epan/exceptions.h>
#include <epan/tvbuff.h>
#include <epan/to_str.h>

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include "FuzzerInterface.h"

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string()
 * reached through dissect_form_urlencoded().
 *
 * Root cause: get_utf_8_string() is told a 'length' for a buffer that
 * get_form_key_value() allocated; when a multi-byte UTF-8 lead byte sits at
 * the very end of the counted region the decoder reads past the allocation.
 *
 * We reach the same decode path by handing the fuzzed bytes to the
 * "media_type" dissector table under the "application/x-www-form-urlencoded"
 * key, which is what dispatches to dissect_form_urlencoded().  We also drive
 * the same bytes through the generic "udp.port"/"wsp" entry and directly into
 * get_utf_8_string() to probe sibling decode paths.
 */

static column_info fuzz_cinfo;
static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int initialized = 0;

/* http_message_info_t lives in the http dissector header; rather than depend on
 * its exact definition we reach dissect_form_urlencoded via the media_type
 * dissector table and pass NULL data, which the dissector handles. */

static void
fuzzshark_cmdarg_err(const char *msg_format, va_list ap)
{
	fprintf(stderr, "oss-fuzzshark: ");
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
fuzzshark_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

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
fuzz_init_once(void)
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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("fuzzshark", vcmdarg_err);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_process_policies();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	epan_load_settings();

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

	return 1;
}

/* Build a frame_data / wtap_rec and run the whole dissection pipeline,
 * handing the media_type string so dissect_form_urlencoded is selected. */
static void
run_media_type(dissector_handle_t handle, const guint8 *buf, guint len)
{
	tvbuff_t *tvb;
	frame_data fdlocal;
	wtap_rec rec;

	if (handle == NULL)
		return;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = len;
	rec.rec_header.packet_header.len = len;
	rec.rec_header.packet_header.pkt_encap = 1; /* WTAP_ENCAP_ETHERNET placeholder, not used below */

	memset(&fdlocal, 0, sizeof(fdlocal));
	fdlocal.num = 1;
	fdlocal.pkt_len = len;
	fdlocal.cap_len = len;

	tvb = tvb_new_real_data(buf, len, len);

	TRY {
		/* Call the urlencoded/media dissector directly through its handle
		 * with NULL data so match_string selection / media_str is NULL,
		 * exactly as dissect_form_urlencoded handles. */
		call_dissector_only(handle, tvb, &fuzz_edt->pi, fuzz_edt->tree, NULL);
	}
	CATCH_ALL {
	}
	ENDTRY;

	tvb_free(tvb);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	guint8 *buf;
	tvbuff_t *tvb;

	if (!initialized) {
		if (!fuzz_init_once())
			return 0;
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* Anchor: pass the fuzzed bytes, unmodified, to the urlencoded dissector,
	 * the same bytes-to-API mapping the reference target uses for a payload. */
	buf = (guint8 *) g_malloc(size);
	memcpy(buf, data, size);

	epan_dissect_reset(fuzz_edt);

	{
		dissector_handle_t urlencoded = find_dissector("urlencoded");
		if (urlencoded != NULL)
			run_media_type(urlencoded, buf, (guint) size);
	}

	/* Sibling path 1: drive the same bytes through the WSP-from-UDP dissector,
	 * which (per the crash stack) dispatches into the media_type table and
	 * reaches get_utf_8_string by a different route. */
	{
		dissector_handle_t wsp = find_dissector("wsp-udp");
		if (wsp == NULL)
			wsp = find_dissector("wsp");
		if (wsp != NULL)
			run_media_type(wsp, buf, (guint) size);
	}

	/* Sibling path 2: call get_utf_8_string indirectly through the public tvb
	 * accessor, varying the claimed length so a multi-byte lead byte can land
	 * at the counted boundary - the same assumption the original crash broke. */
	tvb = tvb_new_real_data(buf, (guint) size, (guint) size);
	TRY {
		gint off;
		for (off = 0; off <= (gint) size && off < 8; off++) {
			gint remaining = (gint) size - off;
			gint l;
			for (l = 0; l <= remaining; l++) {
				guint8 *s = tvb_get_string_enc(NULL, tvb, off, l, ENC_UTF_8);
				if (s)
					wmem_free(NULL, s);
			}
		}
		/* Also exercise the NUL-terminated variant. */
		if (size > 0) {
			gint slen = 0;
			guint8 *sz = tvb_get_stringz_enc(NULL, tvb, 0, &slen, ENC_UTF_8);
			if (sz)
				wmem_free(NULL, sz);
		}
	}
	CATCH_ALL {
	}
	ENDTRY;
	tvb_free(tvb);

	g_free(buf);
	return 0;
}