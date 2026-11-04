#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>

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
#include <epan/tvbuff.h>
#include <epan/frame_data.h>
#include <epan/exceptions.h>

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

static epan_t        *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean        g_init_done = FALSE;
static dissector_handle_t g_wsp_handle;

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

static int
real_init(void)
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

	char *err_msg = NULL;
	e_prefs *prefs_p;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	ws_log_init("fuzzshark", NULL);

	/* MUST come before configuration_init so the privilege guard is set up. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan (encap tables). */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	prefs_p = epan_load_settings();
	(void)prefs_p;

	/* Turn off reassembly to keep things simple/fast. */
	{
		char *em = NULL;
		prefs_set_pref("tcp.desegment_tcp_streams:FALSE", &em);
		g_free(em); em = NULL;
		prefs_set_pref("ip.defragment:FALSE", &em);
		g_free(em); em = NULL;
	}

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	/* Handle for WSP-from-UDP; it dispatches through the media-type/
	 * content-type string table into http-urlencoded, reaching
	 * get_utf_8_string / tvb_get_utf_8_string. */
	g_wsp_handle = find_dissector("wsp-udp");
	if (g_wsp_handle == NULL)
		g_wsp_handle = find_dissector("wsp");

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_init_done) {
		g_init_done = TRUE;
		if (!real_init())
			return 0;
	}

	if (g_wsp_handle == NULL)
		return 0;

	if (size == 0)
		return 0;

	/* Build a tvb directly from the fuzz bytes - same byte-to-API
	 * mapping as the reference harness (payload == input, no prefix,
	 * no re-encoding). This payload is what WSP parses and ultimately
	 * what get_form_key_value / get_utf_8_string scans. */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	wtap_rec rec;
	frame_data fd;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_USER0;
	rec.block = NULL;

	memset(&fd, 0, sizeof(fd));
	fd.num = 1;
	fd.pkt_len = (guint32)size;
	fd.cap_len = (guint32)size;
	fd.cum_bytes = (guint32)size;
	fd.subnum = 0;
	fd.has_ts = 0;
	fd.pfd = NULL;
	fd.color_filter = NULL;

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

	TRY {
		/* Drive a full dissect so the library owns edt state and the
		 * tvb lifetime, reaching dissect_wsp_* -> dissector_try_string
		 * -> http-urlencoded -> get_utf_8_string / tvb_get_utf_8_string. */
		epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN,
		                 &rec, tvb, &fd, NULL);
	}
	CATCH_ALL {
		/* swallow dissector exceptions (bounds errors etc.) */
	}
	ENDTRY;

	/* Second route: call the WSP handle directly with its own fresh
	 * pinfo/tree inside the same edt, exercising tvb_get_utf_8_string
	 * along the ENC_UTF_8 extraction path with an attacker-sized tvb. */
	TRY {
		tvbuff_t *tvb2 = tvb_new_real_data(buf, (guint)size, (gint)size);
		call_dissector_only(g_wsp_handle, tvb2, &fuzz_edt->pi,
		                    fuzz_edt->tree, NULL);
	}
	CATCH_ALL {
	}
	ENDTRY;

	epan_dissect_reset(fuzz_edt);

	/* tvb_new_real_data does not take ownership of buf; free it. */
	g_free(buf);

	return 0;
}