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
#include <epan/tvbuff.h>
#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/exceptions.h>
#include <epan/frame_data.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_init_done = FALSE;
static dissector_handle_t g_wsp_handle = NULL;
static dissector_table_t  g_media_table = NULL;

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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/* Must be first, before configuration_init() uses privileges state. */
	init_process_policies();

	ws_log_init("oss-fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* no special prefs required; do not mutate prefs with literals */
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	g_wsp_handle = find_dissector("wsp-udp");
	if (g_wsp_handle == NULL)
		g_wsp_handle = find_dissector("wsp");

	g_media_table = find_dissector_table("media_type");

	return 1;
}

/*
 * Run one record through the dissection engine, the same way the stock
 * fuzzshark does: hand-built wtap_rec + frame_data, real tvb owned by the
 * data-source list, epan_dissect_run() drives dissect_record ->
 * call_dissector_with_data.
 */
static void
run_dissect(dissector_handle_t handle, const guint8 *buf, guint len)
{
	wtap_rec rec;
	frame_data fd;
	tvbuff_t *tvb;

	if (handle == NULL)
		return;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = len;
	rec.rec_header.packet_header.len = len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_WIRESHARK_UPPER_PDU;
	rec.block = NULL;

	memset(&fd, 0, sizeof(fd));
	fd.pkt_len = len;
	fd.cap_len = len;
	fd.file_off = 0;
	fd.subnum = 0;
	fd.has_ts = 0;
	fd.num = 1;

	tvb = tvb_new_real_data(buf, len, len);

	/* Set up the dissect object for this frame. */
	epan_dissect_reset(fuzz_edt);

	TRY {
		/* Prime a data source then hand the tvb to the chosen handle
		 * directly via the dissection engine. We mimic dissect_record's
		 * add_new_data_source + call_dissector by using the lower-level
		 * run which initialises pinfo. */
		add_new_data_source(&fuzz_edt->pi, tvb, "Frame");
		fuzz_edt->pi.fd  = &fd;
		fuzz_edt->pi.rec = &rec;
		fuzz_edt->pi.num = fd.num;
		fuzz_edt->pi.pseudo_header =
		    &rec.rec_header.packet_header.pseudo_header;
		fuzz_edt->tvb = tvb;

		call_dissector_only(handle, tvb, &fuzz_edt->pi,
				    fuzz_edt->tree, NULL);
	}
	ENDTRY;

	tvb_free(tvb);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_init_done) {
		if (!real_init())
			return 0;
		g_init_done = TRUE;
	}

	if (size == 0 || size > 65535)
		return 0;

	/*
	 * ANCHOR: feed the raw bytes to WSP exactly as the reference
	 * fuzzshark would (no length prefix, no re-encoding). WSP's
	 * media-type dispatch reaches http-urlencoded -> get_utf_8_string,
	 * the recorded PoC's own path.
	 */
	run_dissect(g_wsp_handle, data, (guint)size);

	/*
	 * EXPLORE (H2): the ENC_UTF_8 string-extraction path. Many
	 * dissectors registered on the media_type string table call
	 * tvb_get_utf_8_string / proto_tree_add_item(ENC_UTF_8) over a
	 * subset whose declared length reaches the tvb end. Drive the
	 * same bytes through each media_type handle so a value ending in a
	 * UTF-8 lead byte reaches get_utf_8_string via that wrapper.
	 */
	if (g_media_table != NULL) {
		GSList *handles =
		    dissector_table_get_dissector_handles(g_media_table);
		GSList *l;
		guint count = 0;

		for (l = handles; l != NULL && count < 64; l = l->next, count++) {
			dissector_handle_t h = (dissector_handle_t) l->data;
			run_dissect(h, data, (guint)size);
		}
	}

	return 0;
}