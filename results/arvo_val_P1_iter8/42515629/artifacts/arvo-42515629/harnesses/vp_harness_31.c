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
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/frame_data.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_initialized = FALSE;

static dissector_handle_t g_udp_handle;
static dissector_table_t  g_media_table;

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

	/* Logging first, so other init can report. */
	ws_log_init("oss-fuzzshark", fuzzshark_cmdarg_err);

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/*
	 * Must call init_process_policies() BEFORE configuration_init(),
	 * because configuration_init()/started_with_special_privs() asserts
	 * that process policies were initialised.
	 */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	/* wiretap must be initialised before epan registers protocols
	 * (proto_register_frame uses the wtap encap table). */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	epan_load_settings();

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	g_udp_handle = find_dissector("udp");
	g_media_table = find_dissector_table("media_type");

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized) {
		if (!real_init())
			return 0;
		g_initialized = TRUE;
	}

	if (fuzz_edt == NULL)
		return 0;

	if (size == 0 || size > 65535)
		return 0;

	/*
	 * Primary route: drive the PoC bytes through the UDP dissector exactly
	 * the way the stock udp.port fuzzshark does: a fake frame carrying the
	 * fuzz bytes as a UDP-less payload handed to the udp dissector table.
	 *
	 * We mirror the stock fuzzshark byte-to-API mapping: the whole
	 * (data,size) buffer becomes the tvb backing bytes, no prefix consumed.
	 */
	{
		wtap_rec rec;
		frame_data fd;
		tvbuff_t *tvb;
		static guint32 framenum = 0;

		framenum++;

		memset(&rec, 0, sizeof(rec));
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;
		rec.rec_header.packet_header.caplen = (guint32)size;
		rec.rec_header.packet_header.len = (guint32)size;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;
		rec.block = NULL;

		frame_data_init(&fd, framenum, &rec, 0, 0);

		tvb = tvb_new_real_data(data, (guint)size, (guint)size);

		if (g_udp_handle != NULL) {
			epan_dissect_reset(fuzz_edt);
			frame_data_set_before_dissect(&fd, &fuzz_edt->session->prefs
							  ? NULL : NULL, NULL, NULL);
			/* run the full dissection pipeline */
			epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN,
					 &rec, tvb, &fd, NULL);
		}

		/* tvb was owned by edt during dissection; it will be freed on
		 * the next epan_dissect_reset / epan_dissect_free. Do not free
		 * it ourselves. */
	}

	return 0;
}