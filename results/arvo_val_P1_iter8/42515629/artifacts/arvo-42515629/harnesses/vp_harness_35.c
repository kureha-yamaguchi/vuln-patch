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
#include <epan/frame_data.h>
#include <epan/tvbuff.h>

#include <stdint.h>
#include <stddef.h>

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t wsp_handle;
static int fuzz_encap = -1;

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

	/* Correct init order, mirroring the stock fuzzshark lifecycle. */
	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/* Privileges must be initialised before configuration_init(). */
	init_process_policies();

	ws_log_init("oss-fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init registers the frame
	 * dissector, which queries the wtap encapsulation table. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	epan_load_settings();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wsp_handle = find_dissector("wsp");

	/*
	 * Register our target under a fixed, otherwise-unused wtap encap
	 * value so that the normal frame -> wtap_encap table dispatch reaches
	 * the WSP dissector (which routes WSP content-type into the media_type
	 * string table -> http-urlencoded -> get_utf_8_string, and also the
	 * ENC_UTF_8 tvb string paths this harness probes).
	 */
	if (wsp_handle != NULL) {
		fuzz_encap = WTAP_ENCAP_USER0;
		dissector_add_uint("wtap_encap", fuzz_encap, wsp_handle);
	}

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;
	static int ok = 0;

	if (!inited) {
		inited = 1;
		ok = real_init();
	}
	if (!ok || wsp_handle == NULL || fuzz_edt == NULL)
		return 0;

	if (size < 1)
		return 0;
	if (size > 65535)
		size = 65535;

	{
		wtap_rec rec;
		frame_data fd;
		tvbuff_t *tvb;
		guint8 *buf;

		buf = (guint8 *) g_malloc(size);
		memcpy(buf, data, size);

		memset(&rec, 0, sizeof(rec));
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;
		rec.rec_header.packet_header.caplen = (guint32) size;
		rec.rec_header.packet_header.len = (guint32) size;
		rec.rec_header.packet_header.pkt_encap = fuzz_encap;
		rec.block = NULL;

		/* tvb owned by the data-source list created in dissect_record;
		 * the library frees it when the packet scope is left. */
		tvb = tvb_new_real_data(buf, (guint) size, (guint) size);
		tvb_set_free_cb(tvb, g_free);

		frame_data_init(&fd, 1, &rec, 0, 0);

		epan_dissect_run(fuzz_edt, 0, &rec, tvb, &fd, NULL);

		epan_dissect_reset(fuzz_edt);
	}

	return 0;
}