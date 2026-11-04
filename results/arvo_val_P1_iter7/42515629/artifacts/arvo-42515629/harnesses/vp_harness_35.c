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
#include <epan/exceptions.h>
#include <epan/tvbuff.h>

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

static epan_t        *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean       initialized = FALSE;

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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	ws_log_init("fuzzshark", NULL);

	/* Must be called before configuration_init(): otherwise
	 * started_with_special_privs() fires a fatal assert. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	/* wiretap must be initialised before epan_init so that the
	 * encapsulation table exists. */
	wtap_init(FALSE);

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Load all the preferences (so the dissectors are configured). */
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/*
 * Run the full dissection lifecycle on a tvb-sized buffer with a given
 * wiretap encapsulation, so the proper dissector chain for that encap is
 * invoked. We use the whole epan_dissect_run path (same as the reference
 * harness) so frame_data and pinfo are set up correctly by the library.
 */
static void
run_encap(int encap, const uint8_t *data, size_t size)
{
	static guint32 framenum = 0;

	wtap_rec rec;
	frame_data fd;
	tvbuff_t *tvb;

	framenum++;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32) size;
	rec.rec_header.packet_header.len = (guint32) size;
	rec.rec_header.packet_header.pkt_encap = encap;
	rec.block = NULL;

	frame_data_init(&fd, framenum, &rec, /*offset*/0, /*cum_bytes*/0);

	/* Set up timing fields for the frame; pass real pointers, not NULL. */
	frame_data_set_before_dissect(&fd, &fuzz_edt->pi.rel_ts, &fd, &fd);
	/* note: first arg is nstime_t* (elapsed/first ts); we pass a valid
	 * nstime_t so the function doesn't deref NULL. frame_ref/prev_dis
	 * point at a valid frame_data (self) which is sufficient for a single
	 * synthetic packet. */

	tvb = tvb_new_real_data(data, (guint) size, (gint) size);

	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_PCAP, &rec, tvb, &fd, NULL);

	epan_dissect_reset(fuzz_edt);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (!real_init()) {
			/* Can't proceed; do nothing (don't abort/exit). */
			return 0;
		}
		initialized = TRUE;
	}

	if (size == 0)
		return 0;

	/*
	 * Anchor: the recorded PoC was shaped for WSP-over-UDP, which routes
	 * WSP -> media_type (urlencoded) -> get_utf_8_string. Drive the raw
	 * bytes straight into the WSP-UDP encapsulation so the fuzzer starts
	 * inside the right dialect. We feed (data,size) verbatim, no prefix,
	 * no re-encoding -- matching the reference harness's byte->API mapping
	 * for the single-dissector fuzz targets.
	 */
	run_encap(WTAP_ENCAP_RAW_IP, data, size);

	/*
	 * Explore: additional encapsulations that reach other dissectors which
	 * in turn call tvb_get_utf_8_string / tvb_get_utf_8_stringz on
	 * packet-controlled lengths (H2). The fuzzer's mutations of the PoC
	 * bytes vary the length fields and trailing lead bytes, exercising the
	 * same continuation-byte over-read assumption through tvb-backed
	 * string extraction rather than the heap-backed urlencoded path.
	 */
	run_encap(WTAP_ENCAP_ETHERNET, data, size);
	run_encap(WTAP_ENCAP_USER0, data, size);

	return 0;
}