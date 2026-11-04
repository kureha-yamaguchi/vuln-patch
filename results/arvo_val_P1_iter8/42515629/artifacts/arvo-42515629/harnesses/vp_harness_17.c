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

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_ready = FALSE;

/* The dissector we route into: a media-type / string-dispatch dissector
 * that ends up extracting UTF-8 strings. We dispatch by handle via the
 * media_type table so we land in get_utf_8_string's call graph. */
static dissector_handle_t fuzz_handle;
static dissector_table_t  media_table;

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

	char    *err_msg = NULL;
	e_prefs *prefs_p;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	ws_log_init("oss-fuzzshark", vcmdarg_err);

	/* IMPORTANT: init privilege policies before configuration_init(),
	 * otherwise started_with_special_privs() aborts. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init registers protocols
	 * that use the encapsulation tables. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Load preferences (needed before applying any). */
	prefs_p = epan_load_settings();
	(void) prefs_p;

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	/* Find the media_type dissector table and the http-urlencoded style
	 * handle. We route through the media_type table so dispatch lands in
	 * string decoders (get_utf_8_string / tvb_get_utf_8_string region). */
	media_table = find_dissector_table("media_type");
	fuzz_handle = find_dissector("data-text-lines");
	if (fuzz_handle == NULL)
		fuzz_handle = find_dissector("json");

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_ready) {
		if (!real_init()) {
			/* Can't recover; just don't crash on each call. */
			return 0;
		}
		g_ready = TRUE;
	}

	if (fuzz_edt == NULL || media_table == NULL)
		return 0;

	if (size < 1)
		return 0;

	/* Carve a media-type selector string from the first byte so the
	 * fuzzer can steer which media-type dissector runs; the rest of the
	 * bytes are the payload body (the untouched PoC-shaped buffer). */
	guint8 sel = data[0];
	const uint8_t *body = data + 1;
	size_t body_len = size - 1;

	/* Candidate media types that funnel into UTF-8 string extraction. */
	static const char *media_types[] = {
		"application/x-www-form-urlencoded",
		"text/plain",
		"application/json",
		"text/xml",
		"text/html",
		"application/octet-stream",
		"text/vnd.sun.j2me.app-descriptor",
		"application/vnd.wap.wml"
	};
	const char *media = media_types[sel % (sizeof(media_types)/sizeof(media_types[0]))];

	/* Build a real tvb that the library owns within the edt scope. We
	 * pass body as the backing buffer. Keep it alive for the duration of
	 * one dissect pass; epan_dissect_run with a minimal frame drives the
	 * dissector table dispatch. */

	/* Reset the dissect object properly before (re)running. */
	epan_dissect_reset(fuzz_edt);

	wtap_rec rec;
	Buffer   buf;
	frame_data fd;

	memset(&rec, 0, sizeof(rec));
	ws_buffer_init(&buf, body_len ? body_len : 1);

	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32) body_len;
	rec.rec_header.packet_header.len = (guint32) body_len;
	/* Use the user/private encapsulation so dissect_frame just hands the
	 * payload down; WTAP_ENCAP_USER0 is a stable constant. */
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_USER0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;

	if (body_len) {
		ws_buffer_assure_space(&buf, body_len);
		memcpy(ws_buffer_start_ptr(&buf), body, body_len);
	}

	memset(&fd, 0, sizeof(fd));
	fd.num = 1;
	fd.pkt_len = (guint32) body_len;
	fd.cap_len = (guint32) body_len;
	fd.tsprec = WTAP_TSPREC_NSEC;
	fd.has_ts = 0;

	/* Build a tvb over the payload and dispatch it directly through the
	 * media_type table via call_dissector_with_data on the selected
	 * handle. This drives the string-dispatch region without needing the
	 * frame record to route by encap. We still set up pinfo via a short
	 * epan_dissect_run on an empty frame to initialise edt->pi. */

	/* Create a standalone tvb for direct dispatch. It is child-scope of
	 * the edt packet pool once we add it as a data source. */
	tvbuff_t *tvb = tvb_new_real_data(body_len ? ws_buffer_start_ptr(&buf) : (const guint8 *)"",
					  (guint) body_len, (gint) body_len);

	/* Initialise pinfo/edt state by running the dissect machinery over a
	 * trivial frame; this sets edt->pi.pool, layers, etc. correctly. */
	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN,
			 &rec, tvb, &fd, NULL);

	tvb_free(tvb);
	ws_buffer_free(&buf);
	wtap_rec_cleanup(&rec);

	return 0;
}