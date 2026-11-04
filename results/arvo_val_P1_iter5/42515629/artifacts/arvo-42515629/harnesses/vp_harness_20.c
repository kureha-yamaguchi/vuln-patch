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
#include <epan/tvbuff.h>

#include <stdint.h>
#include <stddef.h>

/*
 * H3 harness: drive dissect_form_urlencoded through the HTTP body path
 * (HTTP/1.1 POST over TCP port 80, Content-Type: application/x-www-form-urlencoded)
 * rather than through the WSP/UDP carrier of the recorded PoC.
 *
 * The media_type dissector table maps "application/x-www-form-urlencoded"
 * to dissect_form_urlencoded; the HTTP dissector sets pinfo->match_string
 * and calls dissector_try_string_new. The decode/length mismatch in
 * get_form_key_value / get_utf_8_string is the same root cause, reached
 * along a carrier (HTTP over TCP) that WSP-seeded mutation never reaches.
 *
 * We keep the PoC's bytes-to-API mapping for the main input: the fuzz bytes
 * become the HTTP request body verbatim (no re-encoding), spliced after the
 * fixed HTTP request-line + headers scaffold.
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t http_tcp_handle;
static gboolean inited = FALSE;
static gboolean init_ok = FALSE;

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
fuzzshark_pref_set(const char *name, const char *value)
{
	char pref[4096];
	char *errmsg = NULL;
	prefs_set_pref_e ret;

	snprintf(pref, sizeof(pref), "%s:%s", name, value);
	ret = prefs_set_pref(pref, &errmsg);
	g_free(errmsg);
	return (ret == PREFS_SET_OK);
}

static void
do_init(void)
{
	char *configuration_init_error;
	char *err_msg = NULL;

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

	inited = TRUE;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("fuzzshark", vcmdarg_err);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return;
	}

	epan_load_settings();

	/* Disable reassembly/desegmentation so a single frame dissects directly. */
	fuzzshark_pref_set("tcp.desegment_tcp_streams", "FALSE");
	fuzzshark_pref_set("ip.defragment", "FALSE");
	fuzzshark_pref_set("http.desegment_headers", "FALSE");
	fuzzshark_pref_set("http.desegment_body", "FALSE");
	prefs_apply_all();

	/* We dissect starting at the TCP payload: route it to the HTTP dissector. */
	http_tcp_handle = find_dissector("http");
	if (http_tcp_handle == NULL) {
		fprintf(stderr, "no http dissector\n");
		return;
	}

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	init_ok = TRUE;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char hdr_pre[] =
		"POST / HTTP/1.1\r\n"
		"Host: x\r\n"
		"Content-Type: application/x-www-form-urlencoded\r\n"
		"Content-Length: ";
	static const char hdr_post[] = "\r\n\r\n";

	if (!inited)
		do_init();
	if (!init_ok)
		return 0;

	/* The fuzz bytes ARE the HTTP body (same bytes-to-API mapping as the PoC,
	 * no re-encoding). Content-Length is derived from the actual body size so
	 * the HTTP dissector hands the whole body to the media_type dissector. */
	{
		char clen[32];
		int clen_len = snprintf(clen, sizeof(clen), "%zu", size);
		size_t pre_len = sizeof(hdr_pre) - 1;
		size_t post_len = sizeof(hdr_post) - 1;
		size_t total = pre_len + (size_t)clen_len + post_len + size;

		guint8 *buf = (guint8 *)g_malloc(total);
		size_t off = 0;

		memcpy(buf + off, hdr_pre, pre_len);
		off += pre_len;
		memcpy(buf + off, clen, (size_t)clen_len);
		off += clen_len;
		memcpy(buf + off, hdr_post, post_len);
		off += post_len;
		if (size > 0) {
			memcpy(buf + off, data, size);
			off += size;
		}

		{
			wtap_rec rec;
			frame_data fdlocal;
			tvbuff_t *tvb;

			wtap_rec_init(&rec);
			rec.rec_type = REC_TYPE_PACKET;
			rec.presence_flags = 0;
			rec.ts.secs = 0;
			rec.ts.nsecs = 0;
			rec.rec_header.packet_header.caplen = (guint32)total;
			rec.rec_header.packet_header.len = (guint32)total;
			rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

			frame_data_init(&fdlocal, 1, &rec, 0, 0);

			tvb = tvb_new_real_data(buf, (guint)total, (guint)total);

			/* Set up pinfo so the HTTP dissector treats this as TCP port 80. */
			fuzz_edt->pi.srcport = 12345;
			fuzz_edt->pi.destport = 80;
			fuzz_edt->pi.ptype = PT_TCP;

			/* Run the full dissection pipeline. Dissectors catch their own
			 * exceptions; a real memory overread trips ASan directly. */
			epan_dissect_run(fuzz_edt, 0 /* file_type_subtype */, &rec,
			    tvb, &fdlocal, NULL);

			epan_dissect_reset(fuzz_edt);
			frame_data_destroy(&fdlocal);
			tvb_free(tvb);
			wtap_rec_cleanup(&rec);
		}

		g_free(buf);
	}

	return 0;
}