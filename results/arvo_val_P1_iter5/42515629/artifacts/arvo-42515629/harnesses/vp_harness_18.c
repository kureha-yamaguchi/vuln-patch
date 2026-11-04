#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <ui/cmdarg_err.h>
#include <ui/failure_message.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>
#include <wiretap/wtap.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/tvbuff.h>

/*
 * H3: dissect_form_urlencoded reached via HTTP body over TCP (not WSP).
 *
 * Route: build an HTTP/1.1 POST over TCP to port 80 carrying a
 * Content-Type: application/x-www-form-urlencoded body. The HTTP dissector
 * routes the body to the media_type table entry for
 * 'application/x-www-form-urlencoded', i.e. dissect_form_urlencoded, which
 * calls get_utf_8_string with a span length that does not match the
 * percent-decoded buffer length. This is a different carrier than the PoC's
 * WSP/UDP path.
 *
 * The fuzz bytes become the HTTP request body (with a fixed header scaffold),
 * so the fuzzer owns the key=value / percent-escape content that drives the
 * overread.
 */

static const struct packet_provider_funcs funcs = { NULL, NULL, NULL, NULL };

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t http_handle;

static const nstime_t *
get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static int
fuzz_pref_set(const char *name, const char *value)
{
	char pref[4096];
	char *errmsg = NULL;
	prefs_set_pref_e ret;

	snprintf(pref, sizeof(pref), "%s:%s", name, value);
	ret = prefs_set_pref(pref, &errmsg);
	g_free(errmsg);
	return (ret == PREFS_SET_OK);
}

static int
fuzz_init_once(void)
{
	static int initialized = 0;
	static int ok = 0;
	char *configuration_init_error;
	char *err_msg = NULL;

	if (initialized)
		return ok;
	initialized = 1;

	static const struct packet_provider_funcs prov_funcs = {
		get_frame_ts, NULL, NULL, NULL
	};

	ws_log_init("fuzzshark", NULL);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	g_free(configuration_init_error);

	static const struct report_message_routines report_routines = {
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
	init_report_message("fuzzshark", &report_routines);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();

	/* Turn off reassembly / desegmentation so the body is dissected inline. */
	fuzz_pref_set("ip.defragment", "FALSE");
	fuzz_pref_set("ipv6.defragment", "FALSE");
	fuzz_pref_set("tcp.desegment_tcp_streams", "FALSE");
	prefs_apply_all();

	http_handle = find_dissector("http");

	fuzz_epan = epan_new(NULL, &prov_funcs);
	if (fuzz_epan == NULL)
		return 0;

	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (fuzz_edt == NULL)
		return 0;

	g_free(err_msg);

	ok = (http_handle != NULL);
	return ok;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!fuzz_init_once())
		return 0;
	if (http_handle == NULL)
		return 0;

	/*
	 * Build an HTTP request buffer: fixed POST scaffold + fuzzed body.
	 * The Content-Length is set to the actual body length so the HTTP
	 * dissector hands the whole body to the urlencoded media dissector.
	 */
	const char *hdr_fmt =
		"POST / HTTP/1.1\r\n"
		"Host: x\r\n"
		"Content-Type: application/x-www-form-urlencoded\r\n"
		"Content-Length: %zu\r\n"
		"\r\n";

	/* Cap body so per-input work stays small/fast. */
	size_t body_len = size;
	if (body_len > 4096)
		body_len = 4096;

	char hdr[256];
	int hdr_n = snprintf(hdr, sizeof(hdr), hdr_fmt, body_len);
	if (hdr_n < 0)
		return 0;

	size_t total = (size_t)hdr_n + body_len;
	if (total == 0 || total > 65535)
		return 0;

	guint8 *buf = (guint8 *)g_malloc(total);
	memcpy(buf, hdr, (size_t)hdr_n);
	if (body_len > 0)
		memcpy(buf + hdr_n, data, body_len);

	/* Set up a frame/record and run the HTTP dissector directly. */
	static guint32 framenum = 0;
	framenum++;

	wtap_rec rec;
	wtap_rec_init(&rec);
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)total;
	rec.rec_header.packet_header.len = (guint32)total;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

	frame_data fdata;
	memset(&fdata, 0, sizeof(fdata));
	frame_data_init(&fdata, framenum, &rec, 0, 0);

	epan_dissect_reset(fuzz_edt);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)total, (guint)total);

	/*
	 * Prime pinfo so the HTTP dissector treats this as TCP port 80.
	 * We drive the HTTP handle directly via epan's dissect machinery by
	 * setting up ports on the packet_info before calling the dissector.
	 */
	packet_info *pinfo = &fuzz_edt->pi;
	pinfo->epan = fuzz_epan;
	pinfo->pool = fuzz_edt->pi.pool;
	pinfo->fd = &fdata;
	pinfo->rec = &rec;
	pinfo->num = framenum;
	pinfo->ptype = PT_TCP;
	pinfo->srcport = 12345;
	pinfo->destport = 80;
	pinfo->match_uint = 80;
	pinfo->can_desegment = 0;
	pinfo->saved_can_desegment = 0;
	pinfo->layers = wmem_list_new(pinfo->pool);
	pinfo->current_proto = "<frame>";

	add_new_data_source(pinfo, tvb, "HTTP body");

	TRY {
		call_dissector_only(http_handle, tvb, pinfo, fuzz_edt->tree, NULL);
	}
	CATCH_ALL {
		/* swallow dissector exceptions; we only care about memory faults */
	}
	ENDTRY;

	tvb_free(tvb);
	frame_data_destroy(&fdata);
	wtap_rec_cleanup(&rec);
	g_free(buf);

	return 0;
}