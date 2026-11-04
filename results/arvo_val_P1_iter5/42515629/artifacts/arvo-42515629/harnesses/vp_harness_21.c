#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>
#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/packet.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/wslog.h>
#include <wsutil/report_message.h>
#include <ui/failure_message.h>
#include <wiretap/wtap.h>

/* ---- one-time init, modelled on fuzzshark.c ---- */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int initialized;

static const nstime_t *
fuzz_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
fuzz_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		fuzz_get_frame_ts, NULL, NULL, NULL
	};
	return epan_new(NULL, &funcs);
}

static int
do_init(void)
{
	char *configuration_init_error;
	static const struct report_message_routines report_routines = {
		failure_message, failure_message, open_failure_message,
		read_failure_message, write_failure_message,
		cfile_open_failure_message, cfile_dump_open_failure_message,
		cfile_read_failure_message, cfile_write_failure_message,
		cfile_close_failure_message
	};

	ws_log_init("fuzzshark", NULL);
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error) {
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &report_routines);
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE))
		return 0;

	epan_load_settings();

	/* reduce reassembly surprises */
	{
		char *errmsg = NULL;
		prefs_set_pref("ip.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("udp.try_heuristic_first:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
	}
	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	return 1;
}

/*
 * Build a WSP connectionless (over UDP) PDU whose body is routed to the
 * media_type table entry "application/x-www-form-urlencoded".
 *
 * WSP connectionless Push layout:
 *   TID            (1 byte)
 *   PDU type       (1 byte)  0x06 = Push
 *   headers length (uintvar) length of content-type + headers
 *   content-type ... (well-known 0x12 = application/x-www-form-urlencoded,
 *                     short-integer encoded as 0x92)
 *   body ...
 *
 * The fuzzer owns the body bytes (the urlencoded key/value with %XX escapes).
 */
static tvbuff_t *
build_wsp_tvb(epan_dissect_t *edt, const uint8_t *body, size_t body_len)
{
	static guint8 buf[4096];
	size_t off = 0;

	buf[off++] = 0x00;        /* TID */
	buf[off++] = 0x06;        /* PDU type: Push */
	buf[off++] = 0x01;        /* headers length = 1 (just the content type) */
	buf[off++] = 0x92;        /* content type: well-known 0x12 (short-integer) */

	if (body_len > sizeof(buf) - off)
		body_len = sizeof(buf) - off;
	memcpy(buf + off, body, body_len);
	off += body_len;

	return tvb_new_real_data(buf, (guint)off, (guint)off);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static frame_data fd;
	wtap_rec rec;
	tvbuff_t *tvb;
	dissector_handle_t wsp_handle;

	if (!initialized) {
		if (!do_init())
			return 0;
		initialized = 1;
	}

	/* Need at least a little body; if empty, synthesize a lead-byte seed. */
	uint8_t seed[] = { 'k', '=', '%', 'E', '0', '%', 'A', '0' };
	const uint8_t *body = data;
	size_t body_len = size;
	if (body_len == 0) {
		body = seed;
		body_len = sizeof(seed);
	}

	/* We want to reach dissect_form_urlencoded via WSP over UDP.
	 * Use the "wsp" dissector directly on a hand-built WSP PDU; the WSP
	 * dissector will route the body to the urlencoded media_type handler,
	 * which calls get_utf_8_string with the raw span length while the
	 * percent-decoded buffer is shorter -> continuation-byte overread. */
	wsp_handle = find_dissector("wsp");
	if (wsp_handle == NULL)
		return 0;

	wtap_rec_init(&rec);
	rec.rec_type = REC_TYPE_PACKET;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_NONE;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;

	frame_data_init(&fd, 1, &rec, 0, 0);

	epan_dissect_reset(fuzz_edt);

	tvb = build_wsp_tvb(fuzz_edt, body, body_len);

	/* Set up pinfo enough for the call, then drive the WSP dissector. */
	fuzz_edt->pi.rec = &rec;
	fuzz_edt->pi.fd = &fd;

	/* src/dst ports chosen like the WSP connectionless well-known port so
	 * any internal port-based routing inside wsp behaves as in the PoC. */
	fuzz_edt->pi.srcport = 2948;
	fuzz_edt->pi.destport = 2948;
	fuzz_edt->pi.ptype = PT_UDP;

	TRY {
		call_dissector(wsp_handle, tvb, &fuzz_edt->pi, fuzz_edt->tree);
	}
	CATCH_ALL {
	}
	ENDTRY;

	tvb_free(tvb);
	frame_data_destroy(&fd);
	wtap_rec_cleanup(&rec);

	return 0;
}