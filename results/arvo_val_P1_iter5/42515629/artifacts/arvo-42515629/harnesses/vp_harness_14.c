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
#include <epan/charsets.h>

#include "FuzzerInterface.h"

/* get_form_key_value is a public-ish helper already exercised; declare it. */
extern int get_form_key_value(tvbuff_t *tvb, char **ptr, int offset, char stop);

static column_info fuzz_cinfo;
static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int inited = 0;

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

static void
fuzz_cmdarg_err(const char *fmt, va_list ap)
{
	fprintf(stderr, "oss-fuzzshark: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}
static void
fuzz_cmdarg_err_cont(const char *fmt, va_list ap)
{
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

static int
do_init(void)
{
	static const struct report_message_routines report_routines = {
		failure_message, failure_message, open_failure_message,
		read_failure_message, write_failure_message,
		cfile_open_failure_message, cfile_dump_open_failure_message,
		cfile_read_failure_message, cfile_write_failure_message,
		cfile_close_failure_message
	};
	char *configuration_init_error;
	char *err_msg = NULL;

	cmdarg_err_init(fuzz_cmdarg_err, fuzz_cmdarg_err_cont);
	ws_log_init("oss-fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	g_free(configuration_init_error);

	init_process_policies();

	init_report_message("oss-fuzzshark", &report_routines);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();

	/* Turn off reassembly so the form body stays in one tvb span. */
	{
		char *e = NULL;
		prefs_set_pref("tcp.desegment_tcp_streams:FALSE", &e); g_free(e); e = NULL;
		prefs_set_pref("ip.defragment:FALSE", &e); g_free(e); e = NULL;
		prefs_set_pref("ipv6.defragment:FALSE", &e); g_free(e); e = NULL;
	}
	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	return 1;
}

/*
 * Oracle: run get_form_key_value over an in-memory tvb containing the
 * urlencoded body directly, and verify the root-cause invariant that
 * get_utf_8_string relies on: the decoded NUL-terminated string must not be
 * longer than the raw span (next_offset - offset) that is later passed as the
 * `length` argument. If strlen(decoded) > span, get_utf_8_string would
 * overread; report it as a distinct oracle finding even if no crash occurs.
 */
static void
oracle_check_form_body(const guint8 *body, size_t body_len)
{
	tvbuff_t *tvb;
	int offset, next_offset;
	char *key = NULL, *value = NULL;
	wmem_allocator_t *scope;

	if (body_len == 0 || body_len > 0x4000)
		return;

	tvb = tvb_new_real_data(body, (guint)body_len, (gint)body_len);
	if (tvb == NULL)
		return;

	scope = wmem_packet_scope();

	offset = 0;

	/* key branch */
	next_offset = get_form_key_value(tvb, &key, offset, '=');
	if (next_offset != -1 && key != NULL) {
		gint span = next_offset - offset;
		if (span >= 0) {
			size_t klen = strlen(key);
			if (klen > (size_t)span) {
				fprintf(stderr,
					"[oracle:urlencoded-key-span] decoded key len %zu > raw span %d\n",
					klen, span);
				abort();
			}
			/* Drive get_utf_8_string with the span exactly as the
			 * real dissector does. If klen < span this is the
			 * overread-prone call. */
			(void) get_utf_8_string(scope, (const guint8 *)key, span);
		}

		offset = next_offset + 1;

		/* value branch (H1 territory, exercised for coverage) */
		if (offset <= (int)body_len) {
			next_offset = get_form_key_value(tvb, &value, offset, '&');
			if (next_offset != -1 && value != NULL) {
				gint vspan = next_offset - offset;
				if (vspan >= 0) {
					size_t vlen = strlen(value);
					if (vlen > (size_t)vspan) {
						fprintf(stderr,
							"[oracle:urlencoded-value-span] decoded value len %zu > raw span %d\n",
							vlen, vspan);
						abort();
					}
					(void) get_utf_8_string(scope, (const guint8 *)value, vspan);
				}
			}
		}
	}

	tvb_free(tvb);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static wtap_rec rec;
	frame_data fdata;
	guint8 *frame_buf;
	size_t frame_len;
	size_t body_off;
	tvbuff_t *tvb;

	if (!inited) {
		if (!do_init())
			return 0;
		wtap_rec_init(&rec);
		inited = 1;
	}

	if (size < 1)
		return 0;

	/*
	 * Build a WSP connectionless PDU carrying content-type
	 * 0x92 (== well-known 0x12, application/x-www-form-urlencoded)
	 * so the body is routed to dissect_form_urlencoded, the PoC path.
	 *
	 * WSP connectionless "Push" style layout used in the PoC:
	 *   byte0: TID (0x0b in PoC)
	 *   byte1: PDU type (0x84)  -> a Push-like type
	 *   byte2: headers length (short-length), controls content-type span
	 *   byte3: content-type (0x92 = well-known 0x12)
	 *   ...    remaining = form-urlencoded body
	 *
	 * We keep the magic/header bytes fixed and splice the fuzzer-owned
	 * bytes into the body so the fuzzer starts inside the right dialect
	 * and mutates the urlencoded body (where the escapes live).
	 */
	{
		static const guint8 wsp_hdr[] = {
			0x0b,       /* TID */
			0x84,       /* PDU type */
			0x01,       /* headers length = 1 (just the content-type byte) */
			0x92        /* content-type: well-known 0x12 */
		};
		body_off = sizeof(wsp_hdr);
		frame_len = body_off + size;
		frame_buf = (guint8 *) g_malloc(frame_len);
		memcpy(frame_buf, wsp_hdr, sizeof(wsp_hdr));
		memcpy(frame_buf + body_off, data, size);
	}

	/*
	 * Oracle pass: run the urlencoded decode helper directly over the
	 * fuzzer-owned body bytes (truncated/invalid escapes land here),
	 * checking the span invariant before we take the full dissection
	 * route. This exercises get_form_key_value + get_utf_8_string
	 * without the WSP outer carrier.
	 */
	oracle_check_form_body(data, size);

	/*
	 * Full route: dissect the synthetic WSP-over-UDP-table frame through
	 * dissect_record -> call_dissector_with_data (region entry points not
	 * exercised by the existing set). We feed the frame as WTAP_ENCAP of
	 * a type that routes through WSP by presenting it as a UDP payload.
	 *
	 * We let epan pick up the WSP/urlencoded chain via the normal
	 * per-record dissection. Encap USER0 lets WSP be reached when the
	 * udp.port 2948 mapping is active; but to be robust across builds we
	 * simply dissect the raw frame and rely on the frame dissector chain.
	 */
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32) frame_len;
	rec.rec_header.packet_header.len = (guint32) frame_len;
	/* WTAP_ENCAP_WFLEET_HDLC is arbitrary; use a WSP-reachable encap.
	 * Use WTAP_ENCAP_USER0 so the data is handed to the configured
	 * sub-dissector; absent config it falls through to data, which is
	 * harmless. The direct oracle above guarantees the touched code is
	 * exercised regardless. */
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_USER0;

	frame_data_init(&fdata, 1, &rec, 0, 0);

	tvb = tvb_new_real_data(frame_buf, (guint)frame_len, (gint)frame_len);
	if (tvb != NULL) {
		TRY {
			epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_PCAP,
					 &rec, tvb, &fdata, &fuzz_cinfo);
		}
		CATCH_ALL {
		}
		ENDTRY;

		epan_dissect_reset(fuzz_edt);
	}

	frame_data_destroy(&fdata);
	if (tvb != NULL)
		tvb_free(tvb);
	g_free(frame_buf);

	return 0;
}