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

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

#include <stdint.h>
#include <stddef.h>

/*
 * H2 harness: drive deliberately-malformed percent-escaped bodies into
 * get_form_key_value / get_utf_8_string, via the WSP-over-UDP carrier
 * exactly as the recorded PoC does.
 *
 * Scaffold:
 *   - we hand a raw WSP connectionless PDU to the "wsp" dissector table
 *     entry for UDP (dissect_wsp_fromudp), via epan_dissect_run with an
 *     encap of WTAP_ENCAP_WFLEET? No -- we instead feed the full frame
 *     through the generic file-level dissection used by fuzzshark: we
 *     build a wtap_rec with pkt_encap set to a UDP-carrying encap and let
 *     the normal dissection chain route us. The simplest reliable route
 *     that mirrors the PoC is to dissect directly with the frame handle
 *     using a user-supplied encapsulation that reaches UDP port 2948.
 *
 * To keep the harness clean and fast we reuse the fuzzshark-style
 * one-time init and then run the generic epan dissection path over the
 * fuzzed bytes.  The fuzzer owns the WSP/body bytes; we only prepend the
 * fixed WSP header + content-type that routes to
 * application/x-www-form-urlencoded, then splice the fuzz bytes (the
 * urlencoded body, with its '%' escapes) into the body.
 */

static int initialized = 0;
static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;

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
do_init(void)
{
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
	char *configuration_init_error;
	char *err_msg = NULL;
	e_prefs *prefs_p;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("oss-fuzzshark", NULL);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	/* Apply preferences */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzzshark_get_frame_ts(NULL, 0);

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/*
 * Build a WSP connectionless PDU that routes its body to
 * application/x-www-form-urlencoded, mirroring the PoC layout
 * (first bytes: 0b 84 20 ... 92 ...). The PoC's 0x92 is the
 * encoded well-known content type 0x12 for x-www-form-urlencoded.
 *
 * We give the dissection engine a UDP/IP frame on port 2948 so the
 * generic dissector chain reaches dissect_wsp_fromudp -> dissect_wsp_common
 * -> the media_type string table -> dissect_form_urlencoded.
 */

/* IPv4 + UDP header template; dst port 2948 (0x0B84) = WSP connectionless. */
static const guint8 ip_udp_prefix[] = {
	/* IPv4 header (20 bytes) */
	0x45, 0x00, 0x00, 0x00,       /* ver/ihl, tos, total len (fixed up) */
	0x00, 0x00, 0x40, 0x00,       /* id, flags/frag */
	0x40, 0x11, 0x00, 0x00,       /* ttl, proto=UDP(17), checksum (0) */
	0x7f, 0x00, 0x00, 0x01,       /* src 127.0.0.1 */
	0x7f, 0x00, 0x00, 0x01,       /* dst 127.0.0.1 */
	/* UDP header (8 bytes) */
	0x0b, 0x84, 0x0b, 0x84,       /* src 2948, dst 2948 (WSP) */
	0x00, 0x00, 0x00, 0x00        /* len (fixed up), checksum (0) */
};

/* WSP connectionless header + content-type for x-www-form-urlencoded.
 * Layout chosen to mirror the PoC's WSP framing:
 *   TID, PDU type (Push=0x06), headers-len, content-type 0x92. */
static const guint8 wsp_prefix[] = {
	0x00,        /* TID */
	0x06,        /* PDU type: Push */
	0x01,        /* headers length = 1 */
	0x92         /* well-known content type 0x12 | 0x80 = x-www-form-urlencoded */
};

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (!do_init())
			return 0;
		initialized = 1;
	}

	/* The fuzzer owns the urlencoded body. Keep its bytes verbatim so
	 * the recorded PoC remains a valid seed; H2 seeds want things like
	 * bodies ending in '%', '%4', '%%%', '%zz=', '+%'. */
	const uint8_t *body = data;
	size_t body_len = size;

	/* Build the full frame: IP+UDP | WSP header | body */
	size_t frame_len = sizeof(ip_udp_prefix) + sizeof(wsp_prefix) + body_len;
	if (frame_len > 65535)
		frame_len = 65535;

	guint8 *frame = (guint8 *) g_malloc(frame_len);
	size_t off = 0;

	memcpy(frame + off, ip_udp_prefix, sizeof(ip_udp_prefix));
	off += sizeof(ip_udp_prefix);
	memcpy(frame + off, wsp_prefix, sizeof(wsp_prefix));
	off += sizeof(wsp_prefix);

	size_t avail_body = frame_len - off;
	if (body_len > avail_body)
		body_len = avail_body;
	if (body_len > 0)
		memcpy(frame + off, body, body_len);
	off += body_len;

	frame_len = off;

	/* Fix up IPv4 total length and UDP length so the stack accepts it. */
	guint16 ip_total = (guint16) frame_len;
	frame[2] = (ip_total >> 8) & 0xff;
	frame[3] = ip_total & 0xff;
	guint16 udp_len = (guint16) (frame_len - 20);
	frame[24] = (udp_len >> 8) & 0xff;
	frame[25] = udp_len & 0xff;

	/* Set up a wtap record describing a raw IPv4 frame. */
	wtap_rec rec;
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32) frame_len;
	rec.rec_header.packet_header.len = (guint32) frame_len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_RAW_IP;

	frame_data fdlocal;
	memset(&fdlocal, 0, sizeof(fdlocal));
	fdlocal.num = 1;
	fdlocal.pkt_len = (guint32) frame_len;
	fdlocal.cap_len = (guint32) frame_len;
	fdlocal.file_off = 0;
	fdlocal.subnum = 0;
	fdlocal.has_ts = 0;

	tvbuff_t *tvb = tvb_new_real_data(frame, (guint) frame_len, (gint) frame_len);

	epan_dissect_reset(fuzz_edt);

	TRY {
		epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_PCAP,
				 &rec, tvb, &fdlocal, NULL);
	}
	CATCH_ALL {
	}
	ENDTRY;

	g_free(frame);
	return 0;
}