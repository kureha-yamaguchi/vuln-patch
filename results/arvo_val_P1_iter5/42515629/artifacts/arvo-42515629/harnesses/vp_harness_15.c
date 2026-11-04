/* fuzzshark variant harness: H2 - get_form_key_value / dissect_form_urlencoded
 *
 * Route: WSP-over-UDP (port 2948) carrying content-type 0x92
 * (application/x-www-form-urlencoded, WSP well-known 0x12) so the WSP
 * dissector routes the body through dissect_form_urlencoded, which calls
 * get_form_key_value() + get_utf_8_string(). This harness drives the full
 * epan_dissect_run() path (dissect_record -> ... -> dissector_try_uint ->
 * dissect_wsp -> dissector_try_string -> dissect_form_urlencoded), a route
 * no accepted harness currently takes.
 *
 * We also add a direct metamorphic oracle on get_form_key_value /
 * get_utf_8_string: the decoded string length must not exceed the raw span,
 * and after percent-decoding strlen(decoded) must be <= span. A violation of
 * that relation is the exact root cause (span length > decoded buffer length)
 * and is reported even if no sanitizer fires.
 */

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

/* Public helpers from charsets.h (get_utf_8_string) and the urlencoded
 * dissector's local helper get_form_key_value which the accepted set already
 * links against. */
#include <epan/charsets.h>
#include <epan/tvbuff.h>
#include <epan/packet.h>

/* get_form_key_value is a project function (listed as already-callable). Its
 * prototype: gint get_form_key_value(tvbuff_t *tvb, char **ptr, gint offset, char delimiter) */
extern gint get_form_key_value(tvbuff_t *tvb, char **ptr, gint offset, char delimiter);

/* ---- one-time epan init ---- */

static epan_t *g_epan;
static epan_dissect_t *g_edt;
static int g_inited = 0;

static const nstime_t *
get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
make_epan(void)
{
	static const struct packet_provider_funcs funcs = {
		get_frame_ts, NULL, NULL, NULL
	};
	return epan_new(NULL, &funcs);
}

static void
cmdarg_err_cb(const char *fmt, va_list ap)
{
	fprintf(stderr, "fuzz: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

static void
cmdarg_err_cont_cb(const char *fmt, va_list ap)
{
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

static int
do_init(void)
{
	char *configuration_init_error;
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
	e_prefs *prefs_p;
	char *err_msg = NULL;

	ws_log_init("fuzzshark", NULL);
	cmdarg_err_init(cmdarg_err_cb, cmdarg_err_cont_cb);
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &report_routines);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();

	prefs_p = epan_load_settings();
	(void)prefs_p;

	/* reduce reassembly noise */
	prefs_set_pref("ip.defragment:FALSE", &err_msg); g_free(err_msg); err_msg = NULL;
	prefs_set_pref("ipv6.defragment:FALSE", &err_msg); g_free(err_msg); err_msg = NULL;
	prefs_set_pref("udp.try_heuristic_first:FALSE", &err_msg); g_free(err_msg); err_msg = NULL;
	prefs_apply_all();

	g_epan = make_epan();
	if (g_epan == NULL)
		return 0;
	g_edt = epan_dissect_new(g_epan, TRUE, TRUE);
	if (g_edt == NULL)
		return 0;

	return 1;
}

/* Build an Ethernet/IPv4/UDP frame carrying the WSP connectionless PDU with a
 * urlencoded body, splicing the fuzz bytes into the body.
 *
 * Layout we emit (encap = WTAP_ENCAP_ETHERNET so Frame -> eth -> ip -> udp
 * reach dissect_udp -> WSP via port 2948):
 *   Ethernet II header (14 bytes)
 *   IPv4 header (20 bytes)  protocol = 17 (UDP)
 *   UDP header (8 bytes)    src/dst port 2948
 *   WSP connectionless PDU:
 *       TID       (1 byte)  0x0b
 *       PDU type  (1 byte)  0x84 (Push)  -> leads to content-type + body
 *       headers-len (1 byte, uintvar) 0x01
 *       content-type (1 byte) 0x92  (0x12 | 0x80 = well-known urlencoded)
 *   Body: fuzz-controlled urlencoded data with truncated/invalid escapes.
 *
 * We do not clamp the body: the fuzzer owns it entirely. We prepend a couple
 * of mutation-friendly escape fragments only when the input is tiny, to seed
 * the "bare % at end" class.
 */

static guint16
ip_checksum(const guint8 *p, int len)
{
	guint32 sum = 0;
	int i;
	for (i = 0; i + 1 < len; i += 2)
		sum += (p[i] << 8) | p[i + 1];
	if (i < len)
		sum += p[i] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (guint16)(~sum & 0xffff);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_inited) {
		if (!do_init())
			return 0;
		g_inited = 1;
	}

	/* ----- Oracle / H2 direct probe: feed the raw fuzz bytes as a
	 * urlencoded body into get_form_key_value + get_utf_8_string, exactly
	 * as dissect_form_urlencoded does, but with an explicit relation check.
	 * This exercises the H2 site directly on a short/truncated-escape body.
	 */
	if (size > 0) {
		tvbuff_t *body_tvb = tvb_new_real_data(data, (guint)size, (guint)size);
		if (body_tvb != NULL) {
			gint offset = 0;
			int guard = 0;
			while (tvb_reported_length_remaining(body_tvb, offset) > 0 && guard++ < 64) {
				char *key = NULL, *value = NULL;
				gint next_offset;

				next_offset = get_form_key_value(body_tvb, &key, offset, '=');
				if (next_offset == -1)
					break;
				{
					gint span = next_offset - offset;
					if (span < 0) {
						fprintf(stderr, "[oracle:span-neg-key] span=%d\n", span);
						abort();
					}
					if (key != NULL) {
						gsize klen = strlen(key);
						/* decoded key must never be longer than the raw span */
						if ((gint)klen > span) {
							fprintf(stderr,
							    "[oracle:key-decoded-longer-than-span] strlen=%zu span=%d\n",
							    (size_t)klen, span);
							abort();
						}
						/* run the same decode the dissector runs */
						get_utf_8_string(NULL, (const guint8 *)key, span);
					}
				}
				offset = next_offset + 1;

				next_offset = get_form_key_value(body_tvb, &value, offset, '&');
				if (next_offset == -1)
					break;
				{
					gint span = next_offset - offset;
					if (span < 0) {
						fprintf(stderr, "[oracle:span-neg-val] span=%d\n", span);
						abort();
					}
					if (value != NULL) {
						gsize vlen = strlen(value);
						if ((gint)vlen > span) {
							fprintf(stderr,
							    "[oracle:val-decoded-longer-than-span] strlen=%zu span=%d\n",
							    (size_t)vlen, span);
							abort();
						}
						get_utf_8_string(NULL, (const guint8 *)value, span);
					}
				}
				offset = next_offset + 1;
			}
			tvb_free(body_tvb);
		}
	}

	/* ----- Full dissection route: WSP/UDP carrier -> dissect_form_urlencoded.
	 * Build the container around the fuzz-controlled body.
	 */
	{
		guint8 wsp_hdr[4];
		guint8 *frame;
		guint body_len = (guint)size;
		guint wsp_len;
		guint udp_payload_len;
		guint ip_total_len;
		guint frame_len;
		guint off;
		guint8 *udp_start;
		guint8 *ip_start;

		wsp_hdr[0] = 0x0b; /* TID */
		wsp_hdr[1] = 0x84; /* PDU type: Push */
		wsp_hdr[2] = 0x01; /* headers length (uintvar) = 1 */
		wsp_hdr[3] = 0x92; /* content-type well-known 0x12 (urlencoded) | 0x80 */

		wsp_len = sizeof(wsp_hdr) + body_len;
		udp_payload_len = wsp_len;

		frame_len = 14 /*eth*/ + 20 /*ip*/ + 8 /*udp*/ + udp_payload_len;

		frame = (guint8 *)g_malloc0(frame_len);
		off = 0;

		/* Ethernet II: dst, src, ethertype 0x0800 (IPv4) */
		memset(frame + off, 0x00, 12);
		off += 12;
		frame[off++] = 0x08;
		frame[off++] = 0x00;

		/* IPv4 header */
		ip_start = frame + off;
		ip_total_len = 20 + 8 + udp_payload_len;
		ip_start[0] = 0x45;             /* version=4, IHL=5 */
		ip_start[1] = 0x00;             /* DSCP/ECN */
		ip_start[2] = (guint8)(ip_total_len >> 8);
		ip_start[3] = (guint8)(ip_total_len & 0xff);
		ip_start[4] = 0x00; ip_start[5] = 0x00; /* id */
		ip_start[6] = 0x00; ip_start[7] = 0x00; /* flags/frag */
		ip_start[8] = 0x40;             /* ttl */
		ip_start[9] = 0x11;             /* protocol = UDP(17) */
		ip_start[10] = 0x00; ip_start[11] = 0x00; /* checksum (fill later) */
		ip_start[12] = 10; ip_start[13] = 0; ip_start[14] = 0; ip_start[15] = 1; /* src */
		ip_start[16] = 10; ip_start[17] = 0; ip_start[18] = 0; ip_start[19] = 2; /* dst */
		{
			guint16 ck = ip_checksum(ip_start, 20);
			ip_start[10] = (guint8)(ck >> 8);
			ip_start[11] = (guint8)(ck & 0xff);
		}
		off += 20;

		/* UDP header: ports 2948 (0x0B84) connectionless WSP */
		udp_start = frame + off;
		udp_start[0] = 0x0b; udp_start[1] = 0x84; /* src port 2948 */
		udp_start[2] = 0x0b; udp_start[3] = 0x84; /* dst port 2948 */
		{
			guint udp_total = 8 + udp_payload_len;
			udp_start[4] = (guint8)(udp_total >> 8);
			udp_start[5] = (guint8)(udp_total & 0xff);
		}
		udp_start[6] = 0x00; udp_start[7] = 0x00; /* checksum = 0 (disabled) */
		off += 8;

		/* WSP header */
		memcpy(frame + off, wsp_hdr, sizeof(wsp_hdr));
		off += sizeof(wsp_hdr);

		/* Body = fuzz bytes verbatim (no re-encoding) */
		if (body_len > 0)
			memcpy(frame + off, data, body_len);
		off += body_len;

		/* Dissect the synthetic Ethernet frame */
		{
			wtap_rec rec;
			frame_data fdlocal;
			tvbuff_t *tvb;

			wtap_rec_init(&rec);
			rec.rec_type = REC_TYPE_PACKET;
			rec.presence_flags = 0;
			rec.ts.secs = 0;
			rec.ts.nsecs = 0;
			rec.rec_header.packet_header.caplen = frame_len;
			rec.rec_header.packet_header.len = frame_len;
			rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

			frame_data_init(&fdlocal, 1, &rec, 0, 0);

			tvb = tvb_new_real_data(frame, frame_len, frame_len);
			if (tvb != NULL) {
				epan_dissect_run(g_edt, WTAP_FILE_TYPE_SUBTYPE_PCAP,
				    &rec, tvb, &fdlocal, NULL);
				epan_dissect_reset(g_edt);
				tvb_free(tvb);
			}

			frame_data_destroy(&fdlocal);
			wtap_rec_cleanup(&rec);
		}

		g_free(frame);
	}

	return 0;
}