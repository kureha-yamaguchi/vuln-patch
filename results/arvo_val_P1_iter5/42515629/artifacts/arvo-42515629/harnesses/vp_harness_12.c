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

#include <stdint.h>
#include <stddef.h>

/*
 * H1 harness: dissect_form_urlencoded value-branch overread.
 *
 * Route: build a frame encapsulated as Ethernet -> IP -> UDP to port 2948
 * (WSP connectionless). dissect_wsp_fromudp -> dissect_wsp_common ->
 * dissector_try_string(media_type, "application/x-www-form-urlencoded")
 * -> dissect_form_urlencoded. We shape the WSP body so that a key=value
 * body is present, forcing the SECOND get_form_key_value('&') / get_utf_8_string
 * call (the value branch, which the recorded key-only PoC does not exercise).
 *
 * We do NOT re-encode the fuzz bytes: the body after the WSP content-type
 * byte is taken verbatim from the fuzzer, so the PoC remains a valid seed
 * and mutations drive '=' / '&' placement and the number of '%XX' escapes.
 */

static epan_t         *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int             fuzz_ready;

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
init_all(void)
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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("fuzzshark", vcmdarg_err);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();

	/* turn off reassembly so each packet stands alone */
	{
		char *errmsg = NULL;
		prefs_set_pref("ip.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("ipv6.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("udp.try_heuristic_first:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
	}
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	(void)err_msg;
	return 1;
}

/* ---- little-endian / big-endian frame building helpers ---- */

static void
put_u16_be(GByteArray *a, guint16 v)
{
	guint8 b[2];
	b[0] = (guint8)(v >> 8);
	b[1] = (guint8)(v & 0xff);
	g_byte_array_append(a, b, 2);
}

/*
 * Build an Ethernet(II)/IPv4/UDP frame carrying `payload` on UDP port 2948.
 * The returned GByteArray is owned by the caller and must be freed with
 * g_byte_array_free(.., TRUE).
 */
static GByteArray *
build_udp_wsp_frame(const guint8 *payload, guint plen)
{
	GByteArray *frame = g_byte_array_new();

	/* Ethernet II header: dst, src, type=0x0800 (IPv4) */
	static const guint8 eth_dst[6] = {0x00,0x00,0x00,0x00,0x00,0x01};
	static const guint8 eth_src[6] = {0x00,0x00,0x00,0x00,0x00,0x02};
	g_byte_array_append(frame, eth_dst, 6);
	g_byte_array_append(frame, eth_src, 6);
	put_u16_be(frame, 0x0800);

	/* IPv4 header (20 bytes, no options) */
	guint ip_total_len = 20 + 8 + plen;
	guint8 iph[20];
	memset(iph, 0, sizeof(iph));
	iph[0] = 0x45;                         /* version 4, IHL 5 */
	iph[1] = 0x00;                         /* DSCP/ECN */
	iph[2] = (guint8)(ip_total_len >> 8);  /* total length */
	iph[3] = (guint8)(ip_total_len & 0xff);
	iph[4] = 0x00; iph[5] = 0x00;          /* id */
	iph[6] = 0x40; iph[7] = 0x00;          /* flags: DF */
	iph[8] = 0x40;                         /* TTL */
	iph[9] = 0x11;                         /* protocol UDP */
	iph[10] = 0x00; iph[11] = 0x00;        /* checksum (unchecked) */
	iph[12] = 10; iph[13] = 0; iph[14] = 0; iph[15] = 1;  /* src 10.0.0.1 */
	iph[16] = 10; iph[17] = 0; iph[18] = 0; iph[19] = 2;  /* dst 10.0.0.2 */
	g_byte_array_append(frame, iph, 20);

	/* UDP header (8 bytes): src 0x0b84 (2948), dst 2948 */
	guint udp_len = 8 + plen;
	put_u16_be(frame, 0x0b84);             /* src port 2948 */
	put_u16_be(frame, 0x0b84);             /* dst port 2948 */
	put_u16_be(frame, (guint16)udp_len);   /* length */
	put_u16_be(frame, 0x0000);             /* checksum (unchecked) */

	/* WSP payload */
	if (plen > 0)
		g_byte_array_append(frame, payload, plen);

	return frame;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!fuzz_ready) {
		if (!init_all())
			return 0;
		fuzz_ready = 1;
	}

	if (size < 1)
		return 0;
	if (size > 60000)
		size = 60000;

	/*
	 * Build a WSP connectionless PDU that routes its body to the
	 * media_type table entry "application/x-www-form-urlencoded".
	 *
	 * WSP body layout for a Push/Reply with content-type:
	 *   [TID] [PDU type] [headers-length uintvar] [content-type ...] [data]
	 *
	 * We emit a fixed scaffold that makes the WSP dissector pick the
	 * well-known content-type 0x12 (application/x-www-form-urlencoded,
	 * encoded as 0x92 short form), then splice the fuzzer bytes in as
	 * the urlencoded body verbatim. The first fuzz byte becomes the WSP
	 * TID so mutations still vary the carrier a little, but the rest is
	 * the form body the fuzzer owns.
	 */
	GByteArray *wsp = g_byte_array_new();

	/* TID byte (owned by fuzzer, anchors PoC first byte 0x0b) */
	guint8 tid = data[0];
	g_byte_array_append(wsp, &tid, 1);

	/* PDU type 0x06 == Push */
	guint8 pdu = 0x06;
	g_byte_array_append(wsp, &pdu, 1);

	/* Headers length uintvar = 1 (just the content-type byte) */
	guint8 hdrlen = 0x01;
	g_byte_array_append(wsp, &hdrlen, 1);

	/* Content-type: well-known 0x12 in short form -> 0x92 */
	guint8 ctype = 0x92;
	g_byte_array_append(wsp, &ctype, 1);

	/*
	 * Remaining fuzz bytes form the urlencoded body verbatim.
	 * This is the field where '=' / '&' delimiters and '%XX' escapes live,
	 * driving the value-branch get_utf_8_string overread (H1).
	 */
	if (size > 1)
		g_byte_array_append(wsp, data + 1, size - 1);

	GByteArray *frame = build_udp_wsp_frame(wsp->data, wsp->len);

	/* Dissect the synthetic frame. */
	static wtap_rec rec;
	frame_data fdlocal;
	tvbuff_t *tvb;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.rec_header.packet_header.caplen = frame->len;
	rec.rec_header.packet_header.len    = frame->len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;
	rec.presence_flags = WTAP_HAS_CAP_LEN;

	frame_data_init(&fdlocal, 1, &rec, 0, 0);

	tvb = tvb_new_real_data(frame->data, frame->len, frame->len);

	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_PCAP, &rec,
	                 tvb, &fdlocal, NULL);

	epan_dissect_reset(fuzz_edt);
	frame_data_destroy(&fdlocal);
	tvb_free(tvb);

	g_byte_array_free(frame, TRUE);
	g_byte_array_free(wsp, TRUE);

	return 0;
}