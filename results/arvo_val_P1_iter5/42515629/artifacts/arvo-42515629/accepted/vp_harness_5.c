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
#include <epan/column.h>
#include <epan/column-info.h>
#include <epan/packet.h>
#include <epan/tvbuff.h>
#include <epan/frame_data.h>
#include <wsutil/privileges.h>
#include <wiretap/wtap.h>

/*
 * H2 harness: drive get_form_key_value / get_utf_8_string via the WSP-over-UDP
 * route exactly like the recorded PoC, but let the fuzzer own the urlencoded
 * body so that it can place truncated/invalid percent-escapes ('%', '%4',
 * '%%%', '%zz=', '+%') at the buffer end. The decoded buffer then diverges
 * from the raw span length passed to get_utf_8_string.
 *
 * We build a UDP/IPv4/Ethernet frame in-harness, targeting UDP port 2948
 * (WSP connectionless), and prepend the WSP connectionless header that routes
 * the body to the media_type table entry application/x-www-form-urlencoded
 * (well-known content type 0x12, encoded 0x92).
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int initialized = 0;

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
		fuzz_get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static int
do_init(void)
{
	init_process_policies();

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	fuzz_epan = fuzz_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static guint32 framenum = 0;

	if (!initialized) {
		if (!do_init()) {
			/* Cannot initialise; nothing we can do. */
			return 0;
		}
		initialized = 1;
	}

	/*
	 * Build a WSP connectionless PDU carrying the fuzzed body.
	 *
	 * WSP connectionless "Push" style minimal header shaped like the PoC:
	 *   0b              TID / PDU type area (PoC byte 0)
	 *   84              header length indicator region (PoC byte 1)
	 *   ...             then content-type octet 0x92 (= well-known 0x12,
	 *                   high bit set) selecting x-www-form-urlencoded
	 *
	 * We reproduce the PoC's leading scaffold bytes verbatim so the WSP
	 * dissector routes the remainder to the urlencoded media dissector,
	 * then splice the fuzz bytes in as the urlencoded body.
	 *
	 * PoC: 0b 84 20 20 20 20 20 ff 20 06 01 92 25 41 41
	 * The 0x92 is the content-type; everything after is the body ("%AA").
	 * We keep the fixed prefix and let the fuzzer vary the body.
	 */

	/* Fixed WSP scaffold leading up to (and including) the content-type. */
	static const guint8 wsp_prefix[] = {
		0x0b, 0x84, 0x20, 0x20, 0x20, 0x20, 0x20,
		0xff, 0x20, 0x06, 0x01, 0x92
	};
	const size_t wsp_prefix_len = sizeof(wsp_prefix);

	/* The fuzzed body (urlencoded data). */
	const uint8_t *body = data;
	size_t body_len = size;

	/* Cap body to keep per-input work small. */
	if (body_len > 2048)
		body_len = 2048;

	size_t wsp_len = wsp_prefix_len + body_len;

	/* Build Ethernet + IPv4 + UDP headers around the WSP payload. */
	/* Ethernet = 14 bytes, IPv4 = 20 bytes, UDP = 8 bytes. */
	const size_t eth_len = 14;
	const size_t ip_len = 20;
	const size_t udp_hdr_len = 8;

	size_t udp_total = udp_hdr_len + wsp_len;
	size_t ip_total = ip_len + udp_total;
	size_t frame_len = eth_len + ip_total;

	if (frame_len > 65535)
		return 0;

	guint8 *frame = (guint8 *) g_malloc0(frame_len);
	size_t off = 0;

	/* ---- Ethernet header ---- */
	/* dst MAC */
	memset(frame + off, 0x00, 6); off += 6;
	/* src MAC */
	memset(frame + off, 0x00, 6); off += 6;
	/* EtherType = IPv4 (0x0800) */
	frame[off++] = 0x08;
	frame[off++] = 0x00;

	/* ---- IPv4 header ---- */
	size_t ip_off = off;
	frame[off++] = 0x45;                 /* version 4, IHL 5 */
	frame[off++] = 0x00;                 /* DSCP/ECN */
	frame[off++] = (guint8)((ip_total >> 8) & 0xff); /* total length hi */
	frame[off++] = (guint8)(ip_total & 0xff);        /* total length lo */
	frame[off++] = 0x00; frame[off++] = 0x00;        /* identification */
	frame[off++] = 0x40; frame[off++] = 0x00;        /* flags/frag (DF) */
	frame[off++] = 0x40;                 /* TTL */
	frame[off++] = 0x11;                 /* protocol = UDP (17) */
	frame[off++] = 0x00; frame[off++] = 0x00;        /* checksum (0 = skip) */
	/* src IP */
	frame[off++] = 0x7f; frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x01;
	/* dst IP */
	frame[off++] = 0x7f; frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x01;
	(void)ip_off;

	/* ---- UDP header ---- */
	/* src port 2948 (WSP connectionless) */
	frame[off++] = (guint8)((2948 >> 8) & 0xff);
	frame[off++] = (guint8)(2948 & 0xff);
	/* dst port 2948 */
	frame[off++] = (guint8)((2948 >> 8) & 0xff);
	frame[off++] = (guint8)(2948 & 0xff);
	/* UDP length */
	frame[off++] = (guint8)((udp_total >> 8) & 0xff);
	frame[off++] = (guint8)(udp_total & 0xff);
	/* UDP checksum (0 = none) */
	frame[off++] = 0x00; frame[off++] = 0x00;

	/* ---- WSP payload ---- */
	memcpy(frame + off, wsp_prefix, wsp_prefix_len);
	off += wsp_prefix_len;
	if (body_len) {
		memcpy(frame + off, body, body_len);
		off += body_len;
	}

	/* Set up the wtap record / frame_data for an Ethernet frame. */
	wtap_rec rec;
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32) frame_len;
	rec.rec_header.packet_header.len = (guint32) frame_len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

	frame_data fd;
	memset(&fd, 0, sizeof(fd));
	frame_data_init(&fd, ++framenum, &rec, 0, 0);

	tvbuff_t *tvb = tvb_new_real_data(frame, (guint) frame_len, (gint) frame_len);

	/*
	 * epan_dissect_run catches dissector exceptions internally, so we do
	 * not need TRY/CATCH macros here. It drives dissect_record ->
	 * dissect_frame -> eth -> ip -> udp -> wsp -> urlencoded, exercising
	 * get_form_key_value / get_utf_8_string with the fuzzed body.
	 */
	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec, tvb, &fd, NULL);

	epan_dissect_reset(fuzz_edt);
	frame_data_destroy(&fd);
	tvb_free(tvb);
	g_free(frame);

	return 0;
}