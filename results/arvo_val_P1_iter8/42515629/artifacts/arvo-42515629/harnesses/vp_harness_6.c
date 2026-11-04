#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/frame_data.h>
#include <epan/column-info.h>

#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>

#include <wiretap/wtap.h>

static int initialized = 0;
static epan_t *fuzz_epan = NULL;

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
		get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static void
do_init(void)
{
	char *err = NULL;

	/* wiretap must be initialized before epan so the encap table exists */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		/* nothing more we can do */
	}
	(void)err;

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	prefs_apply_all();

	fuzz_epan = make_epan();
}

/*
 * Build a minimal UDP/IPv4/Ethernet frame carrying the fuzzer-controlled
 * payload, hand it to the WTAP_ENCAP_ETHERNET decoder via a full
 * epan_dissect_run.  The udp.port table (the configured FUZZ_DISSECTOR_TABLE
 * for this build) dispatches to subdissectors -- including, for ports that
 * resolve to media-type/string handlers, the UTF-8 string extraction path
 * reached through get_utf_8_string / tvb_get_utf_8_string.
 *
 * The fuzzer owns the UDP destination port (carved from the first bytes) and
 * the entire UDP payload body, so its mutations drive which subdissector runs
 * and what bytes that dissector's ENC_UTF_8 fields see.
 */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		do_init();
		initialized = 1;
	}
	if (fuzz_epan == NULL)
		return 0;

	/* Carve a 16-bit destination port from the first two bytes. */
	guint16 dst_port = 0;
	const uint8_t *payload = data;
	size_t payload_len = size;
	if (size >= 2) {
		dst_port = (guint16)((data[0] << 8) | data[1]);
		payload = data + 2;
		payload_len = size - 2;
	}

	/* Cap payload to keep per-input work small. */
	if (payload_len > 2048)
		payload_len = 2048;

	/* Assemble Ethernet(14) + IPv4(20) + UDP(8) + payload. */
	size_t eth_len = 14;
	size_t ip_len = 20;
	size_t udp_len = 8;
	size_t total = eth_len + ip_len + udp_len + payload_len;

	guint8 *frame = (guint8 *)g_malloc0(total);
	size_t off = 0;

	/* Ethernet header: dst mac, src mac, ethertype 0x0800 (IPv4) */
	off = 0;
	/* macs left zero */
	frame[12] = 0x08;
	frame[13] = 0x00;
	off = eth_len;

	/* IPv4 header */
	guint16 ip_total = (guint16)(ip_len + udp_len + payload_len);
	frame[off + 0] = 0x45;             /* version 4, IHL 5 */
	frame[off + 1] = 0x00;             /* DSCP/ECN */
	frame[off + 2] = (guint8)(ip_total >> 8);
	frame[off + 3] = (guint8)(ip_total & 0xff);
	frame[off + 4] = 0x00; frame[off + 5] = 0x01; /* id */
	frame[off + 6] = 0x00; frame[off + 7] = 0x00; /* flags/frag */
	frame[off + 8] = 0x40;             /* TTL */
	frame[off + 9] = 0x11;             /* protocol = UDP (17) */
	frame[off + 10] = 0x00; frame[off + 11] = 0x00; /* checksum (0 = unchecked) */
	/* src ip 0.0.0.0, dst ip 0.0.0.0 left zero */
	size_t udp_off = off + ip_len;

	/* UDP header */
	guint16 udp_total = (guint16)(udp_len + payload_len);
	frame[udp_off + 0] = 0x00; frame[udp_off + 1] = 0x00;            /* src port */
	frame[udp_off + 2] = (guint8)(dst_port >> 8);
	frame[udp_off + 3] = (guint8)(dst_port & 0xff);                 /* dst port */
	frame[udp_off + 4] = (guint8)(udp_total >> 8);
	frame[udp_off + 5] = (guint8)(udp_total & 0xff);               /* length */
	frame[udp_off + 6] = 0x00; frame[udp_off + 7] = 0x00;          /* checksum (0) */

	if (payload_len > 0)
		memcpy(frame + udp_off + udp_len, payload, payload_len);

	/* Build a wtap_rec describing this as an Ethernet packet. */
	wtap_rec rec;
	wtap_rec_init(&rec);
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)total;
	rec.rec_header.packet_header.len = (guint32)total;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;
	memset(&rec.rec_header.packet_header.pseudo_header, 0,
	       sizeof(rec.rec_header.packet_header.pseudo_header));

	/* frame_data describing frame #1. */
	frame_data fd;
	memset(&fd, 0, sizeof(fd));
	frame_data_init(&fd, 1, &rec, 0, 0);

	/* A fresh dissect object each call -> no stale/half-reset state. */
	epan_dissect_t *edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (edt != NULL) {
		tvbuff_t *tvb = tvb_new_real_data(frame, (guint)total, (gint)total);
		/* epan_dissect_run owns the dissection; it does not take
		 * ownership of our frame buffer or rec. */
		epan_dissect_run(edt, WTAP_FILE_TYPE_SUBTYPE_PCAP, &rec, tvb, &fd, NULL);
		epan_dissect_free(edt);
	}

	frame_data_destroy(&fd);
	wtap_rec_cleanup(&rec);
	g_free(frame);

	return 0;
}