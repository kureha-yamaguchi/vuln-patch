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
#include <epan/column-info.h>
#include <epan/packet.h>
#include <epan/frame_data.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>

#include <wiretap/wtap.h>

#include <ui/failure_message.h>

/* ------------------------------------------------------------------ */
/* One-time library initialisation                                     */
/* ------------------------------------------------------------------ */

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
		fuzz_get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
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

static void
fuzz_prefs_apply(void)
{
	fuzz_pref_set("ip.defragment", "FALSE");
	fuzz_pref_set("ipv6.defragment", "FALSE");
	fuzz_pref_set("wlan.defragment", "FALSE");
	fuzz_pref_set("tcp.desegment_tcp_streams", "FALSE");
	prefs_apply_all();
}

static int
fuzz_init_once(void)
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

	char *err_msg = NULL;
	e_prefs *prefs_p;

	ws_log_init("fuzzshark", NULL);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	/* Build cache of registered protocols/fields and apply prefs */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzz_prefs_apply();

	fuzz_epan = fuzz_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/* ------------------------------------------------------------------ */
/* Build a raw IP/UDP carrier whose payload routes to WSP (port 2948) */
/* ------------------------------------------------------------------ */

/*
 * We construct a minimal IPv4 + UDP packet whose UDP dst/src port is 2948
 * (WSP connectionless), with the WSP header + content-type that routes the
 * body to the "application/x-www-form-urlencoded" media_type table entry.
 *
 * The fuzz bytes become the WSP body / urlencoded payload so that
 * get_form_key_value (H2) sees truncated/invalid escapes, and the
 * fuzzer's mutations of the PoC vary the body freely.
 */

static tvbuff_t *
build_packet(const uint8_t *data, size_t size, guint8 **outbuf, guint *outlen)
{
	/* IPv4 header (20) + UDP header (8) + WSP header + body */
	/*
	 * WSP connectionless PDU (as in the PoC):
	 *   byte: TID
	 *   byte: PDU type (0x06 = Push, which carries headers + data)
	 *   ...header-length, content-type 0x92 (=0x12 well-known
	 *   application/x-www-form-urlencoded), then body.
	 *
	 * We let the fuzzer own the WSP+body region entirely so it can
	 * reshape the urlencoded body; we only fix the IP/UDP framing and
	 * a reasonable WSP prefix seed via the PoC-style bytes in `data`.
	 */

	guint body_len = (guint)size;
	guint ip_total, udp_total, pkt_len;
	guint8 *buf;
	guint off;

	udp_total = 8 + body_len;
	ip_total = 20 + udp_total;
	pkt_len = ip_total;

	buf = (guint8 *)g_malloc0(pkt_len == 0 ? 1 : pkt_len);

	off = 0;

	/* ---- IPv4 header ---- */
	buf[off + 0] = 0x45;                 /* version 4, IHL 5 */
	buf[off + 1] = 0x00;                 /* DSCP/ECN */
	buf[off + 2] = (guint8)(ip_total >> 8);
	buf[off + 3] = (guint8)(ip_total & 0xff);
	buf[off + 4] = 0x00; buf[off + 5] = 0x00;  /* id */
	buf[off + 6] = 0x40; buf[off + 7] = 0x00;  /* flags: DF, no frag */
	buf[off + 8] = 0x40;                 /* TTL */
	buf[off + 9] = 17;                   /* protocol = UDP */
	buf[off + 10] = 0x00; buf[off + 11] = 0x00; /* checksum (0 = unchecked) */
	/* src 10.0.0.1 */
	buf[off + 12] = 10; buf[off + 13] = 0; buf[off + 14] = 0; buf[off + 15] = 1;
	/* dst 10.0.0.2 */
	buf[off + 16] = 10; buf[off + 17] = 0; buf[off + 18] = 0; buf[off + 19] = 2;
	off += 20;

	/* ---- UDP header ---- */
	/* WSP connectionless well-known port = 2948 (0x0B84) */
	buf[off + 0] = 0x0B; buf[off + 1] = 0x84; /* src port 2948 */
	buf[off + 2] = 0x0B; buf[off + 3] = 0x84; /* dst port 2948 */
	buf[off + 4] = (guint8)(udp_total >> 8);
	buf[off + 5] = (guint8)(udp_total & 0xff);
	buf[off + 6] = 0x00; buf[off + 7] = 0x00; /* checksum 0 = unchecked */
	off += 8;

	/* ---- WSP + body: fuzzer-owned ---- */
	if (body_len > 0)
		memcpy(buf + off, data, body_len);
	off += body_len;

	*outbuf = buf;
	*outlen = pkt_len;

	return tvb_new_real_data(buf, pkt_len, pkt_len);
}

/* ------------------------------------------------------------------ */
/* Fuzzer entry point                                                  */
/* ------------------------------------------------------------------ */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	wtap_rec rec;
	frame_data fd;
	tvbuff_t *tvb;
	guint8 *pktbuf = NULL;
	guint pktlen = 0;

	if (!inited) {
		if (!fuzz_init_once())
			return 0;
		inited = 1;
	}

	if (size < 2 || size > 65535)
		return 0;

	tvb = build_packet(data, size, &pktbuf, &pktlen);
	if (tvb == NULL) {
		g_free(pktbuf);
		return 0;
	}

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = pktlen;
	rec.rec_header.packet_header.len = pktlen;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_RAW_IP;

	memset(&fd, 0, sizeof(fd));
	fd.num = 1;
	fd.pkt_len = pktlen;
	fd.cap_len = pktlen;
	fd.tsprec = WTAP_TSPREC_NSEC;
	fd.flags.encoding = PACKET_CHAR_ENC_CHAR_ASCII;

	frame_data_set_before_dissect(&fd, NULL, NULL, NULL);

	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN,
			 &rec, tvb, &fd, NULL);

	epan_dissect_reset(fuzz_edt);

	/* tvb owns pktbuf through tvb_set_free_cb? No: tvb_new_real_data does
	 * not take ownership. The tvb was created inside packet scope and is
	 * reset by epan_dissect_reset. Free our backing buffer now. */
	g_free(pktbuf);

	return 0;
}