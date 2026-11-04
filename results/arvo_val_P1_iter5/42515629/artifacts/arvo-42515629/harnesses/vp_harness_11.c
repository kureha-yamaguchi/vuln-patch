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
#include <epan/frame_data.h>

/* ---- one-time init, mirroring the reference target's setup ---- */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int initialized = 0;

static void
oss_cmdarg_err(const char *msg_format, va_list ap)
{
	fprintf(stderr, "harness: ");
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
oss_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static const nstime_t *
get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
new_epan(void)
{
	static const struct packet_provider_funcs funcs = {
		get_frame_ts, NULL, NULL, NULL
	};
	return epan_new(NULL, &funcs);
}

static int
do_init(void)
{
	char *configuration_init_error;
	char *err_msg = NULL;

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

	cmdarg_err_init(oss_cmdarg_err, oss_cmdarg_err_cont);
	ws_log_init("fuzzshark", NULL);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	g_free(configuration_init_error);

	init_report_message("fuzzshark", &report_routines);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();

	/* Turn off reassembly so a single frame reaches the dissectors. */
	{
		char *errmsg = NULL;
		prefs_set_pref("ip.defragment:FALSE", &errmsg);  g_free(errmsg); errmsg = NULL;
		prefs_set_pref("ipv6.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("udp.try_heuristic_first:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_apply_all();
	}

	fuzz_epan = new_epan();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	return 1;
}

/* ---- Build an Ethernet/IPv4/UDP frame carrying a WSP connectionless PDU ----
 *
 * The goal is the route:
 *   UDP dst/src port 2948 -> WSP (connectionless) -> media_type table lookup
 *   on "application/x-www-form-urlencoded" (well-known content type 0x12,
 *   encoded as 0x92) -> dissect_form_urlencoded, which decodes both key and
 *   value with get_form_key_value and then passes the raw span length to
 *   get_utf_8_string.  We want the VALUE call reached (H1), so the body must
 *   contain a '=' and preferably a '&'.
 *
 * WSP connectionless Push/Reply layout we emit after the UDP header:
 *   TID          : 1 byte
 *   PDU type     : 0x06 (Push)
 *   HeadersLen   : uintvar (we use a single-byte uintvar)
 *   ContentType  : 0x92  (well-known 0x12 = application/x-www-form-urlencoded)
 *   ...headers (HeadersLen-1 bytes after content type)...
 *   data body    : the urlencoded payload (fuzzer owned)
 *
 * We let the fuzzer own the WSP TID, the headers-length field and the whole
 * body so mutation can vary '='/'&' placement and the number of '%XX'
 * escapes freely.
 */

#define ETH_HDR_LEN 14
#define IP_HDR_LEN  20
#define UDP_HDR_LEN 8

static guint16
ip_checksum(const guint8 *buf, int len)
{
	guint32 sum = 0;
	int i;
	for (i = 0; i + 1 < len; i += 2)
		sum += (guint16)((buf[i] << 8) | buf[i + 1]);
	if (i < len)
		sum += (guint16)(buf[i] << 8);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (guint16)~sum;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (!do_init())
			return 0;
		initialized = 1;
	}

	/* Need at least a few fuzzer-controlled bytes to form a WSP body. */
	if (size < 3)
		return 0;
	if (size > 60000)
		size = 60000;

	/* --- carve WSP scaffold fields from the fuzz bytes --- */
	guint8 wsp_tid      = data[0];          /* fuzzer-owned transaction id */
	guint8 wsp_hdrslen  = (guint8)(data[1] & 0x7f); /* single-byte uintvar */
	const uint8_t *body = data + 2;
	size_t body_len     = size - 2;

	/* Assemble the WSP connectionless PDU:
	 *   TID, PDU type(0x06 Push), HeadersLen uintvar, ContentType 0x92, body...
	 * The content type byte is counted as part of the headers region. */
	size_t wsp_len = 1 /*tid*/ + 1 /*pdu*/ + 1 /*hdrslen*/ + 1 /*contenttype*/ + body_len;
	guint8 *wsp = (guint8 *)g_malloc(wsp_len);
	size_t w = 0;
	wsp[w++] = wsp_tid;
	wsp[w++] = 0x06;            /* Push PDU */
	/* HeadersLen must at least cover the content-type byte; clamp low end. */
	if (wsp_hdrslen < 1)
		wsp_hdrslen = 1;
	wsp[w++] = wsp_hdrslen;
	wsp[w++] = 0x92;           /* well-known content type 0x12 (urlencoded) */
	memcpy(wsp + w, body, body_len);
	w += body_len;

	/* --- UDP --- */
	size_t udp_len = UDP_HDR_LEN + wsp_len;
	if (udp_len > 0xffff) { g_free(wsp); return 0; }

	/* --- IPv4 --- */
	size_t ip_total = IP_HDR_LEN + udp_len;
	if (ip_total > 0xffff) { g_free(wsp); return 0; }

	/* --- full frame --- */
	size_t frame_len = ETH_HDR_LEN + ip_total;
	guint8 *frame = (guint8 *)g_malloc(frame_len);
	size_t p = 0;

	/* Ethernet header: dst, src, ethertype IPv4 */
	static const guint8 dst_mac[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
	static const guint8 src_mac[6] = {0x66,0x77,0x88,0x99,0xaa,0xbb};
	memcpy(frame + p, dst_mac, 6); p += 6;
	memcpy(frame + p, src_mac, 6); p += 6;
	frame[p++] = 0x08; frame[p++] = 0x00;   /* IPv4 */

	/* IPv4 header */
	size_t ip_off = p;
	frame[p++] = 0x45;                       /* v4, IHL=5 */
	frame[p++] = 0x00;                       /* DSCP/ECN */
	frame[p++] = (guint8)(ip_total >> 8);    /* total length */
	frame[p++] = (guint8)(ip_total & 0xff);
	frame[p++] = 0x00; frame[p++] = 0x01;    /* id */
	frame[p++] = 0x00; frame[p++] = 0x00;    /* flags/frag */
	frame[p++] = 0x40;                       /* ttl */
	frame[p++] = 0x11;                       /* proto UDP */
	frame[p++] = 0x00; frame[p++] = 0x00;    /* checksum (filled below) */
	frame[p++] = 10; frame[p++] = 0; frame[p++] = 0; frame[p++] = 1; /* src 10.0.0.1 */
	frame[p++] = 10; frame[p++] = 0; frame[p++] = 0; frame[p++] = 2; /* dst 10.0.0.2 */
	{
		guint16 csum = ip_checksum(frame + ip_off, IP_HDR_LEN);
		frame[ip_off + 10] = (guint8)(csum >> 8);
		frame[ip_off + 11] = (guint8)(csum & 0xff);
	}

	/* UDP header: WSP connectionless uses port 2948 (0x0b84). */
	frame[p++] = 0x0b; frame[p++] = 0x84;    /* src port 2948 */
	frame[p++] = 0x0b; frame[p++] = 0x84;    /* dst port 2948 */
	frame[p++] = (guint8)(udp_len >> 8);     /* udp length */
	frame[p++] = (guint8)(udp_len & 0xff);
	frame[p++] = 0x00; frame[p++] = 0x00;    /* udp checksum (0 = none) */

	/* WSP payload */
	memcpy(frame + p, wsp, wsp_len);
	p += wsp_len;
	g_free(wsp);

	/* --- hand the frame to the dissection pipeline via epan_dissect_run --- */
	{
		wtap_rec rec;
		frame_data fdlocal;
		tvbuff_t *tvb;

		memset(&rec, 0, sizeof(rec));
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;
		rec.rec_header.packet_header.caplen = (guint32)frame_len;
		rec.rec_header.packet_header.len = (guint32)frame_len;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

		tvb = tvb_new_real_data(frame, (guint)frame_len, (gint)frame_len);

		frame_data_init(&fdlocal, 1, &rec, 0, 0);

		epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec,
				 tvb, &fdlocal, &fuzz_cinfo_unused());

		epan_dissect_reset(fuzz_edt);
		frame_data_destroy(&fdlocal);
		tvb_free(tvb);
	}

	g_free(frame);
	return 0;
}

/* column_info is optional for dissection; pass NULL via a tiny shim so the
 * call above reads naturally while avoiding an uninitialised struct. */
static column_info *fuzz_cinfo_unused_ptr = NULL;
static column_info *fuzz_cinfo_unused(void) { return fuzz_cinfo_unused_ptr; }