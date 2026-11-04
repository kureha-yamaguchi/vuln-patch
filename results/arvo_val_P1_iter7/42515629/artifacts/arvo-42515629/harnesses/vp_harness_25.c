#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>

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
#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/frame_data.h>

#include "FuzzerInterface.h"

static epan_t        *fuzz_epan;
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
real_init(void)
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

	ws_log_init("oss-fuzzshark", vcmdarg_err);

	/* MUST come before configuration_init() to satisfy the
	 * started_with_special_privs() assertion. */
	init_process_policies();

	/* wiretap must be initialised before epan_init registers protocols
	 * (proto_register_frame -> wtap_encap_description). */
	wtap_init(FALSE);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* load default preferences */
	prefs_p = epan_load_settings();
	(void)prefs_p;
	(void)err_msg;

	/* Turn off reassembly so a single packet drives dissection to the end. */
	{
		char *em = NULL;
		prefs_set_pref("ip.defragment:FALSE", &em); g_free(em); em = NULL;
		prefs_set_pref("ipv6.defragment:FALSE", &em); g_free(em); em = NULL;
		prefs_set_pref("udp.try_heuristic_first:FALSE", &em); g_free(em); em = NULL;
		prefs_apply_all();
	}

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

static int
do_init(void)
{
	static int inited = -1;
	if (inited == -1)
		inited = real_init();
	return inited;
}

/*
 * Build an Ethernet/IP/UDP packet carrying the fuzz bytes as the UDP payload
 * destined to the WSP connectionless port (9200), so the default dissection
 * chain routes:
 *   frame -> eth -> ip -> udp -> wsp -> (media_type) urlencoded -> get_utf_8_string
 *
 * The fuzz bytes are spliced verbatim as the UDP payload, preserving the
 * reference harness's byte-to-API mapping for the WSP body.
 */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!do_init())
		return 0;

	/* Keep per-input work bounded. */
	if (size > 65000)
		size = 65000;

	static const guint8 eth[14] = {
		0x00,0x00,0x00,0x00,0x00,0x01,   /* dst mac */
		0x00,0x00,0x00,0x00,0x00,0x02,   /* src mac */
		0x08,0x00                        /* ethertype IPv4 */
	};

	guint16 udp_len = (guint16)(8 + size);
	guint16 ip_total = (guint16)(20 + udp_len);

	guint8 ip[20];
	memset(ip, 0, sizeof(ip));
	ip[0]  = 0x45;                       /* version 4, IHL 5 */
	ip[1]  = 0x00;                       /* DSCP/ECN */
	ip[2]  = (guint8)(ip_total >> 8);    /* total length */
	ip[3]  = (guint8)(ip_total & 0xff);
	ip[4]  = 0x00; ip[5] = 0x00;         /* id */
	ip[6]  = 0x00; ip[7] = 0x00;         /* flags/frag */
	ip[8]  = 0x40;                       /* ttl */
	ip[9]  = 0x11;                       /* protocol UDP */
	ip[10] = 0x00; ip[11] = 0x00;        /* checksum (0 = unchecked) */
	ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1; /* src 10.0.0.1 */
	ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2; /* dst 10.0.0.2 */

	guint8 udp[8];
	/* WSP connectionless server port 9200 on both ends to maximise match. */
	udp[0] = (guint8)(9200 >> 8); udp[1] = (guint8)(9200 & 0xff); /* src */
	udp[2] = (guint8)(9200 >> 8); udp[3] = (guint8)(9200 & 0xff); /* dst */
	udp[4] = (guint8)(udp_len >> 8); udp[5] = (guint8)(udp_len & 0xff);
	udp[6] = 0x00; udp[7] = 0x00; /* checksum 0 = unchecked */

	size_t total = sizeof(eth) + sizeof(ip) + sizeof(udp) + size;
	guint8 *buf = (guint8 *)g_malloc(total);
	size_t off = 0;
	memcpy(buf + off, eth, sizeof(eth)); off += sizeof(eth);
	memcpy(buf + off, ip,  sizeof(ip));  off += sizeof(ip);
	memcpy(buf + off, udp, sizeof(udp)); off += sizeof(udp);
	if (size)
		memcpy(buf + off, data, size);
	off += size;

	/* Set up a wtap_rec describing an Ethernet frame. */
	wtap_rec rec;
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.rec_header.packet_header.caplen = (guint32)total;
	rec.rec_header.packet_header.len = (guint32)total;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;
	rec.presence_flags = WTAP_HAS_CAP_LEN;
	rec.block = NULL;

	frame_data fd;
	memset(&fd, 0, sizeof(fd));
	frame_data_init(&fd, 1, &rec, 0, 0);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)total, (guint)total);

	/* Proper lifecycle: run then reset. epan_dissect_run owns the tvb via
	 * the data-source list; do not free it ourselves. */
	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_PCAP, &rec, tvb, &fd, NULL);
	epan_dissect_reset(fuzz_edt);

	g_free(buf);

	return 0;
}