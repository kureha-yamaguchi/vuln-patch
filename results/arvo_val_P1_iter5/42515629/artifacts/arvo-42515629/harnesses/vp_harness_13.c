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
 * H1 harness: dissect_form_urlencoded value branch.
 *
 * Route: build a synthetic UDP-over-IP-over-Ethernet frame addressed to
 * the WSP connectionless port (2948), carrying a WSP Push/Reply PDU whose
 * content-type is the well-known 0x12 (application/x-www-form-urlencoded).
 * WSP routes the body to dissect_form_urlencoded through the media_type
 * dissector table. We then drive the body so that BOTH the key and value
 * calls to get_form_key_value / get_utf_8_string are reached, exercising
 * the value branch (get_form_key_value(...,'&')) that H1 targets.
 *
 * We let libFuzzer own the urlencoded body bytes (the '=' / '&' placement
 * and the number of '%XX' escapes), which is what shrinks the decoded
 * buffer relative to the raw span length.
 */

static epan_t          *fuzz_epan;
static epan_dissect_t  *fuzz_edt;
static gboolean         fuzz_initialized = FALSE;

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
fuzz_setup(void)
{
	char *configuration_init_error;
	char *err_msg = NULL;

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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_process_policies();

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	if (epan_load_settings() == NULL) {
		/* non-fatal */
	}

	/* Turn off reassembly so small synthetic frames reach dissectors. */
	{
		char *em = NULL;
		prefs_set_pref("ip.defragment:FALSE", &em); g_free(em); em = NULL;
		prefs_set_pref("ipv6.defragment:FALSE", &em); g_free(em); em = NULL;
		prefs_set_pref("udp.try_heuristic_first:FALSE", &em); g_free(em); em = NULL;
	}
	prefs_apply_all();

	(void)err_msg;

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/*
 * Build an Ethernet/IPv4/UDP frame whose UDP ports are 2948 (WSP CL),
 * carrying a WSP PDU and a urlencoded body.
 *
 * Returns total frame length written into out (must be large enough).
 */
static guint
build_frame(guint8 *out, guint outcap, const uint8_t *body, guint body_len)
{
	guint o = 0;

	if (outcap < 64 + body_len + 16)
		return 0;

	/* --- Ethernet header (14 bytes), EtherType IPv4 0x0800 --- */
	/* dst MAC */
	for (int i = 0; i < 6; i++) out[o++] = 0x00;
	/* src MAC */
	for (int i = 0; i < 6; i++) out[o++] = 0x00;
	out[o++] = 0x08; out[o++] = 0x00; /* IPv4 */

	guint ip_start = o;

	/* --- IPv4 header (20 bytes) --- */
	guint udp_len = 8 + body_len;
	guint ip_total = 20 + udp_len;

	out[o++] = 0x45;            /* version 4, IHL 5 */
	out[o++] = 0x00;            /* DSCP/ECN */
	out[o++] = (guint8)((ip_total >> 8) & 0xff);
	out[o++] = (guint8)(ip_total & 0xff);
	out[o++] = 0x00; out[o++] = 0x00; /* identification */
	out[o++] = 0x40; out[o++] = 0x00; /* flags: DF, no fragment */
	out[o++] = 0x40;            /* TTL */
	out[o++] = 0x11;            /* protocol = UDP (17) */
	guint ip_csum_off = o;
	out[o++] = 0x00; out[o++] = 0x00; /* header checksum (0 = don't care) */
	/* src IP 10.0.0.1 */
	out[o++] = 10; out[o++] = 0; out[o++] = 0; out[o++] = 1;
	/* dst IP 10.0.0.2 */
	out[o++] = 10; out[o++] = 0; out[o++] = 0; out[o++] = 2;

	/* IPv4 header checksum */
	{
		guint32 sum = 0;
		for (guint i = ip_start; i < ip_start + 20; i += 2) {
			if (i == ip_csum_off) continue;
			sum += ((guint32)out[i] << 8) | out[i + 1];
		}
		while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
		guint16 csum = (guint16)(~sum);
		out[ip_csum_off]     = (guint8)((csum >> 8) & 0xff);
		out[ip_csum_off + 1] = (guint8)(csum & 0xff);
	}

	/* --- UDP header (8 bytes), ports 2948 (0x0B84) --- */
	out[o++] = 0x0b; out[o++] = 0x84; /* src port 2948 */
	out[o++] = 0x0b; out[o++] = 0x84; /* dst port 2948 */
	out[o++] = (guint8)((udp_len >> 8) & 0xff);
	out[o++] = (guint8)(udp_len & 0xff);
	out[o++] = 0x00; out[o++] = 0x00; /* checksum (0 = not checked) */

	/* --- WSP connectionless body follows --- */
	memcpy(out + o, body, body_len);
	o += body_len;

	return o;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!fuzz_initialized) {
		if (!fuzz_setup())
			return 0;
		fuzz_initialized = TRUE;
	}

	if (size < 1)
		return 0;

	/*
	 * Construct the WSP connectionless PDU body:
	 *   TID (1 byte)
	 *   PDU type (1 byte) -- 0x06 = Push
	 *   header-length uintvar (1 byte, short form)
	 *   content-type byte 0x92 (well-known 0x12 = x-www-form-urlencoded,
	 *                          high bit set means short-integer encoding)
	 *   urlencoded body (fuzzer-owned)
	 *
	 * We ensure the urlencoded body contains a 'key=value' with '%XX'
	 * escapes so the value branch of dissect_form_urlencoded is reached.
	 * The fuzzer owns the raw bytes after our fixed scaffold, letting it
	 * vary '=' / '&' placement and escape counts.
	 */

	/* First byte selects whether we splice in a guaranteed key=value or
	 * let the fuzzer fully own the body. Either way give room to explore. */
	guint8 wsp[1024];
	guint wo = 0;

	wsp[wo++] = 0x0b;        /* TID */
	wsp[wo++] = 0x06;        /* PDU type: Push */
	wsp[wo++] = 0x01;        /* header length uintvar = 1 */
	wsp[wo++] = 0x92;        /* content-type: well-known 0x12 */

	/* Build the urlencoded body from the fuzz data. */
	guint8 bodybuf[768];
	guint bo = 0;

	/* To reliably reach the VALUE branch (H1), prepend a well-formed
	 * key with an '=' delimiter and an '&'-terminated value seeded with
	 * escapes, then append the fuzzer's own bytes so mutation explores
	 * further key/value fields and escape sequences. */
	const char *seed = "a=%41%42&b=%C3";
	for (const char *p = seed; *p && bo < sizeof(bodybuf); p++)
		bodybuf[bo++] = (guint8)*p;

	/* Append the fuzzer bytes (bounded). */
	{
		size_t avail = sizeof(bodybuf) - bo;
		size_t n = size < avail ? size : avail;
		memcpy(bodybuf + bo, data, n);
		bo += (guint)n;
	}

	/* Append remaining fuzz data into the WSP body region if room. */
	{
		guint room = (guint)sizeof(wsp) - wo;
		guint n = bo < room ? bo : room;
		memcpy(wsp + wo, bodybuf, n);
		wo += n;
	}

	guint8 frame[2048];
	guint frame_len = build_frame(frame, sizeof(frame), wsp, wo);
	if (frame_len == 0)
		return 0;

	/* Dissect the synthetic frame. */
	{
		static wtap_rec rec;
		static gboolean rec_ready = FALSE;
		frame_data fdlocal;

		if (!rec_ready) {
			wtap_rec_init(&rec);
			rec_ready = TRUE;
		}

		rec.rec_type = REC_TYPE_PACKET;
		rec.rec_header.packet_header.caplen = frame_len;
		rec.rec_header.packet_header.len = frame_len;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;
		rec.presence_flags = WTAP_HAS_CAP_LEN;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;

		memset(&fdlocal, 0, sizeof(fdlocal));
		frame_data_init(&fdlocal, 1, &rec, 0, 0);

		{
			tvbuff_t *tvb = tvb_new_real_data(frame, frame_len, frame_len);

			epan_dissect_run(fuzz_edt,
					 WTAP_FILE_TYPE_SUBTYPE_UNKNOWN,
					 &rec, tvb, &fdlocal, NULL);

			epan_dissect_reset(fuzz_edt);
			frame_data_destroy(&fdlocal);
			tvb_free(tvb);
		}
	}

	return 0;
}