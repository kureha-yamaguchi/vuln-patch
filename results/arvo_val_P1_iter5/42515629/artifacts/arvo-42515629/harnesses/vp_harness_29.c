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
 * H1 harness: drive the urlencoded body VALUE branch of dissect_form_urlencoded.
 *
 * Route: UDP -> port 2948 (WSP connectionless) -> dissect_wsp_fromudp ->
 *        dissect_wsp_common -> dissector_try_string(media_type,
 *        "application/x-www-form-urlencoded") -> dissect_form_urlencoded ->
 *        get_form_key_value(...,'&') -> get_utf_8_string(value, span).
 *
 * We build the UDP + WSP container ourselves (fixed scaffold bytes) and splice
 * the fuzzed bytes into the urlencoded body, so the fuzzer starts inside the
 * right dialect and can place '=', '&' and '%XX' escapes freely.
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int g_inited = 0;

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
	ws_log_init("oss-fuzzshark", NULL);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	epan_load_settings();

	/* Turn off reassembly so we stay in the single-packet path. */
	{
		char *e = NULL;
		prefs_set_pref("ip.defragment:FALSE", &e); g_free(e); e = NULL;
		prefs_set_pref("ipv6.defragment:FALSE", &e); g_free(e); e = NULL;
		prefs_set_pref("udp.try_heuristic_first:FALSE", &e); g_free(e); e = NULL;
	}
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/*
 * Encode a value as a WSP uintvar (minimal, for small values only).
 * Returns number of bytes written.
 */
static int
append_uintvar(uint8_t *buf, size_t cap, size_t *len, unsigned v)
{
	/* For our bounded header length (<128) a single byte suffices. */
	if (*len >= cap)
		return 0;
	buf[(*len)++] = (uint8_t)(v & 0x7f);
	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_inited) {
		if (!do_init())
			return 0;
		g_inited = 1;
	}

	/*
	 * Build the packet:
	 *   [UDP header 8 bytes]           src=0x0b84 (2948), dst=0x0b84
	 *   [WSP TID 1 byte]              0x0b (arbitrary, mirrors PoC)
	 *   [WSP PDU type 1 byte]        0x84 is Reply/Push in the PoC pattern;
	 *                                 0x06 (Push) carries a content-type + body.
	 *   [header length uintvar]      length of the content-type field (1)
	 *   [content type byte]          0x92 == well-known 0x12 ==
	 *                                 "application/x-www-form-urlencoded"
	 *   [body]                       fuzzed bytes (the urlencoded payload)
	 *
	 * To maximize the chance of reaching the VALUE branch we prepend a short
	 * "k=" prefix to the fuzzed body when the fuzzer hasn't supplied an '='.
	 * The fuzzer still owns everything after that, and its mutations can
	 * reshape the whole body (including removing our prefix via overwrite).
	 */

	uint8_t pkt[2048];
	size_t pos = 0;

	/* UDP header */
	pkt[pos++] = 0x0b; pkt[pos++] = 0x84;   /* src port 2948 */
	pkt[pos++] = 0x0b; pkt[pos++] = 0x84;   /* dst port 2948 */
	/* length + checksum filled below */
	size_t udp_len_off = pos;
	pkt[pos++] = 0x00; pkt[pos++] = 0x00;   /* length placeholder */
	pkt[pos++] = 0x00; pkt[pos++] = 0x00;   /* checksum (0 = none) */

	/* WSP connectionless Push PDU */
	pkt[pos++] = 0x0b;                       /* TID */
	pkt[pos++] = 0x06;                       /* PDU type: Push */

	/* Header length uintvar: 1 byte of headers (the content-type). */
	{
		size_t hl = 0;
		append_uintvar(pkt + pos, sizeof(pkt) - pos, &hl, 1);
		pos += hl;
	}
	/* Content-type: well-known 0x12 encoded high-bit-set as 0x92. */
	pkt[pos++] = 0x92;

	/*
	 * Body: splice fuzzed bytes. Carve a tiny amount of control from the
	 * first fuzz byte to decide whether to inject a "k=" value-branch prefix,
	 * then copy the remaining fuzz bytes verbatim as the urlencoded body.
	 */
	int inject_kv = 0;
	const uint8_t *body = data;
	size_t body_len = size;
	if (size >= 1) {
		inject_kv = (data[0] & 0x01);
		body = data + 1;
		body_len = size - 1;
	}

	if (inject_kv) {
		if (pos + 2 < sizeof(pkt)) {
			pkt[pos++] = 'k';
			pkt[pos++] = '=';
		}
	}

	size_t avail = sizeof(pkt) - pos;
	if (body_len > avail)
		body_len = avail;
	if (body_len > 0) {
		memcpy(pkt + pos, body, body_len);
		pos += body_len;
	}

	/* Fix up UDP length field (total UDP datagram length). */
	{
		size_t udp_total = pos; /* whole buffer is the UDP datagram */
		pkt[udp_len_off]     = (uint8_t)((udp_total >> 8) & 0xff);
		pkt[udp_len_off + 1] = (uint8_t)(udp_total & 0xff);
	}

	/*
	 * Feed the constructed UDP datagram to the UDP dissector directly, so
	 * the WSP/urlencoded chain is reached without needing an Ethernet/IP
	 * carrier. We use the "udp" dissector table via a real tvb and the
	 * frame pipeline.
	 */
	{
		wtap_rec rec;
		frame_data fdata;
		tvbuff_t *tvb;
		dissector_handle_t udp_handle;

		udp_handle = find_dissector("udp");
		if (udp_handle == NULL)
			return 0;

		wtap_rec_init(&rec);
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.rec_header.packet_header.caplen = (guint32)pos;
		rec.rec_header.packet_header.len = (guint32)pos;
		/* Use a raw IP/UDP style encap; DLT not strictly needed since we
		 * call the udp handle directly below. */
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_RAW_IP;

		memset(&fdata, 0, sizeof(fdata));
		fdata.pkt_len = (guint32)pos;
		fdata.cap_len = (guint32)pos;
		fdata.num = 1;

		tvb = tvb_new_real_data(pkt, (guint)pos, (gint)pos);
		if (tvb == NULL) {
			wtap_rec_cleanup(&rec);
			return 0;
		}

		/* Set up pinfo for a direct call into the UDP dissector. */
		fuzz_edt->pi.epan = fuzz_epan;
		fuzz_edt->pi.fd = &fdata;
		fuzz_edt->pi.rec = &rec;
		fuzz_edt->pi.num = 1;
		fuzz_edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
		fuzz_edt->pi.ptype = PT_UDP;
		fuzz_edt->pi.srcport = 2948;
		fuzz_edt->pi.destport = 2948;

		/* Drive the dissection; the UDP dissector will parse our header,
		 * route by port 2948 to WSP, then WSP to the media-type table and
		 * into dissect_form_urlencoded. Exceptions are caught internally. */
		TRY {
			call_dissector(udp_handle, tvb, &fuzz_edt->pi, fuzz_edt->tree);
		}
		CATCH_ALL {
		}
		ENDTRY;

		tvb_free(tvb);
		wtap_rec_cleanup(&rec);
		epan_dissect_reset(fuzz_edt);
	}

	return 0;
}