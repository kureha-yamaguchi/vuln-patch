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
#include <epan/packet.h>
#include <epan/exceptions.h>
#include <epan/charsets.h>
#include <epan/tvbuff.h>

static epan_t *fuzz_epan = NULL;
static epan_dissect_t *fuzz_edt = NULL;
static int fuzz_ready = 0;
static guint32 fuzz_framenum = 0;

static void
h6_cmdarg_err(const char *msg_format, va_list ap)
{
	fprintf(stderr, "h6-fuzzshark: ");
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
h6_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
h6_pref_set(const char *name, const char *value)
{
	char pref[1024];
	char *errmsg = NULL;
	snprintf(pref, sizeof(pref), "%s:%s", name, value);
	prefs_set_pref(pref, &errmsg);
	g_free(errmsg);
}

static const nstime_t *
h6_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static int
h6_init(const char *argv0)
{
	static const struct packet_provider_funcs funcs = {
		h6_get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	static const struct report_message_routines routines = {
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
	char *cfg_err;

	cmdarg_err_init(h6_cmdarg_err, h6_cmdarg_err_cont);
	init_process_policies();
	cfg_err = configuration_init(argv0, NULL);
	if (cfg_err != NULL) {
		fprintf(stderr, "configuration_init: %s\n", cfg_err);
		g_free(cfg_err);
	}
	init_report_message("fuzzshark", &routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(TRUE);
	if (!epan_init(NULL, NULL, FALSE))
		return 0;
	epan_load_settings();

	h6_pref_set("ip.defragment", "FALSE");
	h6_pref_set("ipv6.defragment", "FALSE");
	h6_pref_set("wlan.defragment", "FALSE");
	h6_pref_set("tcp.desegment_tcp_streams", "FALSE");
	prefs_apply_all();

	fuzz_epan = epan_new(NULL, &funcs);
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, FALSE);
	fuzz_ready = (fuzz_epan != NULL && fuzz_edt != NULL);
	return fuzz_ready;
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	const char *a0 = (argc && *argc > 0 && argv && *argv && (*argv)[0]) ? (*argv)[0] : "fuzzshark";
	if (!fuzz_ready)
		h6_init(a0);
	return 0;
}

/* Build an exported-PDU (upper PDU) container: PROTO_NAME tag + END tag + payload. */
static guint8 *
h6_build_upper_pdu(const char *proto, const uint8_t *payload, size_t plen, size_t *outlen)
{
	size_t nlen = strlen(proto);
	size_t padded = (nlen + 1 + 3) & ~(size_t)3;
	size_t hdr = 4 + padded + 4;
	guint8 *buf = (guint8 *)g_malloc0(hdr + plen + 1);

	buf[0] = 0x00; buf[1] = 12;                 /* EXP_PDU_TAG_PROTO_NAME */
	buf[2] = (guint8)(padded >> 8); buf[3] = (guint8)(padded & 0xff);
	memcpy(buf + 4, proto, nlen);
	/* END_OF_OPT tag (0,0) already zeroed */
	if (plen)
		memcpy(buf + hdr, payload, plen);
	*outlen = hdr + plen;
	return buf;
}

static void
h6_run(const char *proto, const uint8_t *data, size_t size, int with_taps)
{
	wtap_rec rec;
	frame_data fd;
	size_t len = 0;
	guint8 *buf = h6_build_upper_pdu(proto, data, size, &len);
	tvbuff_t *tvb;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.rec_header.packet_header.caplen = (guint32)len;
	rec.rec_header.packet_header.len = (guint32)len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_WIRESHARK_UPPER_PDU;
	rec.presence_flags = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;
	rec.block = wtap_block_create(WTAP_BLOCK_PACKET);

	frame_data_init(&fd, ++fuzz_framenum, &rec, 0, 0);
	tvb = tvb_new_real_data(buf, (guint)len, (gint)len);
	if (with_taps)
		epan_dissect_run_with_taps(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec, tvb, &fd, NULL);
	else
		epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec, tvb, &fd, NULL);
	frame_data_destroy(&fd);
	epan_dissect_reset(fuzz_edt);
	tvb_free(tvb);
	g_free(buf);
}

/* H6: NUL-terminated UTF-8 string path (tvb_get_stringz_enc -> tvb_get_utf_8_stringz
 * -> get_utf_8_string), on a tvb whose tail may lack a terminator. */
static void
h6_stringz_probe(const uint8_t *data, size_t size)
{
	tvbuff_t *volatile tvb;
	volatile gint off;
	size_t ofs;

	if (size < 2)
		return;
	ofs = (size_t)data[0] % size;
	off = (gint)ofs;
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	TRY {
		gint slen = -1;
		guint8 *s = tvb_get_stringz_enc(NULL, tvb, off, &slen, ENC_UTF_8);
		const uint8_t *nul = (const uint8_t *)memchr(data + ofs, 0, size - ofs);
		if (nul == NULL) {
			fprintf(stderr, "[oracle:h6-stringz-noterm] got string without terminator\n");
			abort();
		}
		{
			gint expect = (gint)(nul - (data + ofs)) + 1;
			guint8 *ref;
			if (slen != expect) {
				fprintf(stderr, "[oracle:h6-stringz-len] lengthp=%d expected=%d\n", slen, expect);
				abort();
			}
			ref = get_utf_8_string(NULL, data + ofs, expect - 1);
			if (strcmp((const char *)s, (const char *)ref) != 0) {
				fprintf(stderr, "[oracle:h6-stringz-content] stringz decode differs from counted decode\n");
				abort();
			}
			g_free(ref);
		}
		g_free(s);
	}
	CATCH_ALL {
		/* missing terminator / bounds: expected exception */
	}
	ENDTRY;

	tvb_free(tvb);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char *const h6_protos[] = {
		"wsp-cl", "tftp", "syslog", "sip", "http", "rtsp", "udp"
	};

	if (!fuzz_ready) {
		if (!h6_init("fuzzshark"))
			return 0;
	}
	if (size == 0 || size > 65000)
		return 0;

	/* New route first: NUL-terminated UTF-8 decode on the raw bytes. */
	h6_stringz_probe(data, size);

	/* Anchor: same bytes handed to UDP (as the ip_proto-udp target does). */
	h6_run("udp", data, size, 0);

	/* Explore: same bytes through another dissector, with taps. */
	h6_run(h6_protos[data[size - 1] % (sizeof(h6_protos) / sizeof(h6_protos[0]))],
	       data, size, 1);

	return 0;
}