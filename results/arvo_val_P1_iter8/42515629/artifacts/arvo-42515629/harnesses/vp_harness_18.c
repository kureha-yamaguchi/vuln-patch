#include <config.h>

#include <stdint.h>
#include <stddef.h>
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

static int g_initialized = 0;
static epan_t *fuzz_epan = NULL;

/* ---- epan setup plumbing, copied carefully from fuzzshark ---- */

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

static int
fuzzshark_pref_set(const char *name, const char *value)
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
	fuzzshark_pref_set("ip.defragment", "FALSE");
	fuzzshark_pref_set("ipv6.defragment", "FALSE");
	fuzzshark_pref_set("wlan.defragment", "FALSE");
	fuzzshark_pref_set("tcp.desegment_tcp_streams", "FALSE");
	prefs_apply_all();
}

static int
real_init(void)
{
	char *configuration_init_error;
	e_prefs *prefs_p;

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
	ws_log_init("oss-fuzzshark", vcmdarg_err);

	/* Must come BEFORE configuration_init so privilege checks are valid. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	/* Wiretap must be initialised before epan_init. */
	wtap_init(FALSE);

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Build runtime proto/dissector state. */
	epan_load_settings();

	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzz_prefs_apply();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	fuzz_epan = fuzzshark_epan_new();
	if (fuzz_epan == NULL) {
		fprintf(stderr, "epan_new failed\n");
		return 0;
	}

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	epan_dissect_t *edt;
	wtap_rec rec;
	frame_data fd;
	tvbuff_t *tvb;
	guint8 *buf;
	guint32 udp_dport;

	if (!g_initialized) {
		if (!real_init()) {
			/* Can't initialise; don't pretend to crash. */
			_exit(0);
		}
		g_initialized = 1;
	}

	/*
	 * H2 route: drive a UDP payload into the udp.port dissector table.
	 * The first 2 bytes carve the destination port (which dissector is
	 * selected from udp.port); the remainder is the payload the chosen
	 * dissector parses. Many of those dissectors extract ENC_UTF_8
	 * strings over a length that runs to the tvb end, reaching
	 * tvb_get_utf_8_string -> get_utf_8_string, the assigned sibling site.
	 *
	 * We build a minimal UDP/IP Ethernet frame so the real udp dissector
	 * computes a reported length that extends to tvb end, then passes the
	 * trailing payload (containing a UTF-8 lead byte at the end) down.
	 *
	 * Rather than construct a full Ethernet frame, we feed the payload as
	 * a raw record of encap WTAP_ENCAP_ETHERNET and let the full stack
	 * run; the fuzzer's bytes own the Ethernet/IP/UDP headers and the
	 * payload so it can discover ports that select string dissectors.
	 */

	if (size < 1)
		return 0;

	/* Copy into a library-owned buffer via tvb_new_real_data; we keep
	 * ownership of 'buf' and free it after epan_dissect_free. */
	buf = (guint8 *) g_malloc(size ? size : 1);
	memcpy(buf, data, size);

	/* Derive a port purely for coverage-feedback diversity; not used to
	 * clamp anything. The real selection happens inside the udp dissector
	 * from the bytes themselves when a full frame is parsed. */
	udp_dport = (size >= 2) ? (guint32)((data[0] << 8) | data[1]) : data[0];
	(void)udp_dport;

	memset(&rec, 0, sizeof(rec));
	memset(&fd, 0, sizeof(fd));

	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;
	rec.rec_header.packet_header.caplen = (guint32) size;
	rec.rec_header.packet_header.len = (guint32) size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;

	frame_data_init(&fd, 1, &rec, 0, 0);
	fd.has_ts = FALSE;

	tvb = tvb_new_real_data(buf, (guint) size, (gint) size);

	edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	epan_dissect_run(edt, 0 /* file_type_subtype: unknown */,
			 &rec, tvb, &fd, NULL);

	epan_dissect_free(edt);

	/* tvb is owned by the dissect scope / freed with edt data sources;
	 * buf was referenced by that tvb. Free buf now that edt is gone. */
	g_free(buf);

	frame_data_destroy(&fd);

	return 0;
}