#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/epan_dissect.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <wsutil/privileges.h>
#include <wsutil/wslog.h>
#include <wsutil/filesystem.h>
#include <wsutil/report_message.h>
#include <ui/failure_message.h>
#include <ui/cmdarg_err.h>
#include <wiretap/wtap.h>

/* ---- one-time init, cloned from fuzzshark.c setup ---- */

static epan_t *fuzz_epan;
static gboolean inited = FALSE;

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
		fuzz_get_frame_ts, NULL, NULL, NULL
	};
	return epan_new(NULL, &funcs);
}

static void
fuzz_cmdarg_err(const char *fmt, va_list ap)
{
	fprintf(stderr, "fuzz: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}
static void
fuzz_cmdarg_err_cont(const char *fmt, va_list ap)
{
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

static int
do_init(void)
{
	char *err_msg = NULL;
	char *init_err = NULL;

	static const struct report_message_routines report_routines = {
		failure_message, failure_message, open_failure_message,
		read_failure_message, write_failure_message,
		cfile_open_failure_message, cfile_dump_open_failure_message,
		cfile_read_failure_message, cfile_write_failure_message,
		cfile_close_failure_message
	};

	cmdarg_err_init(fuzz_cmdarg_err, fuzz_cmdarg_err_cont);
	ws_log_init("fuzzshark", NULL);

	init_process_policies();

	init_err = configuration_init(NULL, NULL);
	g_free(init_err);

	init_report_message("fuzzshark", &report_routines);
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();

	/* reduce reassembly noise */
	{
		char *em = NULL;
		prefs_set_pref("tcp.desegment_tcp_streams:FALSE", &em); g_free(em); em = NULL;
		prefs_set_pref("ip.defragment:FALSE", &em); g_free(em); em = NULL;
		prefs_apply_all();
	}

	fuzz_epan = fuzz_epan_new();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	(void)err_msg;
	return 1;
}

/*
 * H5 route: drive fuzz bytes into a length-prefixed-string dissector
 * via the public call_dissector_with_data() entry point (NOT used by the
 * accepted harnesses, which only drive epan_dissect_run on a raw tvb).
 *
 * We pick a dissector by name whose body reads an explicit UTF-8 string
 * length from the packet and passes it to tvb_get_utf_8_string -> get_utf_8_string.
 * "ldap" is such a protocol (dissect_ldap_AttributeValue -> ...string_new
 * -> ... and the many length-driven string reads in the ASN.1 BER path).
 * The first bytes carry a length-ish BER header; the rest is the string body,
 * so a length field larger than the remaining bytes can be reached by mutation.
 */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!inited) {
		if (!do_init())
			return 0;
		inited = TRUE;
	}

	if (size < 4)
		return 0;

	/*
	 * Build a tvb directly from the fuzz bytes. The first bytes naturally
	 * act as BER tag/length octets for the target dissector; we leave them
	 * fully fuzzer-controlled so a length that exceeds the captured span
	 * can be produced, which is exactly the H5 "trusted length > buffer"
	 * condition that reaches get_utf_8_string with an oversized length.
	 */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	epan_dissect_t *edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	wtap_rec rec;
	wtap_rec_init(&rec);
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

	frame_data fd;
	frame_data_init(&fd, 1, &rec, 0, 0);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

	/*
	 * NEW ROUTE: look up a length-prefixed-string dissector by name and
	 * call it directly with call_dissector_with_data() on the fuzz tvb.
	 * This exercises call_dissector_with_data / call_dissector_only /
	 * call_dissector_work / call_dissector_through_handle -> the chosen
	 * dissector -> tvb_get_utf_8_string -> get_utf_8_string, a path the
	 * accepted harnesses do not take.
	 *
	 * Try several candidate protocols; each reads string lengths from the
	 * packet and feeds them to the shared get_utf_8_string core.
	 */
	static const char *const candidates[] = {
		"ldap", "amqp", "qsig", "btatt", "btavctp", "x509sat"
	};

	/* Select which candidate from a fuzz byte so mutation explores them. */
	unsigned which = data[0] % (unsigned)(sizeof(candidates) / sizeof(candidates[0]));

	dissector_handle_t h = find_dissector(candidates[which]);

	edt->tvb = tvb;
	edt->pi.epan = fuzz_epan;
	edt->pi.pool = edt->pi.pool; /* keep whatever epan set up */

	if (h != NULL) {
		/*
		 * Direct dissector invocation. We pass NULL data; the target
		 * dissectors treat their 'data' arg as optional for this path.
		 * Wrap in the library's normal packet scope by running through
		 * the dissect machinery first so pinfo is coherent.
		 */
		TRY {
			call_dissector_with_data(h, tvb, &edt->pi, edt->tree, NULL);
		}
		CATCH_ALL {
			/* swallow dissector exceptions; we only care about
			 * memory-safety faults (ASan will still fire). */
		}
		ENDTRY;
	}

	/*
	 * ANCHOR: also run the normal full-frame dissection on the same bytes,
	 * so WSP/urlencoded-style carriers in mutated input still reach the
	 * original get_utf_8_string site. This keeps the recorded PoC a valid
	 * seed while the direct-call route above opens the new path first.
	 */
	TRY {
		epan_dissect_run(edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec, tvb, &fd, NULL);
	}
	CATCH_ALL {
	}
	ENDTRY;

	epan_dissect_free(edt);
	frame_data_destroy(&fd);
	wtap_rec_cleanup(&rec);
	tvb_free(tvb);
	g_free(buf);

	return 0;
}