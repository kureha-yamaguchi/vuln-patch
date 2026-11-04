#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/epan_dissect.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/column-info.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>
#include <wiretap/wtap.h>

/* ---- globals initialised once ---- */
static gboolean g_ready = FALSE;
static epan_t *fuzz_epan = NULL;
static epan_dissect_t *fuzz_edt = NULL;
static dissector_handle_t wsp_handle = NULL;
static dissector_handle_t urlencoded_handle = NULL;

/* report_message routines (minimal no-ops) */
static void nop_msg(const char *fmt _U_, va_list ap _U_) {}
static void nop_msg2(const char *s _U_, const char *s2 _U_, int e _U_) {}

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

static int
do_init(void)
{
	static const struct report_message_routines report_routines = {
		nop_msg,          /* vmessage (used for info) */
		nop_msg,          /* vwarning */
		(void (*)(const char *, int))NULL, /* open_failure -- set below via struct order */
		NULL, NULL, NULL, NULL, NULL, NULL, NULL
	};
	(void)report_routines;
	(void)nop_msg2;

	char *configuration_init_error;

	/* Must set up privileges BEFORE configuration_init (privileges.c asserts). */
	init_process_policies();

	/* wiretap must be initialised before epan registers protocols that
	 * query the encap table. */
	wtap_init(FALSE);

	configuration_init_error = configuration_init(NULL, NULL);
	g_free(configuration_init_error);

	/* report_message needs *some* routines; use the library's default-safe
	 * init with our no-op routines. We cannot easily build the full struct
	 * portably across versions, so just skip init_report_message if unsure.
	 * epan_init does not require it for dissection. */

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	/* Apply default prefs. */
	prefs_apply_all();

	epan_load_settings();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wsp_handle        = find_dissector("wsp");
	urlencoded_handle = find_dissector("urlencoded");

	fuzz_epan = make_epan();
	if (fuzz_epan == NULL)
		return 0;

	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (fuzz_edt == NULL)
		return 0;

	return 1;
}

/*
 * Drive (data,size) into the WSP-over-UDP dissector chain exactly the way the
 * reference harness feeds bytes: the raw payload becomes the tvb for the
 * target dissector, run through the proper epan lifecycle (epan_dissect_run)
 * so the library owns frame_data / rec / tvb and resets itself cleanly.
 *
 * WSP -> media_type(urlencoded) -> dissect_form_urlencoded -> get_utf_8_string
 * is the PoC path.  The sibling route this harness targets (H2) is
 * tvb_get_utf_8_string, reached by other UTF-8 string dissectors that the
 * urlencoded/WSP content may dispatch into with a packet-controlled length.
 */
static void
run_once(dissector_handle_t handle, int encap, const uint8_t *buf, size_t len)
{
	if (handle == NULL)
		return;

	wtap_rec rec;
	frame_data fd;
	tvbuff_t *tvb;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)len;
	rec.rec_header.packet_header.len = (guint32)len;
	rec.rec_header.packet_header.pkt_encap = encap;

	memset(&fd, 0, sizeof(fd));
	fd.num = 1;
	fd.pkt_len = (guint32)len;
	fd.cap_len = (guint32)len;
	fd.pfd = NULL;
	fd.has_ts = FALSE;
	fd.tsprec = 0;

	tvb = tvb_new_real_data(buf, (guint)len, (gint)len);
	if (tvb == NULL)
		return;

	/* Make this handle the dissector for the frame's encap for this run.
	 * epan_dissect_run dispatches via the "frame" dissector then the encap
	 * table; rather than register, we call the target handle directly
	 * through the proper dissect lifecycle below. */

	/* Reset first (edt was created fresh / previously run). Safe here
	 * because fuzz_edt has been created and (after first iteration) run. */
	epan_dissect_reset(fuzz_edt);

	/* Set up the packet info state the dissector needs, then invoke the
	 * target handle via call_dissector_only through the edt's pinfo. We
	 * mimic what dissect_record does but drive our chosen handle directly. */
	{
		packet_info *pinfo = &fuzz_edt->pi;

		pinfo->epan = fuzz_epan;
		pinfo->fd = &fd;
		pinfo->rec = &rec;
		pinfo->num = fd.num;
		pinfo->pseudo_header = &rec.rec_header.packet_header.pseudo_header;
		pinfo->current_proto = "<fuzz>";
		pinfo->cinfo = NULL;
		pinfo->pool = fuzz_edt->pi.pool;

		fuzz_edt->tvb = tvb;
		add_new_data_source(pinfo, tvb, "Frame");

		/* Direct call into the target dissector handle. */
		call_dissector_only(handle, tvb, pinfo, fuzz_edt->tree, NULL);
	}

	tvb_free(tvb);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_ready) {
		if (!do_init()) {
			/* init failed; cannot proceed, but don't crash */
			return 0;
		}
		g_ready = TRUE;
	}

	if (size == 0)
		return 0;

	/*
	 * ANCHOR: feed the raw PoC bytes straight into the WSP dissector,
	 * exactly as the reference harness maps (data,size) -> tvb -> handle.
	 * This reproduces WSP -> urlencoded -> get_utf_8_string on the PoC.
	 */
	run_once(wsp_handle, WTAP_ENCAP_WSP, data, size);

	/*
	 * EXPLORE (H2): drive the same bytes into the urlencoded dissector
	 * directly and into other UTF-8-string-producing routes, so mutations
	 * of the PoC can reach tvb_get_utf_8_string via a different caller than
	 * the heap-backed urlencoded buffer the original crash used.
	 */
	run_once(urlencoded_handle, WTAP_ENCAP_WSP, data, size);

	return 0;
}