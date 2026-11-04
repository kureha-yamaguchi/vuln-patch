#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/column-info.h>
#include <epan/timestamp.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>

#include <wiretap/wtap.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>

/* -------- globals ------------------------------------------------------- */

static epan_t          *fuzz_epan;
static epan_dissect_t  *fuzz_edt;
static dissector_handle_t wsp_handle;    /* "wsp" (udp-over-wsp entry)     */
static dissector_handle_t urlenc_handle; /* urlencoded (media_type target) */

/* packet-provider callbacks (copied from the reference harness) ---------- */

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

/* report routines (minimal) --------------------------------------------- */

static void
fuzz_cmdarg_err(const char *fmt _U_, va_list ap _U_) {}
static void
fuzz_cmdarg_err_cont(const char *fmt _U_, va_list ap _U_) {}

/* one-time init --------------------------------------------------------- */

static int
do_init(void)
{
	char *err_msg = NULL;

	/* logging first so nothing below tries to use an uninitialised log */
	ws_log_init("fuzzshark", NULL);

	/* MUST come before configuration_init() / epan privilege checks */
	init_process_policies();

	/* configuration (datafile dirs etc.) */
	err_msg = configuration_init(NULL, NULL);
	if (err_msg != NULL) {
		g_free(err_msg);
	}

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	/* wiretap must be initialised before epan_init registers protocols that
	 * query the encapsulation table (proto_register_frame). */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();

	/* fragmentation off, matching reference harness behaviour */
	{
		char *em = NULL;
		prefs_set_pref((char *)"ip.defragment:FALSE", &em); g_free(em); em = NULL;
		prefs_set_pref((char *)"ipv6.defragment:FALSE", &em); g_free(em); em = NULL;
		prefs_set_pref((char *)"wlan.defragment:FALSE", &em); g_free(em); em = NULL;
		prefs_set_pref((char *)"tcp.desegment_tcp_streams:FALSE", &em); g_free(em); em = NULL;
	}
	prefs_apply_all();

	wsp_handle    = find_dissector("wsp");
	urlenc_handle = find_dissector("urlencoded");

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/* ----------------------------------------------------------------------- */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = -1;

	if (inited == -1) {
		inited = do_init();
		(void)fuzz_cmdarg_err;
		(void)fuzz_cmdarg_err_cont;
	}
	if (inited != 1)
		return 0;

	if (size == 0)
		return 0;
	if (size > 65535)
		size = 65535;

	/* ------------------------------------------------------------------ *
	 * ANCHOR: feed the raw bytes exactly as the reference harness does -- *
	 * as the payload handed to the target dissector via epan_dissect_run.*
	 * The PoC was shaped as a WSP/UDP payload; run it through the full    *
	 * dissection machinery so WSP -> media_type -> urlencoded ->          *
	 * get_utf_8_string is reached with the recorded bytes.               *
	 * ------------------------------------------------------------------ */
	{
		static guint32 framenum;
		wtap_rec rec;
		frame_data fdata;
		tvbuff_t *tvb;

		framenum++;

		memset(&rec, 0, sizeof(rec));
		rec.rec_type                        = REC_TYPE_PACKET;
		rec.presence_flags                  = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;
		rec.ts.secs                         = 0;
		rec.ts.nsecs                        = 0;
		rec.rec_header.packet_header.caplen = (guint32)size;
		rec.rec_header.packet_header.len    = (guint32)size;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_WFLEET_HDLC; /* arbitrary */

		memset(&fdata, 0, sizeof(fdata));
		fdata.num              = framenum;
		fdata.pkt_len          = (guint32)size;
		fdata.cap_len          = (guint32)size;
		fdata.cum_bytes        = 0;
		fdata.file_off         = 0;
		fdata.subnum           = 0;
		fdata.has_ts           = 0;
		fdata.need_colorize    = 0;
		fdata.color_filter     = NULL;

		tvb = tvb_new_real_data(data, (guint)size, (guint)size);

		/* Drive the specific dissector directly through the dissection
		 * machinery, so pinfo/edt are set up correctly by epan.        */
		TRY {
			epan_dissect_reset(fuzz_edt);
			add_new_data_source(&fuzz_edt->pi, tvb, "Frame");

			fuzz_edt->pi.epan            = fuzz_epan;
			fuzz_edt->pi.current_proto   = "fuzz";
			fuzz_edt->pi.fd              = &fdata;
			fuzz_edt->pi.rec             = &rec;
			fuzz_edt->pi.pseudo_header   = &rec.rec_header.packet_header.pseudo_header;
			fuzz_edt->pi.num             = framenum;
			fuzz_edt->pi.layers          = wmem_list_new(fuzz_edt->pi.pool);
			fuzz_edt->tvb                = tvb;

			if (wsp_handle != NULL) {
				call_dissector_only(wsp_handle, tvb,
				    &fuzz_edt->pi, fuzz_edt->tree, NULL);
			}
		} CATCH_ALL {
		} ENDTRY;

		tvb_free(tvb);
	}

	/* ------------------------------------------------------------------ *
	 * EXPLORE (H2): route the SAME bytes straight into the media_type    *
	 * dissector table as "application/x-www-form-urlencoded".            *
	 * This reaches dissect_form_urlencoded -> get_utf_8_string through   *
	 * dissector_try_string, a different entry than the WSP path, and the *
	 * tvb-backed string helpers (tvb_get_utf_8_string family) on the     *
	 * identical truncated-multibyte-at-edge assumption.                  *
	 * ------------------------------------------------------------------ */
	{
		static guint32 framenum2;
		wtap_rec rec;
		frame_data fdata;
		tvbuff_t *tvb;
		dissector_table_t media_table;

		framenum2++;

		media_table = find_dissector_table("media_type");
		if (media_table == NULL)
			return 0;

		memset(&rec, 0, sizeof(rec));
		rec.rec_type                        = REC_TYPE_PACKET;
		rec.presence_flags                  = WTAP_HAS_CAP_LEN;
		rec.rec_header.packet_header.caplen = (guint32)size;
		rec.rec_header.packet_header.len    = (guint32)size;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_WFLEET_HDLC;

		memset(&fdata, 0, sizeof(fdata));
		fdata.num      = 0x80000000u | framenum2;
		fdata.pkt_len  = (guint32)size;
		fdata.cap_len  = (guint32)size;

		tvb = tvb_new_real_data(data, (guint)size, (guint)size);

		TRY {
			epan_dissect_reset(fuzz_edt);
			add_new_data_source(&fuzz_edt->pi, tvb, "Frame");

			fuzz_edt->pi.epan          = fuzz_epan;
			fuzz_edt->pi.current_proto = "fuzz";
			fuzz_edt->pi.fd            = &fdata;
			fuzz_edt->pi.rec           = &rec;
			fuzz_edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
			fuzz_edt->pi.num           = fdata.num;
			fuzz_edt->pi.layers        = wmem_list_new(fuzz_edt->pi.pool);
			fuzz_edt->tvb              = tvb;

			dissector_try_string(media_table,
			    "application/x-www-form-urlencoded",
			    tvb, &fuzz_edt->pi, fuzz_edt->tree, NULL);
		} CATCH_ALL {
		} ENDTRY;

		tvb_free(tvb);
	}

	return 0;
}