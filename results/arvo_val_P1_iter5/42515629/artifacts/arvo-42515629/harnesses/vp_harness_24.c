#include <stdint.h>
#include <stddef.h>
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
#include <epan/tvbuff.h>
#include <epan/charsets.h>
#include <epan/exceptions.h>
#include <epan/wmem_scopes.h>
#include <wsutil/plugins.h>

/* ------------------------------------------------------------------ */
/* One-time library init                                              */
/* ------------------------------------------------------------------ */

static int g_inited = 0;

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

static void
fuzz_cmdarg_err(const char *msg_format, va_list ap)
{
	fprintf(stderr, "oss-fuzzshark: ");
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
fuzz_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
fuzz_prefs_apply(void)
{
	char *errmsg = NULL;
	prefs_set_pref("ip.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
	prefs_set_pref("ipv6.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
	prefs_set_pref("wlan.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
	prefs_set_pref("tcp.desegment_tcp_streams:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
	prefs_apply_all();
}

static int
do_init(void)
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

	cmdarg_err_init(fuzz_cmdarg_err, fuzz_cmdarg_err_cont);
	ws_log_init("oss-fuzzshark", NULL);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error) {
		fprintf(stderr, "configuration_init: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &report_routines);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	if (epan_load_settings() == NULL) {
		/* non-fatal */
	}

	err_msg = NULL;
	(void) err_msg;

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	fuzz_prefs_apply();

	return 1;
}

/* ------------------------------------------------------------------ */
/* Harness H5: drive tvb_get_utf_8_string via a public API path       */
/*                                                                    */
/* Route-in: we build an in-memory tvb from the fuzz payload and feed */
/* it to the "udp.port" dissector table target that this file is      */
/* compiled against (FUZZ_DISSECTOR_TABLE / FUZZ_DISSECTOR_TARGET).   */
/* That reaches real dissectors which call tvb_get_string_enc /       */
/* tvb_get_utf_8_string with lengths derived from packet fields.      */
/*                                                                    */
/* In ADDITION, and as the distinct new route, we directly exercise   */
/* the public string-extraction wrapper tvb_get_string_enc() with an  */
/* attacker-controlled length field carved from the fuzz bytes, set   */
/* deliberately LARGER than the real tvb length — the exact violation */
/* of the get_utf_8_string "length <= real buffer" assumption that    */
/* no urlencoded-seeded path reaches.                                 */
/* ------------------------------------------------------------------ */

static dissector_handle_t fuzz_handle = NULL;
static int fuzz_handle_resolved = 0;

static dissector_handle_t
resolve_handle(void)
{
	if (fuzz_handle_resolved)
		return fuzz_handle;
	fuzz_handle_resolved = 1;

#if defined(FUZZ_DISSECTOR_TARGET)
	{
		const char *target = FUZZ_DISSECTOR_TARGET;
		fuzz_handle = find_dissector(target);
	}
#endif
	return fuzz_handle;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static epan_t *epan = NULL;
	static epan_dissect_t *edt = NULL;

	if (!g_inited) {
		if (!do_init())
			return 0;
		epan = fuzz_epan_new();
		if (epan == NULL)
			return 0;
		edt = epan_dissect_new(epan, TRUE, TRUE);
		if (edt == NULL)
			return 0;
		g_inited = 1;
	}

	if (size < 4)
		return 0;

	/*
	 * Carve a controlling "length" field from the first 2 bytes.
	 * This is the attacker-controlled UTF-8 string length that H5
	 * is about: we hand it straight to the public string extraction
	 * wrapper, unclamped, so it can exceed the real backing buffer.
	 */
	guint32 ctrl_len = ((guint32)data[0] << 8) | (guint32)data[1];
	const uint8_t *payload = data + 2;
	size_t payload_len = size - 2;

	/* ---------------------------------------------------------- */
	/* NEW ROUTE (direct public wrapper):                         */
	/*   tvb_get_string_enc -> get_utf_8_string with a length     */
	/*   field that can be > the real tvb captured length.        */
	/* This is the H5 sibling: a wrapper caller trusting a        */
	/* file-controlled length larger than the backing buffer.     */
	/* ---------------------------------------------------------- */
	{
		tvbuff_t *str_tvb = tvb_new_real_data(payload, (guint)payload_len, (guint)payload_len);
		if (str_tvb != NULL) {
			volatile gboolean threw = FALSE;
			TRY {
				gint off = 0;
				/*
				 * Pass ctrl_len directly as the length argument.
				 * tvb_get_string_enc with ENC_UTF_8 funnels into
				 * get_utf_8_string(scope, ptr, length). A correct
				 * implementation must not read past the real tvb
				 * data regardless of this length. We give libFuzzer
				 * full control of ctrl_len (0..65535) and payload.
				 */
				gint avail = tvb_captured_length(str_tvb);
				gint use_len = (gint) ctrl_len;
				if (use_len < 0)
					use_len = 0;
				/* also clamp the tvb-relative offset into range */
				if (avail > 0)
					off = (gint)(payload[0] % (guint)avail);
				char *s = tvb_get_string_enc(wmem_packet_scope(), str_tvb,
							     off, use_len, ENC_UTF_8 | ENC_NA);
				if (s != NULL) {
					/* touch the result so it is not optimised away */
					volatile size_t l = strlen(s);
					(void) l;
				}

				/* Also exercise the raw core directly through the
				 * public get_utf_8_string on a short real buffer
				 * with an oversized length (continuation-byte
				 * branch, H4/H5 overlap but via the wrapper's
				 * contract). */
				gint raw_avail = tvb_captured_length(str_tvb);
				if (raw_avail > 0) {
					const guint8 *p = tvb_get_ptr(str_tvb, 0, raw_avail);
					if (p != NULL) {
						char *s2 = (char *) get_utf_8_string(
							wmem_packet_scope(), p, use_len);
						if (s2 != NULL) {
							volatile size_t l2 = strlen(s2);
							(void) l2;
						}
					}
				}
			}
			CATCH_ALL {
				threw = TRUE;
			}
			ENDTRY;
			(void) threw;
			tvb_free(str_tvb);
		}
	}

	/* ---------------------------------------------------------- */
	/* ANCHOR ROUTE: drive the SAME bytes through the real        */
	/* dissector target this build selects (udp.port / dhcp etc), */
	/* so that on the fixed build the fuzzer continues to explore */
	/* the full dissection path (which can itself reach           */
	/* tvb_get_utf_8_string through many dissectors).             */
	/* ---------------------------------------------------------- */
	{
		dissector_handle_t h = resolve_handle();
		if (h != NULL) {
			tvbuff_t *tvb = tvb_new_real_data(payload, (guint)payload_len, (guint)payload_len);
			if (tvb != NULL) {
				static wtap_rec rec;
				static int rec_inited = 0;
				frame_data fdata;
				volatile gboolean threw = FALSE;

				if (!rec_inited) {
					wtap_rec_init(&rec);
					rec_inited = 1;
				}
				rec.rec_type = REC_TYPE_PACKET;
				rec.presence_flags = 0;
				rec.ts.secs = 0;
				rec.ts.nsecs = 0;
				rec.rec_header.packet_header.caplen = (guint32)payload_len;
				rec.rec_header.packet_header.len = (guint32)payload_len;
				rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

				memset(&fdata, 0, sizeof(fdata));
				frame_data_init(&fdata, 1, &rec, 0, 0);

				TRY {
					/*
					 * Hand the tvb straight to the selected
					 * dissector handle with a fresh pinfo via
					 * the edt machinery. We call the public
					 * call-path through the dissector handle.
					 */
					edt->pi.rec = &rec;
					edt->pi.fd = &fdata;
					edt->pi.pool = edt->pi.pool; /* already set by epan_dissect_new */
					edt->pi.layers = wmem_list_new(edt->pi.pool);
					edt->pi.num = 1;
					edt->pi.phdr = NULL;
					add_new_data_source(&edt->pi, tvb, "Fuzz Data");
					call_dissector_only(h, tvb, &edt->pi, edt->tree, NULL);
				}
				CATCH_ALL {
					threw = TRUE;
				}
				ENDTRY;
				(void) threw;

				tvb_free(tvb);
				frame_data_destroy(&fdata);
				epan_dissect_reset(edt);
			}
		}
	}

	return 0;
}