#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/packet_info.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/wmem_scopes.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/wslog.h>

#include <wiretap/wtap.h>

/*
 * H2 harness: get_form_key_value / dissect_form_urlencoded reached through the
 * WSP-over-UDP connectionless route (UDP port 2948, WSP well-known content
 * type 0x12 -> "application/x-www-form-urlencoded").
 *
 * Root cause under test: dissect_form_urlencoded passes the raw tvb span length
 * to get_utf_8_string, but get_form_key_value percent-decodes, producing a
 * shorter heap buffer. Malformed/truncated escapes ('%' at end, '%4', '%%%',
 * '%zz', '+%') are the specific sibling-territory for get_form_key_value.
 *
 * The fuzzer owns the WSP body bytes; we splice them after a fixed WSP
 * connectionless header that selects the urlencoded content type, and run the
 * whole thing through the WSP dissector so the real call chain
 * (dissect_wsp_common -> dissector_try_string -> dissect_form_urlencoded ->
 * get_form_key_value -> get_utf_8_string) is exercised.
 */

static int g_initialized = 0;
static epan_t *fuzz_epan = NULL;
static epan_dissect_t *fuzz_edt = NULL;
static dissector_handle_t wsp_handle = NULL;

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
fuzz_init_once(void)
{
	char *configuration_init_error;
	char *err_msg = NULL;
	e_prefs *prefs_p;

	g_initialized = 1;

	ws_log_init("fuzzshark", NULL);

	/* Help GLib / plugins find the installation. */
	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_process_policies();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		return;
	}

	/* Load preferences. */
	prefs_p = epan_load_settings();
	(void)prefs_p;
	(void)err_msg;

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	/* Resolve the WSP connectionless-over-UDP dissector handle. */
	wsp_handle = find_dissector("wsp-udp");
	if (wsp_handle == NULL)
		wsp_handle = find_dissector("wsp");
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized)
		fuzz_init_once();

	if (wsp_handle == NULL)
		return 0;

	if (size < 1)
		return 0;

	/*
	 * Build a WSP connectionless "Push" PDU that carries the
	 * "application/x-www-form-urlencoded" media type (well-known content
	 * type 0x12, high-bit-set short-integer encoding = 0x92) and then the
	 * fuzzer-controlled urlencoded body.
	 *
	 * Connectionless WSP (over UDP 2948) begins with a Transaction ID
	 * octet, then the PDU type. We use Push (0x06). After the PDU type the
	 * push body is: Headers-Length (uintvar) + Content-Type + headers.
	 *
	 * Layout we emit:
	 *   [0] TID          : 0x01
	 *   [1] PDU type     : 0x06  (Push)
	 *   [2] HeadersLen   : 0x01  (uintvar = 1: just the content-type octet)
	 *   [3] Content-Type : 0x92  (0x12 | 0x80 => application/x-www-form-urlencoded)
	 *   [4..] body bytes : fuzzer-controlled (the urlencoded key/value data)
	 *
	 * The fuzzer owns everything after the fixed header; its mutations of
	 * the seed PoC supply the '%', '%4', '%%%', '%zz=', '+%' escape variants
	 * that drive get_form_key_value.
	 */
	static const guint8 wsp_hdr[] = {
		0x01, /* TID */
		0x06, /* PDU type: Push */
		0x01, /* Headers-Length uintvar = 1 */
		0x92  /* Content-Type: application/x-www-form-urlencoded */
	};

	size_t total = sizeof(wsp_hdr) + size;
	guint8 *buf = (guint8 *)g_malloc(total);
	memcpy(buf, wsp_hdr, sizeof(wsp_hdr));
	memcpy(buf + sizeof(wsp_hdr), data, size);

	/* Reset dissection state for this packet. */
	epan_dissect_reset(fuzz_edt);

	{
		tvbuff_t *tvb;
		packet_info *pinfo = &fuzz_edt->pi;

		/* Build a tvb backed by our buffer; free_data frees buf when the
		 * tvb is destroyed (on epan_dissect_reset). */
		tvb = tvb_new_real_data(buf, (guint)total, (gint)total);
		tvb_set_free_cb(tvb, g_free);

		/* Minimal pinfo setup so the WSP dissector routes as UDP/CL. */
		pinfo->fd = NULL;
		pinfo->num = 1;
		pinfo->ptype = PT_UDP;
		pinfo->srcport = 2948;
		pinfo->destport = 2948;
		pinfo->match_uint = 2948;

		tvb_set_free_cb(tvb, g_free);

		/* Add it as a data source and dissect through the WSP handle,
		 * driving dissect_wsp_common -> dissector_try_string ->
		 * dissect_form_urlencoded -> get_form_key_value ->
		 * get_utf_8_string. */
		add_new_data_source(pinfo, tvb, "WSP");

		CLEANUP_PUSH(NULL, NULL);
		TRY {
			call_dissector_only(wsp_handle, tvb, pinfo, fuzz_edt->tree, NULL);
		}
		CATCH_ALL {
		}
		ENDTRY;
		CLEANUP_POP;
	}

	return 0;
}