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

#define EPAN_INIT_FAIL 2

/* Encapsulation values used to route raw bytes into specific handles
 * through the real wtap_encap table (dissect_frame -> dissector_try_uint_new). */
#define FUZZ_ENCAP_MAIN    G_MAXINT16        /* anchored target (udp by default) */
#define FUZZ_ENCAP_URLENC  (G_MAXINT16 - 1)  /* form-urlencoded handle */
#define FUZZ_ENCAP_WSP     (G_MAXINT16 - 2)  /* WSP connectionless handle */

static column_info fuzz_cinfo;
static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean have_urlenc;
static gboolean have_wsp;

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

static dissector_handle_t
get_dissector_handle(const char *table, const char *target)
{
	dissector_handle_t fuzz_handle = NULL;

	if (table != NULL && target != NULL)
	{
		GSList *handle_list = dissector_table_get_dissector_handles(find_dissector_table(table));
		while (handle_list)
		{
			dissector_handle_t handle = (dissector_handle_t) handle_list->data;
			const char *handle_filter_name = proto_get_protocol_filter_name(dissector_handle_get_protocol_index(handle));
			if (!strcmp(handle_filter_name, target))
				fuzz_handle = handle;
			handle_list = handle_list->next;
		}
	}
	else if (target != NULL)
	{
		fuzz_handle = find_dissector(target);
	}
	return fuzz_handle;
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
fuzz_init(void)
{
	char *configuration_init_error;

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

	e_prefs *prefs_p;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("fuzzshark", vcmdarg_err);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		exit(EPAN_INIT_FAIL);
	}

	/* Register fake encapsulation types so we can route raw bytes directly
	 * to the dissectors of interest via dissect_frame. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzz_prefs_apply();

	/* Build a synthetic epan dissect state. */
	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 0;
}

/* Register dissector-table bindings for our synthetic encap values once. */
static void
fuzz_register_bindings(void)
{
	static gboolean done = FALSE;
	dissector_handle_t urlenc_handle;
	dissector_handle_t wsp_handle;

	if (done)
		return;
	done = TRUE;

	/* form-urlencoded: anchored path, deepest crash sink. */
	urlenc_handle = find_dissector("urlencoded");
	if (urlenc_handle == NULL)
		urlenc_handle = get_dissector_handle("media_type", "urlencoded");
	if (urlenc_handle != NULL) {
		dissector_add_uint("wtap_encap", FUZZ_ENCAP_URLENC, urlenc_handle);
		have_urlenc = TRUE;
	}

	/* WSP connectionless: the exact sibling path from the crash stack. */
	wsp_handle = find_dissector("wsp-cl");
	if (wsp_handle == NULL)
		wsp_handle = find_dissector("wsp");
	if (wsp_handle != NULL) {
		dissector_add_uint("wtap_encap", FUZZ_ENCAP_WSP, wsp_handle);
		have_wsp = TRUE;
	}
}

/* Run the raw payload through the frame dissector, binding it to a specific
 * dissector via the chosen pseudo wtap_encap value. This drives
 * dissect_record -> dissect_frame -> dissector_try_uint_new -> the target
 * dissector -> get_utf_8_string. */
static void
run_once(const guint8 *payload, size_t len, int encap)
{
	static guint32 framenum = 0;
	wtap_rec rec;
	frame_data fdlocal;
	tvbuff_t *tvb;

	if (len == 0)
		return;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.rec_header.packet_header.caplen = (guint32)len;
	rec.rec_header.packet_header.len = (guint32)len;
	rec.rec_header.packet_header.pkt_encap = encap;
	rec.presence_flags = WTAP_HAS_CAP_LEN;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;

	memset(&fdlocal, 0, sizeof(fdlocal));
	frame_data_init(&fdlocal, ++framenum, &rec, 0, 0);

	tvb = tvb_new_real_data(payload, (guint)len, (gint)len);

	epan_dissect_reset(fuzz_edt);

	TRY {
		epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec,
		                 tvb, &fdlocal, NULL);
	}
	CATCH_ALL {
		/* Swallow dissector exceptions; we care about sanitizer faults. */
	}
	ENDTRY;

	frame_data_destroy(&fdlocal);
	tvb_free(tvb);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static gboolean inited = FALSE;
	const uint8_t *payload;
	size_t plen;
	int mode;

	if (!inited) {
		fuzz_init();
		fuzz_register_bindings();
		inited = TRUE;
	}

	if (size == 0)
		return 0;

	/*
	 * ANCHOR: the recorded 15-byte PoC must still travel the same
	 * bytes-to-API path. The reference harness feeds the whole buffer as a
	 * packet payload. We do the same: default mode routes the full input
	 * (data, size) into the WSP->urlencoded chain, which is the exact
	 * crash path. The mutation fuzzer can flip the selector byte to explore
	 * sibling entry points.
	 *
	 * We select a mode with a single leading byte but ALSO run the full,
	 * unmodified buffer through the anchored WSP path so the seed PoC is
	 * never re-encoded into noise.
	 */

	/* Anchor run: entire buffer through the WSP connectionless path that the
	 * crash came from. No length prefix, no re-encoding. */
	if (have_wsp)
		run_once(data, size, FUZZ_ENCAP_WSP);

	/* Explore: carve a selector and run the remainder through sibling
	 * entry points that all terminate in get_utf_8_string. */
	mode = data[0] & 0x03;
	payload = data + 1;
	plen = size - 1;

	switch (mode) {
	case 0:
		/* Directly hit dissect_form_urlencoded -> get_utf_8_string. */
		if (have_urlenc && plen > 0)
			run_once(payload, plen, FUZZ_ENCAP_URLENC);
		break;
	case 1:
		/* Sibling: WSP again but on the carved (mutated-offset) payload. */
		if (have_wsp && plen > 0)
			run_once(payload, plen, FUZZ_ENCAP_WSP);
		break;
	case 2:
		/* Sibling: urlencoded with full buffer (different length boundary,
		 * so get_utf_8_string sees a different trailing-byte situation). */
		if (have_urlenc)
			run_once(data, size, FUZZ_ENCAP_URLENC);
		break;
	case 3:
	default:
		/* Re-entrant: push the same payload through both sinks back to
		 * back to catch state-dependent overreads in the pool-backed
		 * string building. */
		if (have_urlenc && plen > 0)
			run_once(payload, plen, FUZZ_ENCAP_URLENC);
		if (have_wsp && plen > 0)
			run_once(payload, plen, FUZZ_ENCAP_WSP);
		break;
	}

	return 0;
}