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
#include <epan/packet.h>
#include <epan/tvbuff.h>
#include <epan/exceptions.h>

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include "FuzzerInterface.h"

static int initialized = 0;

/* ---- report / cmdarg plumbing copied from the reference harness ---- */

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

static void
fuzz_prefs_apply(void)
{
	fuzzshark_pref_set("ip.defragment", "FALSE");
	fuzzshark_pref_set("ipv6.defragment", "FALSE");
	fuzzshark_pref_set("wlan.defragment", "FALSE");
	fuzzshark_pref_set("tcp.desegment_tcp_streams", "FALSE");
	prefs_apply_all();
}

/* Full, correctly-ordered one-time initialisation. */
static int
do_init(void)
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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/* MUST be called before configuration_init / epan init to avoid the
	 * started_with_special_privs fatal assert. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init, otherwise the
	 * wtap encapsulation table is NULL when protocols register. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	epan_load_settings();

	fuzz_prefs_apply();

	return 1;
}

/*
 * H2: drive the urlencoded dissector so dissect_form_urlencoded reaches
 * get_utf_8_string. We keep the PoC byte-to-API mapping: the whole
 * (data,size) buffer becomes the tvb payload handed to the urlencoded
 * dissector, with pinfo->match_string set (the WSP->media_type dispatch
 * that the PoC rides is exactly setting match_string before calling the
 * urlencoded handle). The fuzzer owns the trailing-lead-byte that
 * triggers the continuation-byte over-read.
 */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static dissector_handle_t urlencoded_handle = NULL;
	epan_dissect_t *edt;
	tvbuff_t *tvb;

	if (size == 0)
		return 0;

	if (!initialized) {
		if (!do_init())
			return 0;
		initialized = 1;
	}

	if (urlencoded_handle == NULL) {
		urlencoded_handle = find_dissector("urlencoded");
		if (urlencoded_handle == NULL)
			return 0;
	}

	edt = epan_dissect_new(fuzzshark_epan_new(), TRUE, TRUE);

	/* Build a tvb directly backed by the fuzz bytes. This is a real
	 * (non-reassembled) tvb; the urlencoded dissector will call
	 * get_form_key_value / get_utf_8_string on its contents. */
	tvb = tvb_new_real_data((const guint8 *)data, (guint)size, (gint)size);

	/* Register the tvb as a data source so the dissector can read it. */
	add_new_data_source(&edt->pi, tvb, "urlencoded fuzz data");
	edt->tvb = tvb;

	/* Set the media_type match_string, exactly how the WSP->media_type
	 * dispatch hands a media string to the urlencoded dissector. The
	 * fuzzer may vary the carved string, but we anchor the PoC path. */
	edt->pi.match_string = "application/x-www-form-urlencoded";

	TRY {
		call_dissector_only(urlencoded_handle, tvb, &edt->pi, edt->tree, NULL);
	}
	CATCH_ALL {
		/* Swallow protocol exceptions; an ASAN over-read is NOT caught
		 * here and will still abort as intended. */
	}
	ENDTRY;

	epan_dissect_free(edt);

	return 0;
}