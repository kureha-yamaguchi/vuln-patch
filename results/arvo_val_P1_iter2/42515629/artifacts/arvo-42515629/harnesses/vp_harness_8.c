#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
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

static int g_initialized = 0;
static epan_t *g_epan = NULL;
static epan_dissect_t *g_edt = NULL;
static dissector_handle_t g_wsp_handle = NULL;
static dissector_handle_t g_urlenc_handle = NULL;

static void
h_cmdarg_err(const char *msg_format, va_list ap)
{
	fprintf(stderr, "harness: ");
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
h_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static const nstime_t *
h_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
h_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		h_get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static int
h_pref_set(const char *name, const char *value)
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
h_prefs_apply(void)
{
	h_pref_set("ip.defragment", "FALSE");
	h_pref_set("ipv6.defragment", "FALSE");
	h_pref_set("wlan.defragment", "FALSE");
	h_pref_set("tcp.desegment_tcp_streams", "FALSE");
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
	e_prefs *prefs_p;

	ws_log_init("harness", NULL);
	cmdarg_err_init(h_cmdarg_err, h_cmdarg_err_cont);
	init_report_message("harness", &report_routines);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_process_policies();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	prefs_p = epan_load_settings();
	(void)prefs_p;

	h_prefs_apply();

	g_epan = h_epan_new();
	if (g_epan == NULL)
		return 0;

	g_edt = epan_dissect_new(g_epan, TRUE, TRUE);
	if (g_edt == NULL)
		return 0;

	/* WSP-over-UDP sibling route: drives dissect_wsp_common ->
	 * dissector_try_string -> dissect_form_urlencoded -> get_utf_8_string */
	g_wsp_handle = find_dissector("wsp-udp");
	if (g_wsp_handle == NULL)
		g_wsp_handle = find_dissector("wsp");

	/* urlencoded direct handle for the anchored reproduction */
	g_urlenc_handle = find_dissector("urlencoded");

	return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0)
		return 0;
	if (size > 65535)
		size = 65535;

	if (!g_initialized) {
		if (!do_init()) {
			/* could not initialize epan; nothing to do */
			return 0;
		}
		g_initialized = 1;
	}

	if (g_edt == NULL)
		return 0;

	/* Copy the fuzzed bytes into a stable buffer so tvb keeps a valid ptr. */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	epan_dissect_reset(g_edt);

	{
		tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

		TRY {
			add_new_data_source(&g_edt->pi, tvb, "Fuzz Data");

			/* NEW ROUTE: enter through WSP, which internally calls
			 * dissector_try_string on the content-type table and can
			 * dispatch to the urlencoded dissector, reaching
			 * get_utf_8_string along a path no accepted harness drives. */
			if (g_wsp_handle != NULL) {
				call_dissector(g_wsp_handle, tvb, &g_edt->pi, g_edt->tree);
			}
		}
		CATCH_ALL {
		}
		ENDTRY;
	}

	/* ANCHOR: reproduce the direct urlencoded route with the same bytes,
	 * so on a fixed build this still runs after the WSP exploration. */
	epan_dissect_reset(g_edt);
	{
		guint8 *buf2 = (guint8 *)g_malloc(size);
		memcpy(buf2, data, size);
		tvbuff_t *tvb2 = tvb_new_real_data(buf2, (guint)size, (gint)size);

		TRY {
			add_new_data_source(&g_edt->pi, tvb2, "Fuzz Data 2");
			if (g_urlenc_handle != NULL) {
				call_dissector(g_urlenc_handle, tvb2, &g_edt->pi, g_edt->tree);
			}
		}
		CATCH_ALL {
		}
		ENDTRY;
	}

	return 0;
}