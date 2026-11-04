#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/prefs.h>
#include <epan/epan_dissect.h>
#include <epan/tvbuff.h>
#include <epan/exceptions.h>
#include <epan/charsets.h>
#include <epan/wmem_scopes.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/wslog.h>

/* Minimal provider funcs */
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

static gboolean g_initialized = FALSE;
static dissector_handle_t urlencoded_handle = NULL;

static void
init_once(void)
{
	if (g_initialized)
		return;
	g_initialized = TRUE;

	/* locate the program/data dirs so plugins & protocols register */
	init_progfile_dir(NULL);

	init_process_policies();

	/* initialize libwireshark */
	if (!epan_init(NULL, NULL, FALSE)) {
		return;
	}

	epan_load_settings();

	/* turn off defragmentation to keep dissection in a single tvb */
	{
		char *errmsg = NULL;
		prefs_set_pref("ip.defragment:FALSE", &errmsg);
		g_free(errmsg);
		errmsg = NULL;
		prefs_set_pref("tcp.desegment_tcp_streams:FALSE", &errmsg);
		g_free(errmsg);
		prefs_apply_all();
	}

	/* The urlencoded dissector registers itself in the media_type table
	 * under "application/x-www-form-urlencoded". We fetch its handle so we
	 * can drive it directly. */
	urlencoded_handle = find_dissector("urlencoded");
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	init_once();

	if (urlencoded_handle == NULL)
		return 0;

	if (size == 0 || size > 65535)
		return 0;

	/* Build an epan dissect context and a tvb wrapping the fuzz bytes,
	 * exactly the same bytes-to-API mapping as the reference harness. */
	epan_t *session = make_epan();
	if (session == NULL)
		return 0;

	epan_dissect_t *edt = epan_dissect_new(session, TRUE, TRUE);

	/* Copy the payload so the tvb owns a stable buffer. */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	wmem_enter_packet_scope();

	TRY {
		tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

		/* Set up pinfo enough to drive dissect_form_urlencoded. */
		packet_info *pinfo = &edt->pi;
		pinfo->epan = session;
		pinfo->pool = edt->pi.pool;
		pinfo->layers = wmem_list_new(pinfo->pool);
		pinfo->current_proto = "urlencoded-fuzz";

		add_new_data_source(pinfo, tvb, "urlencoded fuzz data");

		/* Drive straight into the urlencoded dissector, which calls
		 * get_form_key_value() + get_utf_8_string() on the payload —
		 * the exact root-cause path from the crash report. */
		call_dissector_only(urlencoded_handle, tvb, pinfo, edt->tree, NULL);

		/* Sibling path 1: call get_utf_8_string directly on the raw
		 * payload with the length taken from the input, exercising the
		 * same reader with a length that may exceed the terminated
		 * key/value boundary. */
		{
			gint len = (gint)size;
			(void)get_utf_8_string(pinfo->pool, data, len);
		}

		/* Sibling path 2: carve a length from the first byte and run
		 * get_utf_8_string with a length larger than the remaining
		 * bytes to probe the "length vs buffer end" assumption. */
		if (size >= 2) {
			gint claimed = (gint)data[0];
			if (claimed > (gint)(size - 1))
				claimed = (gint)(size - 1);
			if (claimed > 0)
				(void)get_utf_8_string(pinfo->pool, data + 1, claimed);
		}

		/* Sibling path 3: run the tvb-based UTF-8 string extractor,
		 * which ultimately funnels into the same get_utf_8_string. */
		(void)tvb_get_string_enc(pinfo->pool, tvb, 0, (gint)size, ENC_UTF_8);
	}
	CATCH_ALL {
		/* Dissector exceptions (bounds etc.) are expected; swallow. */
	}
	ENDTRY;

	wmem_leave_packet_scope();

	epan_dissect_free(edt);
	epan_free(session);

	return 0;
}