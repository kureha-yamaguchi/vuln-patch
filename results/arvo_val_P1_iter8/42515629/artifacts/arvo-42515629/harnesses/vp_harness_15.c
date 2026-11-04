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
#include <epan/packet_info.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/frame_data.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/exceptions.h>
#include <epan/wmem_scopes.h>

#include <wiretap/wtap.h>
#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>

static epan_t         *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean        initialized = FALSE;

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

static int
real_init(void)
{
	char *err_msg = NULL;

	/*
	 * Do NOT reset privileges / call prefs_set_pref the way the stock
	 * harness does; just the minimum to stand up the dissection engine.
	 */
	init_process_policies();

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	/* wtap must be initialised so the encap tables exist */
	wtap_init(FALSE);

	/* Apply default prefs through the supported API. */
	(void)err_msg;
	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static dissector_handle_t urlencoded_handle = NULL;

	if (!initialized) {
		if (!real_init())
			return 0;
		initialized = TRUE;

		/*
		 * Find a handle that extracts strings from a tvb.
		 * "mime_dlt" / media table dissectors call get_utf_8_string
		 * on buffers whose declared length can extend to tvb end.
		 * We target the urlencoded dissector directly by name.
		 */
		urlencoded_handle = find_dissector("urlencoded");
	}

	if (urlencoded_handle == NULL)
		return 0;

	if (size == 0 || size > 65535)
		return 0;

	/* Copy the fuzz bytes into a library-owned buffer. */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	/* Build a tvb directly over the fuzz bytes. */
	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

	/*
	 * Drive the dissector through a minimal, correctly-initialised
	 * dissection object. Reset re-initialises the per-packet state
	 * safely because the edt was created via epan_dissect_new.
	 */
	epan_dissect_reset(fuzz_edt);

	/* Set up packet_info minimally through the engine's own fields. */
	packet_info *pinfo = &fuzz_edt->pi;
	pinfo->pool         = wmem_packet_scope();
	pinfo->current_proto = "Fuzz";
	pinfo->match_string  = NULL;

	TRY {
		tvb_set_free_cb(tvb, g_free);
		add_new_data_source(pinfo, tvb, "Fuzz Data");
		call_dissector_only(urlencoded_handle, tvb, pinfo,
				    fuzz_edt->tree, NULL);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERROR {
	}
	ENDTRY;

	return 0;
}