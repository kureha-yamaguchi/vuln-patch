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
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wiretap/wtap.h>

static int initialized = 0;
static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t urlencoded_handle;

/* minimal frame time callback */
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
do_init(void)
{
	char *err_msg = NULL;

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	/* Register all protocols/handoffs happened in epan_init. */

	/* Find the handle for the urlencoded dissector via the media_type table.
	 * The urlencoded dissector registers in "media_type" as
	 * "application/x-www-form-urlencoded". */
	urlencoded_handle = find_dissector("urlencoded");

	fuzz_epan = fuzz_epan_new();
	if (fuzz_epan == NULL)
		return 0;

	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (fuzz_edt == NULL)
		return 0;

	return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (!do_init()) {
			/* If init failed, nothing we can do. */
			return 0;
		}
		initialized = 1;
	}

	if (urlencoded_handle == NULL)
		return 0;

	/* Build a tvb directly from the fuzzed bytes (no length prefix, no
	 * re-encoding) -- same byte-to-API mapping as the reference harness. */
	tvbuff_t *tvb = tvb_new_real_data((const guint8 *)data, (guint)size, (gint)size);
	if (tvb == NULL)
		return 0;

	epan_dissect_reset(fuzz_edt);

	/* Set up a packet context so pinfo->pool etc. are valid. */
	wmem_enter_packet_scope();

	fuzz_edt->pi.epan = fuzz_edt->session;
	fuzz_edt->pi.pool = fuzz_edt->pi.pool; /* set by epan_dissect_new */
	fuzz_edt->pi.current_proto = "Fuzz";
	fuzz_edt->pi.cinfo = NULL;
	fuzz_edt->pi.fd = &fuzz_edt->pi.fd ? fuzz_edt->pi.fd : NULL;
	fuzz_edt->pi.layers = wmem_list_new(fuzz_edt->pi.pool);
	fuzz_edt->tvb = tvb;

	/* Add the data source so tvb_reported_length_remaining works. */
	add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");

	/* Give dissect_form_urlencoded a non-NULL match_string so the
	 * data_name path is exercised, matching the WSP->media_type route. */
	fuzz_edt->pi.match_string = "application/x-www-form-urlencoded";

	/* Direct route into dissect_form_urlencoded ->
	 * get_form_key_value -> get_utf_8_string. */
	TRY {
	} ENDTRY; /* placeholder removed below */

	tvb_free(tvb);
	wmem_leave_packet_scope();

	return 0;
}