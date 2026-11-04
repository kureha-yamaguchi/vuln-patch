#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/prefs.h>
#include <epan/exceptions.h>
#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>

static int initialized = 0;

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
do_init(void)
{
	char *configuration_init_error;
	static const struct report_message_routines dummy = {0};
	(void)dummy;

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		exit(1);
	}

	epan_load_settings();

	prefs_apply_all();

	initialized = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized)
		do_init();

	if (size == 0)
		return 0;

	/* Set up a dissection context the way the reference harness does. */
	epan_t *epan = fuzz_epan_new();
	epan_dissect_t *edt = epan_dissect_new(epan, TRUE, TRUE);

	/* Build a tvb directly from the fuzzed bytes - same byte-to-API
	 * mapping as the reference harness: the raw input becomes the
	 * tvb payload with no prefix consumed and no re-encoding. */
	tvbuff_t *tvb = tvb_new_real_data((const guint8 *)data, (guint)size, (gint)size);

	/* The urlencoded dissector lives in the "media_type" string table
	 * under "application/x-www-form-urlencoded". Drive it directly
	 * through the public string-dissector API, which is the most
	 * direct route from the entrypoint into
	 * dissect_form_urlencoded -> get_utf_8_string. */
	dissector_table_t media_table = find_dissector_table("media_type");

	TRY {
		add_new_data_source(&edt->pi, tvb, "Frame");

		if (media_table != NULL) {
			dissector_try_string(media_table,
			    "application/x-www-form-urlencoded",
			    tvb, &edt->pi, edt->tree, NULL);
		}

		/* Explore a sibling route: the urlencoded handle reached
		 * directly by name, exercising call_dissector_with_data ->
		 * call_dissector_work -> dissect_form_urlencoded. */
		{
			dissector_handle_t h = find_dissector("urlencoded");
			if (h != NULL) {
				call_dissector_only(h, tvb, &edt->pi, edt->tree, NULL);
			}
		}

		/* Explore another sibling: feed the same bytes through the
		 * WSP path named in the crash stack, if present. */
		{
			dissector_handle_t wsp = find_dissector("wsp");
			if (wsp != NULL) {
				call_dissector_only(wsp, tvb, &edt->pi, edt->tree, NULL);
			}
		}
	}
	CATCH_ALL {
	}
	ENDTRY;

	epan_dissect_free(edt);
	epan_free(epan);
	tvb_free(tvb);

	return 0;
}