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
#include <epan/timestamp.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>
#include <wsutil/wslog.h>
#include <wiretap/wtap.h>

/*
 * H2 harness: route fuzz bytes into get_utf_8_string via the media_type /
 * http-urlencoded dissector path (and ENC_UTF_8 string extraction underneath).
 *
 * We drive the dissector directly through the public call_dissector() API,
 * building a minimal valid epan_dissect_t and a real-data tvb. The PoC bytes
 * are handed to the dissector verbatim (no length prefix, no re-encoding),
 * preserving the reference harness's byte-to-API mapping.
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean inited = FALSE;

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
real_init(void)
{
	char *configuration_init_error;

	ws_log_init("fuzzshark", NULL);

	/* privilege policy must be set up before configuration_init() */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		/* nothing more we can do */
		_exit(0);
	}

	epan_load_settings();

	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	inited = TRUE;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	tvbuff_t *tvb;
	frame_data fd;
	wtap_rec rec;
	static guint32 framenum = 0;
	dissector_handle_t handle;

	if (!inited)
		real_init();

	if (!inited)
		return 0;

	/*
	 * Resolve the urlencoded dissector handle via the media_type table.
	 * This is the same table that selects http-urlencoded; dispatching a
	 * media_type payload reaches dissect_form_urlencoded -> get_utf_8_string.
	 */
	handle = dissector_get_string_handle(
			find_dissector_table("media_type"),
			"application/x-www-form-urlencoded");
	if (handle == NULL) {
		/* Fall back to the direct dissector name. */
		handle = find_dissector("urlencoded");
	}
	if (handle == NULL)
		return 0;

	/* Build a minimal wtap_rec / frame_data for this run. */
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = 1; /* WTAP_ENCAP_ETHERNET, any valid */

	framenum++;
	frame_data_init(&fd, framenum, &rec, 0, 0);

	/* Build a tvb backed by the fuzz bytes verbatim. */
	tvb = tvb_new_real_data(data, (guint)size, (guint)size);

	epan_dissect_reset(fuzz_edt);

	frame_data_set_before_dissect(&fd, &fuzz_edt->session->prefs ? NULL : NULL, NULL, NULL);

	/* Prepare the pinfo/edt for a run. */
	fuzz_edt->pi.epan = fuzz_edt->session;
	fuzz_edt->pi.pool = fuzz_edt->pi.pool; /* set by epan_dissect_new */

	/*
	 * Use the full epan dissection entrypoint so pinfo/edt state is
	 * properly initialised by the library (not by us). We attach the tvb
	 * as the primary data source and invoke the urlencoded dissector via
	 * call_dissector_with_data from inside a proper run.
	 *
	 * The simplest correct path is epan_dissect_run with a frame whose
	 * encap maps to a dissector; but to steer directly at urlencoded we
	 * instead call the dissector within the established edt context.
	 */
	TRY {
		add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");
		fuzz_edt->pi.fd = &fd;
		fuzz_edt->pi.rec = &rec;
		fuzz_edt->pi.num = framenum;
		fuzz_edt->pi.layers = wmem_list_new(fuzz_edt->pi.pool);
		call_dissector_with_data(handle, tvb, &fuzz_edt->pi,
					 fuzz_edt->tree, NULL);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERROR {
	}
	ENDTRY;

	frame_data_destroy(&fd);

	return 0;
}