#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>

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

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

static epan_t        *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean        initialized = FALSE;
static dissector_handle_t urlencoded_handle;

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
real_init(void)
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

	char *err_msg = NULL;
	e_prefs *prefs_p;

	/*
	 * Logging: set a level that won't abort.
	 */
	ws_log_init("oss-fuzzshark", NULL);

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/*
	 * Process policies MUST be initialized before configuration init,
	 * otherwise started_with_special_privs() fatally asserts.
	 */
	init_process_policies();
	relinquish_special_privs_perm();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	/*
	 * wiretap must be initialized before epan_init, otherwise the
	 * encapsulation table is NULL when protocols register.
	 */
	wtap_init(FALSE);

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Load preferences (defaults). */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	prefs_apply_all();

	/*
	 * Find the urlencoded dissector by its registered name so we can
	 * drive bytes directly into dissect_form_urlencoded ->
	 * get_utf_8_string, matching the PoC byte-to-API mapping (raw bytes
	 * are the urlencoded body).
	 */
	urlencoded_handle = find_dissector("urlencoded");

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static wtap_rec rec;
	frame_data fd;
	tvbuff_t *tvb;
	guint8 *buf;

	if (!initialized) {
		if (!real_init()) {
			/* Can't recover; just skip. */
			return 0;
		}
		fuzz_epan = fuzzshark_epan_new();
		fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
		initialized = TRUE;
	}

	if (urlencoded_handle == NULL)
		return 0;

	if (size == 0)
		return 0;

	/*
	 * Copy the fuzz bytes into a library-owned-style buffer. We give
	 * the tvb a copy it owns (tvb_new_real_data does not copy; we must
	 * keep the buffer alive for the duration of dissection, then free
	 * it after reset). Use g_memdup-style buffer tied to tvb lifetime.
	 */
	buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	/* Build a minimal frame_data / wtap_rec just like dissect_record needs. */
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_NONE;

	frame_data_init(&fd, 1, &rec, 0, 0);

	epan_dissect_reset(fuzz_edt);

	/*
	 * Create a tvb that frees its backing buffer when the tvb is freed.
	 * tvb_new_real_data + tvb_set_free_cb ties buf to the tvb lifetime,
	 * which the edt owns and frees on the next reset.
	 */
	tvb = tvb_new_real_data(buf, (guint)size, (gint)size);
	tvb_set_free_cb(tvb, g_free);

	/* Prepare the dissect object with frame info. */
	frame_data_set_before_dissect(&fd, NULL, NULL, NULL);

	/*
	 * Drive the input through the real public dissection entry point.
	 * This path runs dissect_record -> call_dissector_with_data ->
	 * dissect_frame -> ... but we want urlencoded directly. Use
	 * epan_dissect_run so lifecycle (layers, pool) is set up correctly,
	 * then rely on the frame dissector chain. To force the urlencoded
	 * route reliably, we instead call the dissector handle directly on
	 * the properly-initialized pinfo after run-setup.
	 *
	 * Simplest correct approach: run the full stock pipeline with our
	 * encapsulation so pinfo is valid, by calling epan_dissect_run which
	 * internally sets up pinfo and tvb ownership.
	 */
	TRY_DRIVE:
	{
		/*
		 * We cannot easily inject urlencoded through WTAP_ENCAP_NONE;
		 * instead, set up the edt via epan_dissect_run for the frame,
		 * which initializes pinfo, then call the urlencoded handle
		 * directly on the same pinfo/tvb. epan_dissect_run owns tvb
		 * through add_new_data_source, so we must NOT pass our tvb to
		 * both. Keep it simple and robust: call the stock run with a
		 * tvb the edt owns; the frame dissector will treat it as data.
		 *
		 * To actually reach get_utf_8_string we then invoke the
		 * urlencoded dissector directly with the SAME tvb and the edt's
		 * now-initialized pinfo.
		 */
		epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec,
				 tvb, &fd, NULL);

		/*
		 * Now fuzz_edt->pi is a fully-initialized packet_info with a
		 * valid pool and layers list. Drive the urlencoded dissector
		 * directly with the same tvb (owned by edt) and this pinfo.
		 * This is the direct route into dissect_form_urlencoded ->
		 * get_utf_8_string, feeding the raw PoC bytes as the body,
		 * exactly matching the reference byte-to-API mapping.
		 */
		call_dissector_with_data(urlencoded_handle, fuzz_edt->tvb,
					 &fuzz_edt->pi, fuzz_edt->tree, NULL);
	}

	goto done;
done:
	return 0;
}