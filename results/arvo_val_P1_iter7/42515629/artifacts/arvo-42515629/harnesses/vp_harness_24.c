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
#include <epan/frame_data.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static gboolean initialized = FALSE;

static dissector_handle_t wsp_handle;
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
	char *err_msg = NULL;
	e_prefs *prefs_p;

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

	/* Must initialise process policies before configuration_init,
	 * otherwise started_with_special_privs() asserts. */
	init_process_policies();

	ws_log_init("oss-fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init registers protocols
	 * that query the wtap encapsulation table. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Load preferences */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();

	wsp_handle = find_dissector("wsp");
	urlencoded_handle = find_dissector("urlencoded-form");

	return 1;
}

/* Run a single dissector over the raw bytes, exactly mirroring how the
 * reference harness feeds (data,size) straight to one dissector handle,
 * but driving it through the proper epan_dissect lifecycle so that the
 * edt/pinfo/tree are all consistent and freed correctly. */
static void
run_dissector(dissector_handle_t handle, const uint8_t *data, size_t size)
{
	epan_dissect_t *edt;
	tvbuff_t *tvb;
	frame_data fd;
	wtap_rec rec;

	if (handle == NULL)
		return;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET; /* unused by direct call */

	memset(&fd, 0, sizeof(fd));
	frame_data_init(&fd, 1, &rec, 0, 0);

	edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	/* Prepare pinfo through the proper path */
	epan_dissect_prime_with_dfilter(edt, NULL);

	/* Set up frame_data linkage used by epan_dissect_run_with_taps path.
	 * We instead do the direct dissection with call_dissector below,
	 * but we must initialise the edt's pinfo via the public helper. */

	/* Minimal pinfo setup: use add_new_data_source + call_dissector,
	 * which is the standard way subdissectors are invoked. */
	edt->pi.epan = fuzz_epan;
	edt->pi.fd = &fd;
	edt->pi.rec = &rec;
	edt->pi.num = 1;
	edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
	edt->pi.current_proto = "Frame";
	edt->pi.cinfo = NULL;
	edt->pi.layers = wmem_list_new(edt->pi.pool);
	edt->tvb = tvb;

	add_new_data_source(&edt->pi, tvb, "Fuzz");

	TRY_dissect:
	{
		volatile int exc = 0;
		/* call the dissector; it manages its own exceptions internally
		 * for normal bounds errors; ASAN over-reads are not caught. */
		(void)exc;
		call_dissector_only(handle, tvb, &edt->pi, edt->tree, NULL);
	}
	goto done;

done:
	epan_dissect_free(edt);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (!real_init()) {
			/* do not abort; just skip */
			return 0;
		}
		initialized = TRUE;
	}

	if (size == 0)
		return 0;

	/* Anchor: drive WSP from the raw bytes exactly like the reference
	 * harness feeds (data,size) to its single dissector. WSP dispatches
	 * via dissector_try_string into the media_type table, which routes
	 * the urlencoded dissector -> get_utf_8_string (the PoC path, H2
	 * explores the same helper family). */
	run_dissector(wsp_handle, data, size);

	/* Explore: also hand the same bytes straight to the urlencoded
	 * dissector, which decodes both key and value via get_utf_8_string
	 * on heap buffers of its own sizing (sibling path, different
	 * allocation than the WSP-routed one). */
	run_dissector(urlencoded_handle, data, size);

	return 0;
}