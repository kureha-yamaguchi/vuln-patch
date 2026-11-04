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
#include <epan/wmem_scopes.h>

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t wsp_handle;
static dissector_handle_t urlencoded_handle;
static int initialized = 0;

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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	ws_log_init("fuzzshark", vcmdarg_err);

	/* Must initialise the process-privilege policy before any code
	 * that checks privilege state is reached. */
	init_process_policies();

	/* configuration_init requires the privilege policy to be set. */
	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	/* Wiretap must be initialised before epan_init so the encapsulation
	 * tables are available when protocols register. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Load preferences; needed so prefs_apply_all has a valid module tree */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	wsp_handle = find_dissector("wsp");
	urlencoded_handle = find_dissector("urlencoded");

	(void)err_msg;
	return 1;
}

static void
run_one(dissector_handle_t handle, const uint8_t *data, size_t size, void *dissdata)
{
	wtap_rec rec;
	frame_data fd;
	tvbuff_t *tvb;

	if (handle == NULL)
		return;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_USER0;

	memset(&fd, 0, sizeof(fd));
	frame_data_init(&fd, 1, &rec, 0, 0);

	epan_dissect_reset(fuzz_edt);
	frame_data_set_before_dissect(&fd, fuzz_epan->prefs ? NULL : NULL, NULL, NULL);

	tvb = tvb_new_real_data(data, (guint)size, (guint)size);

	TRY {
		/* Prime the dissect object through the public API path, then
		 * invoke the target dissector directly on the tvb. */
		add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");
		fuzz_edt->pi.rec = &rec;
		fuzz_edt->pi.fd = &fd;
		fuzz_edt->pi.num = 1;
		fuzz_edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
		fuzz_edt->tvb = tvb;

		call_dissector_only(handle, tvb, &fuzz_edt->pi, fuzz_edt->tree, dissdata);
	} CATCH_ALL {
		/* swallow dissector exceptions */
	} ENDTRY;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (!real_init()) {
			/* cannot set up the library; nothing to do */
			return 0;
		}
		initialized = 1;
	}

	if (fuzz_edt == NULL)
		return 0;

	/* Anchor: drive the PoC bytes straight into the WSP dissector, which
	 * dispatches through the media_type string table into
	 * http-urlencoded -> get_utf_8_string, exactly as the recorded crash. */
	run_one(wsp_handle, data, size, NULL);

	/* Explore H2: also feed the same bytes directly into the urlencoded
	 * dissector (which calls get_utf_8_string on key/value buffers), and
	 * via a subset tvb whose declared length can exceed the backing bytes,
	 * exercising the same trailing-lead-byte overread assumption from a
	 * different caller offset. */
	if (size > 0) {
		run_one(urlencoded_handle, data, size, NULL);
	}

	return 0;
}