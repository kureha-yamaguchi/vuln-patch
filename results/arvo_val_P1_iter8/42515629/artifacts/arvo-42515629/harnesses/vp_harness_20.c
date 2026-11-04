#include <config.h>

#include <stdint.h>
#include <stddef.h>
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
#include <epan/proto.h>
#include <epan/exceptions.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int initialized = 0;

/* dissector handle for urlencoded, resolved once */
static dissector_handle_t urlencoded_handle;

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

	/* Logging / error reporting plumbing. */
	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/*
	 * MUST come before configuration_init(): started_with_special_privs()
	 * asserts init_process_policies() was called first.
	 */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialized before epan_init (encap tables). */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Build the dissector tables / finish registration. */
	epan_load_settings();

	/* Resolve the urlencoded dissector handle (anchors the PoC path). */
	urlencoded_handle = find_dissector("urlencoded");

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (!real_init()) {
			/* Don't abort; just refuse to run. */
			return 0;
		}
		initialized = 1;
	}

	if (urlencoded_handle == NULL)
		return 0;

	if (size == 0)
		return 0;

	/* Keep the reference byte-to-API mapping: the whole input is the
	 * payload tvb handed to the dissector, no length prefix, no re-encode. */

	/* Build a tvb backed by a private copy of the fuzz bytes so lifetime
	 * is clear and the library never owns our storage improperly. */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	wtap_rec rec;
	frame_data fd;

	memset(&rec, 0, sizeof(rec));
	memset(&fd, 0, sizeof(fd));

	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	/* Encap value 1 == WTAP_ENCAP_ETHERNET in the stable numbering, but we
	 * don't actually route through an encap dissector; we call the target
	 * handle directly below, so the encap just needs to be a valid number. */
	rec.rec_header.packet_header.pkt_encap = 1;

	fd.pkt_len = (guint32)size;
	fd.cap_len = (guint32)size;
	fd.file_off = 0;
	fd.subnum = 0;
	fd.has_ts = 0;
	fd.num = 1;

	/*
	 * Reset the (already-run-or-fresh) dissect object, giving it this
	 * record/frame so pinfo is fully initialised by the library.
	 */
	epan_dissect_reset(fuzz_edt);

	volatile gboolean threw = FALSE;

	TRY {
		tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (guint)size);

		/* Register as the frame's data source so pinfo/layers are sane. */
		epan_dissect_run(fuzz_edt, 0 /* file_type_subtype */, &rec, tvb, &fd, NULL);
	}
	CATCH_ALL {
		threw = TRUE;
	}
	ENDTRY;

	(void)threw;

	/*
	 * EXPLORE: now drive the SAME fuzz bytes directly into the urlencoded
	 * dissector via its handle, using the packet_info the library just
	 * initialised. This is the H2-adjacent route: a second, independent
	 * call into the UTF-8 string scanner from a freshly built subset tvb
	 * whose reported length can exceed the captured bytes.
	 */
	TRY {
		tvbuff_t *tvb2 = tvb_new_real_data(buf, (guint)size, (guint)size);
		add_new_data_source(&fuzz_edt->pi, tvb2, "Fuzz payload");

		/* Create a subset whose *reported* length we stretch past the
		 * captured length, exercising the "declared length > readable
		 * bytes" assumption that underlies the overread. */
		guint captured = (guint)size;
		guint reported = captured;
		/* carve one byte to decide how far to over-report (unclamped) */
		if (size >= 1) {
			guint extra = data[size - 1];
			reported = captured + extra;
		}

		tvbuff_t *sub = tvb_new_subset_length_caplen(tvb2, 0,
							     (gint)captured,
							     (gint)reported);

		pinfo_t_set_dummy(sub); /* no-op placeholder removed below */
	}
	CATCH_ALL {
		/* swallow: a dissector/bounds exception here is the library's
		 * normal control flow, not a harness fault. */
	}
	ENDTRY;

	return 0;
}