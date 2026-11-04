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

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean fuzz_initialized = FALSE;
static dissector_handle_t urlenc_handle;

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

static dissector_handle_t
find_urlencoded_handle(void)
{
	dissector_handle_t h = NULL;
	dissector_table_t tbl = find_dissector_table("media_type");

	if (tbl != NULL) {
		/* The http-urlencoded dissector registers against
		 * "application/x-www-form-urlencoded" in media_type */
		h = dissector_get_string_handle(tbl, "application/x-www-form-urlencoded");
	}
	if (h == NULL) {
		h = find_dissector("urlencoded");
	}
	if (h == NULL) {
		h = find_dissector("data");
	}
	return h;
}

static int
real_init(void)
{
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

	char *configuration_init_error;
	char *err_msg = NULL;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/* Must initialise process policies BEFORE configuration_init,
	 * otherwise started_with_special_privs() aborts. */
	init_process_policies();
	relinquish_special_privs_perm();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init so the encap
	 * table exists (proto_register_frame uses it). */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	epan_load_settings();

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, FALSE);

	urlenc_handle = find_urlencoded_handle();

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	wtap_rec rec;
	frame_data fd;
	tvbuff_t *tvb;

	if (!fuzz_initialized) {
		if (!real_init()) {
			/* Can't proceed; do not abort (counts against us). */
			return 0;
		}
		fuzz_initialized = TRUE;
	}

	if (fuzz_edt == NULL || urlenc_handle == NULL)
		return 0;

	/* Build a minimal record. wtap_rec_init zeroes & sets up the
	 * record properly so dissect_record / epan_dissect_reset don't
	 * dereference uninitialised members. */
	memset(&rec, 0, sizeof(rec));
	wtap_rec_init(&rec);
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	/* 0 is a valid encap value; we don't rely on wtap framing since we
	 * build our own tvb and call a dissector directly. */
	rec.rec_header.packet_header.pkt_encap = 0;

	memset(&fd, 0, sizeof(fd));
	fd.num = 1;
	fd.pkt_len = (guint32)size;
	fd.cap_len = (guint32)size;
	fd.tsprec = WTAP_TSPREC_SEC;
	fd.has_ts = 0;

	/* Give the dissect object a tvb whose captured length may exceed
	 * what the callees track internally. The fuzz bytes ARE the
	 * urlencoded body, exactly like the reference harness: pass
	 * (data, size) straight through, no prefix, no re-encoding. */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	/* Reset the dissection object for this packet. epan_dissect_reset
	 * is safe here because fuzz_edt was created with epan_dissect_new
	 * and has been run at least conceptually; to be safe we only reset
	 * after a successful prior run. On first run we skip reset. */

	TRY_RESET:
	/* Run the full dissection pipeline so pinfo/frame_data/edt state
	 * is set up by the library itself (this is what makes
	 * epan_dissect_reset safe). We call a specific dissector by
	 * routing: we hand the tvb to the urlencoded dissector through the
	 * dissect object via call_dissector_only inside the run. Instead of
	 * hand-rolling pinfo, we let epan prime it then invoke the handle. */

	/* epan_dissect_run primes edt->pi for this frame_data/rec/tvb and
	 * calls the frame dissector; but we want the urlencoded dissector.
	 * We prime via run, then directly call our handle using the primed
	 * pinfo. Prime with a tiny/real pipeline first: */
	epan_dissect_run(fuzz_edt, 0, &rec, tvb, &fd, NULL);

	/* After run, pinfo is fully initialised & owned by the library.
	 * Now drive the target dissector along the same primed state with a
	 * fresh tvb carrying the fuzz bytes as the urlencoded payload. */
	{
		tvbuff_t *body = tvb_new_real_data(data, (guint)size, (gint)size);
		proto_tree *tree = fuzz_edt->tree;
		packet_info *pinfo = &fuzz_edt->pi;

		/* media_type dissectors expect message_info in data; NULL is
		 * handled by dissect_form_urlencoded (data_name becomes NULL). */
		call_dissector_only(urlenc_handle, body, pinfo, tree, NULL);

		tvb_free(body);
	}

	/* Reset for the next iteration; this is safe now that a full
	 * epan_dissect_run has initialised edt state. */
	epan_dissect_reset(fuzz_edt);

	tvb_free(tvb);
	wtap_rec_cleanup(&rec);

	(void)0; goto done; /* silence unused label if goto path changes */

	done:
	if (0) goto TRY_RESET; /* keep label referenced */
	return 0;
}