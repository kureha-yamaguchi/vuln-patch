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
#include <epan/proto.h>

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int fuzz_encap;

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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/* MUST come before configuration_init so the privilege assert
	 * does not fire (init_process_policies drops privs state). */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan registers protocols that
	 * query the encapsulation table. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	/* preferences */
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	/* Pick an encap that gets us through the frame -> ... chain.
	 * ETHERNET is generic and reachable; but we specifically want
	 * to reach dissectors that call tvb_get_utf_8_string, so we
	 * route via the media_type table below instead of relying on
	 * the encap chain. Use a benign encap for epan_dissect_run. */
	fuzz_encap = wtap_name_to_encap("ether");
	if (fuzz_encap == -1)
		fuzz_encap = 1; /* WTAP_ENCAP_ETHERNET fallback */

	return 1;
}

static int
do_init(void)
{
	static int inited = -1;
	if (inited == -1)
		inited = real_init();
	return inited;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!do_init())
		return 0;

	/* Build a tvb from the raw fuzz bytes. The PoC byte-to-API
	 * mapping of the reference harness is: raw bytes become the
	 * dissected payload, no length prefix, no re-encoding. */
	tvbuff_t *tvb = tvb_new_real_data((const guint8 *)data, (guint)size, (gint)size);

	/* ---- H2 route: drive the bytes through a media_type dissector
	 * that calls tvb_get_utf_8_string on packet-controlled lengths.
	 * We dispatch to the "media_type" string table with the json
	 * media string, and also try the urlencoded media string, so a
	 * value ending in a truncated UTF-8 lead byte reaches the
	 * get_utf_8_string over-read via tvb_get_utf_8_string. ----
	 *
	 * We MUST use the proper epan lifecycle so the edt/pinfo are
	 * consistent. epan_dissect_run sets up pinfo, layers, the data
	 * source list and owns the tvb; we must not free what it owns. */

	frame_data fd;
	wtap_rec rec;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = fuzz_encap;

	memset(&fd, 0, sizeof(fd));
	fd.pfd = NULL;
	fd.num = 1;
	fd.pkt_len = (guint32)size;
	fd.cap_len = (guint32)size;
	fd.cum_bytes = 0;
	fd.file_off = 0;
	fd.subnum = 0;
	fd.has_ts = 1;
	fd.abs_ts.secs = 0;
	fd.abs_ts.nsecs = 0;

	/* epan_dissect_run owns the tvb once handed in. It also resets
	 * the edt internally on entry, so reusing fuzz_edt is safe. */
	epan_dissect_run(fuzz_edt, fuzz_encap, &rec, tvb, &fd, NULL);

	/* Explore: directly route the same bytes into the media_type
	 * string dissector table with several media strings, using the
	 * pinfo that epan_dissect_run just set up, through the public
	 * dissector_try_string API. This reaches dissectors that call
	 * tvb_get_utf_8_string / get_utf_8_string on a tvb whose
	 * declared field length can end on a UTF-8 lead byte. */
	{
		dissector_table_t media_table = find_dissector_table("media_type");
		if (media_table != NULL) {
			tvbuff_t *tvb2 =
			    tvb_new_real_data((const guint8 *)data, (guint)size, (gint)size);
			/* Register tvb2 as a data source so tvb APIs behave. */
			add_new_data_source(&fuzz_edt->pi, tvb2, "Fuzz media");

			/* json path */
			dissector_try_string(media_table, "application/json",
			    tvb2, &fuzz_edt->pi, fuzz_edt->tree, NULL);
			/* urlencoded path (same family as the PoC) */
			dissector_try_string(media_table,
			    "application/x-www-form-urlencoded",
			    tvb2, &fuzz_edt->pi, fuzz_edt->tree, NULL);
			/* Let the fuzzer-carved first byte select other
			 * media strings reachable via the same table. */
			if (size > 0) {
				const char *extra[] = {
					"text/plain",
					"application/xml",
					"text/xml",
					"application/octet-stream",
				};
				dissector_try_string(media_table,
				    extra[data[0] % 4],
				    tvb2, &fuzz_edt->pi, fuzz_edt->tree, NULL);
			}
			/* tvb2 is now owned via the data source list of the
			 * edt's pool; do not free it. */
		}
	}

	return 0;
}