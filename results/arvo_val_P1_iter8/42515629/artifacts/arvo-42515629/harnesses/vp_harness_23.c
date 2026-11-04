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
#include <epan/frame_data.h>

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean initialized = FALSE;

/* media_type dissector table; we dispatch via a string key that selects
 * the http-urlencoded dissector (same table that WSP's media-type dispatch
 * uses in the original crash). This reaches dissect_form_urlencoded ->
 * get_utf_8_string, the H2 sibling scanner. */
static dissector_table_t media_table;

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

	/* Logging / error routines. */
	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("oss-fuzzshark", vcmdarg_err);

	/* Privileges must be initialised before configuration_init to satisfy
	 * the started_with_special_privs() guard. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
		return -1;
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wtap must be initialised before epan_init registers protocols that
	 * query the wiretap encapsulation table. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return -1;
	}

	/* Turn off reassembly-ish prefs the stock harness disables. We avoid
	 * prefs_set_pref string manipulation issues by only applying defaults. */
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	media_table = find_dissector_table("media_type");

	return 0;
}

/* Carve a media-type string key and a payload body from the fuzz bytes.
 * The reference PoC maps (data,size) directly into a tvb handed to the
 * dissector; we preserve that for the payload so the seed still exercises
 * dissect_form_urlencoded -> get_utf_8_string. We additionally let the
 * fuzzer pick the media-type key so later mutations can route to other
 * media_type dissectors (text/plain, json, etc.) that also hit UTF-8
 * string extraction. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const struct wtap_rec_dummy { int x; } dummy_unused _U_ = {0};
	frame_data fd;
	wtap_rec rec;
	tvbuff_t *tvb;
	const char *media_key;
	const uint8_t *payload;
	size_t payload_len;

	if (!initialized) {
		if (real_init() != 0) {
			/* Can't initialise; nothing to do. */
			return 0;
		}
		initialized = TRUE;
	}

	if (fuzz_edt == NULL || media_table == NULL)
		return 0;

	/* Default: route the whole input to the urlencoded media type, matching
	 * the original crash path. First byte optionally selects an alternate
	 * media-type key so mutations can explore sibling string-dispatch routes
	 * into get_utf_8_string, but we do NOT consume it from the payload for
	 * the default case so the recorded PoC stays byte-identical on the body. */
	media_key = "application/x-www-form-urlencoded";
	payload = data;
	payload_len = size;

	if (size >= 1) {
		switch (data[0] & 0x07) {
		case 1:
			media_key = "text/plain";
			payload = data + 1;
			payload_len = size - 1;
			break;
		case 2:
			media_key = "application/json";
			payload = data + 1;
			payload_len = size - 1;
			break;
		case 3:
			media_key = "text/xml";
			payload = data + 1;
			payload_len = size - 1;
			break;
		default:
			/* Keep the full input as urlencoded body (PoC-preserving). */
			media_key = "application/x-www-form-urlencoded";
			payload = data;
			payload_len = size;
			break;
		}
	}

	/* Set up a minimal packet record / frame_data so epan_dissect_run has a
	 * valid lifecycle (this is the stock fuzzshark approach). */
	memset(&rec, 0, sizeof(rec));
	wtap_rec_init(&rec);
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32)payload_len;
	rec.rec_header.packet_header.len = (guint32)payload_len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_NULL;
	rec.block = NULL;

	frame_data_init(&fd, 1, &rec, 0, 0);
	fd.has_ts = FALSE;

	/* Build the tvb from the fuzz bytes directly (same mapping as the
	 * reference harness: raw bytes, no re-encoding). */
	tvb = tvb_new_real_data(payload, (guint)payload_len, (gint)payload_len);

	/* Run through the full dissect lifecycle so edt state stays valid. We
	 * do the dispatch to the media table inside the primed epan scope by
	 * using call_dissector via the string table. To keep epan's lifecycle
	 * consistent we route through epan_dissect_run with a prepared edt and
	 * then additionally exercise the string-table path directly. */
	epan_dissect_reset(fuzz_edt);

	/* Prepare pinfo via a run; but since we want to drive the media table
	 * directly we invoke the string dispatch against the edt's pinfo/tree.
	 * epan_dissect_run initialises pinfo/layers/pool for us. */
	epan_dissect_run(fuzz_edt, 0, &rec, tvb, &fd, NULL);

	/* Now the edt has a valid pinfo/tree. Explore the H2 route: dispatch the
	 * same payload through the media_type string table, which selects the
	 * urlencoded / text dissectors that call get_utf_8_string / tvb_get_utf_8_string. */
	{
		tvbuff_t *sub = tvb_new_real_data(payload, (guint)payload_len, (gint)payload_len);
		dissector_try_string(media_table, media_key, sub,
				     &fuzz_edt->pi, fuzz_edt->tree, NULL);
		tvb_free(sub);
	}

	tvb_free(tvb);
	frame_data_destroy(&fd);
	wtap_rec_cleanup(&rec);

	return 0;
}