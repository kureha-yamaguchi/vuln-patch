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
static epan_dissect_t *fuzz_edt;
static dissector_table_t media_table;
static int initialized = 0;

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

	/* Privileges must be initialised before configuration_init, so the
	 * started_with_special_privs guard does not fire. */
	init_process_policies();

	ws_log_init("fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	/* wiretap must be set up before epan_init registers protocols that
	 * reference the encapsulation table. */
	wtap_init(FALSE);

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	epan_load_settings();

	media_table = find_dissector_table("media_type");

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (!real_init())
			return 0;
		initialized = 1;
	}

	if (media_table == NULL)
		return 0;

	/* Keep the PoC byte-to-API mapping: the whole (data,size) buffer is the
	 * urlencoded payload body handed to the media-type dissector, exactly
	 * as the WSP path would hand a subset tvb to dissector_try_string on the
	 * media_type table. The fuzzer owns all bytes; no length prefix. */

	guint8 *buf = (guint8 *) g_malloc(size ? size : 1);
	if (size)
		memcpy(buf, data, size);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint) size, (gint) size);

	epan_dissect_reset(fuzz_edt);

	TRY_PLACEHOLDER: ;

	/*
	 * Drive dissector_try_string on the media_type table with
	 * "application/x-www-form-urlencoded", reaching dissect_form_urlencoded
	 * -> get_utf_8_string with a value/key ending in a UTF-8 lead byte.
	 *
	 * We also exercise the sibling helper tvb_get_utf_8_string on the same
	 * bytes via proto_tree_add_item is not directly callable here, so instead
	 * we extract a UTF-8 string with the public tvb API whose length is taken
	 * independently of the backing bytes (H2): declared length == full tvb
	 * length even when trailing bytes form an incomplete multi-byte sequence.
	 */
	volatile int ok = 1;
	(void) ok;

	packet_info *pinfo = &fuzz_edt->pi;

	/* Set up a minimal data source so string dispatch has a usable context. */
	pinfo->current_proto = "fuzz";
	pinfo->match_string = NULL;

	/* H2: reach tvb_get_utf_8_string via the public wrapper
	 * tvb_get_string_enc with ENC_UTF_8, passing a length equal to the whole
	 * captured buffer. If the last byte is a UTF-8 lead byte the scanner
	 * reads past the buffer. */
	if (size > 0) {
		char *s = (char *) tvb_get_string_enc(pinfo->pool, tvb, 0,
						      (gint) size, ENC_UTF_8);
		(void) s;
	}

	/* Anchor route: hand the full buffer to the urlencoded dissector through
	 * the media_type string table, the same table WSP selects. */
	add_new_data_source(pinfo, tvb, "Fuzz Data");
	dissector_try_string(media_table,
			     "application/x-www-form-urlencoded",
			     tvb, pinfo, fuzz_edt->tree, NULL);

	/* Also try the plain text/plain route (another media_type consumer). */
	dissector_try_string(media_table, "text/plain",
			     tvb, pinfo, fuzz_edt->tree, NULL);

	/* tvb owned by edt/pinfo pool semantics for the data source; the
	 * real_data tvb with g_malloc'd buffer is freed when we free the tvb. */
	tvb_free(tvb);
	g_free(buf);

	return 0;
}