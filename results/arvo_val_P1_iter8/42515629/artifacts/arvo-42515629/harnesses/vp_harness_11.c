#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>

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
#include <epan/exceptions.h>
#include <epan/packet.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

#include <stdint.h>
#include <stddef.h>

/*
 * Harness assigned H2: drive bytes into a dissector that calls
 * tvb_get_utf_8_string (ENC_UTF_8 string extraction path, the same
 * scanner get_utf_8_string as the PoC). We route through the generic
 * epan file-dissection lifecycle, dispatching the fuzz bytes directly to
 * the "media_type" string dissector table (same table that selects
 * http-urlencoded, the PoC's dissector), with the match_string carved
 * from the fuzz input so the fuzzer can steer which media subdissector
 * runs. The media-type value tvb is sized from the fuzz bytes end to end,
 * exercising the "declared length extends to tvb end" assumption.
 */

static epan_t         *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean        fuzz_ready = FALSE;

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

	e_prefs *prefs_p;

	/*
	 * Logging: route to stderr so wslog does not try to be fatal on
	 * things we do not care about.
	 */
	ws_log_init("oss-fuzzshark", NULL);

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/*
	 * Must not run as having special privileges; the stock fuzzshark
	 * relies on init_process_policies() + the configuration init to set
	 * up the privilege state before epan_init. Do that here, before
	 * anything queries it.
	 */
	init_process_policies();

	/*
	 * Initialise wiretap BEFORE epan_init: epan protocol registration
	 * (proto_register_frame) consults the wtap encapsulation table.
	 */
	wtap_init(FALSE);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		/* non-fatal for our purposes */
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	/* Load preferences (no config file). */
	prefs_p = epan_load_settings();
	(void) prefs_p;

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/*
 * Drive the fuzz bytes directly into the media_type string dissector
 * table (the same string table that selects http-urlencoded) with an
 * attacker-chosen match_string carved from the input. This exercises the
 * dissector_try_string -> call_dissector_work -> subdissector chain, the
 * same chain in the crash stack, and reaches the ENC_UTF_8 string
 * extraction helpers for media subtypes that decode text.
 */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static dissector_table_t media_table = NULL;

	if (!fuzz_ready) {
		if (!real_init()) {
			/* Could not init; nothing to do, but do not crash. */
			return 0;
		}
		media_table = find_dissector_table("media_type");
		fuzz_ready = TRUE;
	}

	if (media_table == NULL)
		return 0;

	if (size < 2)
		return 0;

	/*
	 * Carve a media-type match string from the front of the input.
	 * byte[0] = length of the match string (0..31), clamped to the
	 * available bytes; the fuzzer owns these bytes so it can steer to
	 * "application/x-www-form-urlencoded", "text/plain", etc.
	 * The remainder is the payload tvb body (sized to tvb end).
	 */
	size_t name_len = data[0] & 0x1f; /* up to 31 */
	if (name_len > size - 1)
		name_len = size - 1;

	char match_string[64];
	memcpy(match_string, data + 1, name_len);
	match_string[name_len] = '\0';

	const uint8_t *body = data + 1 + name_len;
	size_t body_len = size - 1 - name_len;

	/* Need something to dissect. */
	if (body_len == 0)
		return 0;

	/*
	 * Set up a minimal frame_data / wtap_rec and run the dissection
	 * through the proper library lifecycle so pinfo/epan state is
	 * valid. We do the per-packet work inside the epan TRY/CATCH so a
	 * dissector exception (e.g. BoundsError) does not abort the run.
	 */
	{
		static guint32 frame_num = 0;
		frame_data   fd;
		wtap_rec     rec;
		tvbuff_t    *tvb;

		frame_num++;

		memset(&rec, 0, sizeof(rec));
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.rec_header.packet_header.caplen = (guint32) body_len;
		rec.rec_header.packet_header.len    = (guint32) body_len;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

		memset(&fd, 0, sizeof(fd));
		frame_data_init(&fd, frame_num, &rec, /*offset*/0, /*cum_bytes*/0);

		/*
		 * Build a tvb that owns a copy of the body bytes so it stays
		 * valid for the whole dissection. epan/tvbuff handles the
		 * lifetime via the edt's memory scope once added as a data
		 * source; here we create a standalone real_data tvb.
		 */
		tvb = tvb_new_real_data(body, (guint) body_len, (gint) body_len);
		if (tvb == NULL) {
			return 0;
		}

		epan_dissect_reset(fuzz_edt);

		/*
		 * Set up pinfo minimally and dispatch into the media_type
		 * string table ourselves. We need a packet_info; use the
		 * one owned by fuzz_edt after a reset (it is valid and its
		 * pool is live).
		 */
		{
			packet_info *pinfo = &fuzz_edt->pi;

			/* Associate frame data and record so helpers that
			 * consult them do not deref NULL. */
			pinfo->fd   = &fd;
			pinfo->rec  = &rec;
			pinfo->num  = frame_num;
			pinfo->pool = fuzz_edt->pi.pool;
			pinfo->layers = wmem_list_new(pinfo->pool);
			pinfo->can_desegment = 0;
			pinfo->current_proto = "oss-fuzzshark";

			add_new_data_source(pinfo, tvb, "Fuzz Data");

			TRY {
				dissector_try_string(media_table, match_string,
						     tvb, pinfo, fuzz_edt->tree,
						     NULL);
			}
			CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
				/* swallow dissector-raised exceptions */
			}
			ENDTRY;
		}

		frame_data_destroy(&fd);
	}

	return 0;
}