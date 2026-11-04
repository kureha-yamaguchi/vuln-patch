#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/epan_dissect.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/exceptions.h>

#include <wsutil/privileges.h>
#include <wsutil/wslog.h>
#include <wsutil/filesystem.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string()
 * reached through dissect_form_urlencoded().
 *
 * Root cause: get_utf_8_string() walks `length` bytes of `ptr`, but when the
 * dissector hands it a decoded/key/value buffer whose declared length does not
 * match the number of bytes actually present (e.g. the NUL-terminated key/value
 * from get_form_key_value() vs. the (next_offset - offset) length argument),
 * the UTF-8 continuation-byte reads walk past the allocation.
 *
 * The original crash drove this via WSP -> media-type dissector -> urlencoded.
 * Here we open a DIFFERENT, more direct route into the SAME region: we call the
 * "media_type" string dissector table directly with the fuzzed bytes as the
 * urlencoded body, through dissector_try_string() / dissector_try_string_new().
 * That reaches dissect_form_urlencoded -> get_form_key_value -> get_utf_8_string
 * without going through the WSP/UDP stack at all.
 */

#define EPAN_INIT_FAIL 2

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean inited = FALSE;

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
	static const struct report_message_routines dummy_routines = { 0 };
	(void)dummy_routines;

	char *configuration_init_error;
	char *err_msg = NULL;

	ws_log_init("fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error) {
		g_free(configuration_init_error);
	}

	init_process_policies();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		return EPAN_INIT_FAIL;
	}

	/* Set prefs we care about; ignore errors/missing. */
	(void)err_msg;
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!inited) {
		if (real_init() != 0)
			return 0;
		inited = TRUE;
	}

	if (size == 0)
		return 0;

	/* Set up a minimal packet dissection context. */
	wtap_rec rec;
	frame_data fdata;
	tvbuff_t *tvb;

	memset(&rec, 0, sizeof(rec));
	memset(&fdata, 0, sizeof(fdata));

	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;

	fdata.num = 1;
	fdata.pkt_len = (guint32)size;
	fdata.cap_len = (guint32)size;

	epan_dissect_reset(fuzz_edt);

	/* The body bytes handed to the urlencoded dissector are the fuzz input
	 * verbatim — same bytes-to-API mapping as the reference harness, so the
	 * recorded PoC remains a valid seed. */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	/* We need a packet_info set up. Use the edt's pi and prime a frame. */
	packet_info *pinfo = &fuzz_edt->pi;
	pinfo->fd = &fdata;
	pinfo->rec = &rec;
	pinfo->num = fdata.num;
	pinfo->pool = fuzz_edt->pi.pool;

	/* Find the media_type string dissector table and drive the urlencoded
	 * body directly into it via dissector_try_string() — a route into
	 * dissect_form_urlencoded that bypasses WSP/UDP entirely. */
	dissector_table_t media_table = find_dissector_table("media_type");

	TRY {
		add_new_data_source(pinfo, tvb, "Fuzz urlencoded body");

		if (media_table != NULL) {
			/* "application/x-www-form-urlencoded" is the key that maps
			 * to the urlencoded dissector. */
			dissector_try_string(media_table,
					     "application/x-www-form-urlencoded",
					     tvb, pinfo, fuzz_edt->tree, NULL);

			/* Also exercise the *_new variant with a non-NULL match
			 * string / data, a different add_proto_name flag path. */
			dissector_try_string_new(media_table,
						 "application/x-www-form-urlencoded",
						 tvb, pinfo, fuzz_edt->tree,
						 FALSE, NULL);
		}

		/* Fallback/alternate route: call the urlencoded dissector by name
		 * if it is registered as a simple dissector. This drives the same
		 * decode path once more through call_dissector_work. */
		{
			dissector_handle_t h = find_dissector("urlencoded");
			if (h != NULL) {
				call_dissector(h, tvb, pinfo, fuzz_edt->tree);
			}
		}
	}
	CATCH_ALL {
		/* swallow dissector exceptions (bounds errors etc.) */
	}
	ENDTRY;

	return 0;
}