#include <config.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/epan_dissect.h>
#include <epan/prefs.h>
#include <epan/column-info.h>
#include <epan/timestamp.h>
#include <epan/wmem_scopes.h>
#include <epan/exceptions.h>

#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>
#include <ui/failure_message.h>

#include <wiretap/wtap.h>

static gboolean g_initialized = FALSE;
static epan_t *g_epan;

static const nstime_t *
get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
make_epan(void)
{
	static const struct packet_provider_funcs funcs = {
		get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static void
do_init(void)
{
	char *err_msg = NULL;

	static const struct report_message_routines report_routines = {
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

	init_process_policies();

	if (!init_progfile_dir(NULL)) {
		/* best effort */
	}

	init_report_message("fuzzshark", &report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		exit(2);
	}

	(void)err_msg;

	epan_load_settings();

	prefs_apply_all();

	g_epan = make_epan();

	g_initialized = TRUE;
}

/*
 * Drive the fuzzed bytes directly into the urlencoded dissector via the
 * "media_type" dissector table (the entry point that reaches
 * dissect_form_urlencoded -> get_utf_8_string). This opens a path that
 * exercises the same root cause (get_utf_8_string reading past the buffer
 * that get_form_key_value allocated) along a direct string-table route.
 */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized)
		do_init();

	if (size == 0)
		return 0;

	/* Copy input into an allocated buffer managed by a tvb. */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	wtap_rec rec;
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.presence_flags = 0;

	frame_data fdata;
	memset(&fdata, 0, sizeof(fdata));
	fdata.num = 1;
	fdata.pkt_len = (guint32)size;
	fdata.cap_len = (guint32)size;
	fdata.file_off = 0;
	fdata.subnum = 0;
	fdata.has_ts = 0;

	epan_dissect_t *edt = epan_dissect_new(g_epan, TRUE, TRUE);

	dissector_table_t media_table = find_dissector_table("media_type");

	/* Build a tvb wrapping our buffer and dissect via the media_type table,
	 * matching "application/x-www-form-urlencoded" to reach the urlencoded
	 * dissector and thus get_utf_8_string. */
	volatile gboolean tvb_ok = TRUE;

	TRY {
		tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (guint)size);

		/* Fake minimal pinfo state via epan_dissect's packet_info. */
		packet_info *pinfo = &edt->pi;
		pinfo->pool = edt->pi.pool ? edt->pi.pool : wmem_packet_scope();
		pinfo->fd = &fdata;
		pinfo->rec = &rec;
		pinfo->num = 1;
		pinfo->layers = wmem_list_new(pinfo->pool);
		pinfo->current_proto = "fuzz";

		add_new_data_source(pinfo, tvb, "Fuzz Data");

		if (media_table != NULL) {
			/* Route 1: form-urlencoded via string dissector table. */
			dissector_try_string(media_table,
			    "application/x-www-form-urlencoded",
			    tvb, pinfo, edt->tree, NULL);

			/* Route 2: try via the handle lookup path too. */
			dissector_handle_t h = find_dissector("urlencoded");
			if (h != NULL) {
				call_dissector_only(h, tvb, pinfo, edt->tree, NULL);
			}
		}
	}
	CATCH_ALL {
		tvb_ok = FALSE;
	}
	ENDTRY;

	(void)tvb_ok;

	epan_dissect_free(edt);
	g_free(buf);

	return 0;
}