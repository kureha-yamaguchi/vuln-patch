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
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/column-info.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>

#include <wiretap/wtap.h>

/* ---- one-time init ---- */

static epan_t *fuzz_epan;
static int     inited;
static dissector_handle_t urlencoded_handle;

static const nstime_t *
fuzz_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
fuzz_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		fuzz_get_frame_ts,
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
	dissector_table_t  media_table;

	/* The urlencoded dissector registers in the media_type table under
	 * "application/x-www-form-urlencoded" and its protocol filter name is
	 * "urlencoded". Try to locate the handle by scanning the media_type
	 * table, matching the reference harness's media_type/target approach. */
	media_table = find_dissector_table("media_type");
	if (media_table != NULL) {
		GSList *list = dissector_table_get_dissector_handles(media_table);
		while (list) {
			dissector_handle_t handle = (dissector_handle_t) list->data;
			const char *fname = proto_get_protocol_filter_name(
				dissector_handle_get_protocol_index(handle));
			if (fname && !strcmp(fname, "urlencoded")) {
				h = handle;
				break;
			}
			list = list->next;
		}
	}

	if (h == NULL)
		h = find_dissector("urlencoded");

	return h;
}

static void
do_init(void)
{
	char *configuration_init_error;
	static const struct report_message_routines fuzz_report_routines = {
		NULL, NULL, NULL, NULL, NULL,
		NULL, NULL, NULL, NULL, NULL
	};

	ws_log_init("fuzzshark", NULL);

	/* MUST run before configuration_init(), otherwise the privileges
	 * self-check fires a fatal assert. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	g_free(configuration_init_error);

	init_report_message("fuzzshark", &fuzz_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		/* nothing more to do; subsequent calls will just no-op */
		return;
	}

	epan_load_settings();

	/* Apply default prefs, disable fragmentation for stability. */
	{
		char *errmsg = NULL;
		prefs_set_pref("ip.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("ipv6.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("tcp.desegment_tcp_streams:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_apply_all();
	}

	fuzz_epan = fuzz_epan_new();

	urlencoded_handle = find_urlencoded_handle();
}

/* ---- per-input ---- */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	epan_dissect_t   *edt;
	wtap_rec          rec;
	frame_data        fd;
	tvbuff_t         *tvb;

	if (!inited) {
		do_init();
		inited = 1;
	}

	if (fuzz_epan == NULL || urlencoded_handle == NULL)
		return 0;

	if (size == 0)
		return 0;

	/* Build a wtap record describing a raw packet carrying the fuzz bytes
	 * verbatim. The whole (data,size) becomes the dissected payload, which
	 * is exactly how the reference media_type harness maps PoC bytes to the
	 * urlencoded dissector. */
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32) size;
	rec.rec_header.packet_header.len = (guint32) size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_NULL;

	memset(&fd, 0, sizeof(fd));
	fd.num = 1;
	fd.pkt_len = (guint32) size;
	fd.cap_len = (guint32) size;
	fd.file_off = 0;
	fd.subnum = 0;

	edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (edt == NULL)
		return 0;

	/* Create a tvb directly over the fuzz bytes and dispatch it into the
	 * urlencoded (media_type) dissector via the public call_dissector_with_data
	 * API. The epan_dissect_t provides the packet-scope pool/pinfo and the
	 * library's TRY/CATCH wraps the dissection, so only an ASAN over-read
	 * (the bug we hunt) escapes as a real crash. */
	tvb = tvb_new_real_data(data, (guint) size, (gint) size);

	/* Prime pinfo as dissect_record normally would for minimal state. */
	edt->pi.epan = fuzz_epan;
	edt->pi.fd = &fd;
	edt->pi.rec = &rec;
	edt->pi.num = fd.num;
	edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
	edt->pi.current_proto = "fuzz";
	edt->pi.layers = wmem_list_new(edt->pi.pool);

	add_new_data_source(&edt->pi, tvb, "Fuzz Data");

	/* match_string NULL -> urlencoded falls back to media_str/data==NULL,
	 * decoding key/value from the raw tvb bytes through get_utf_8_string. */
	edt->pi.match_string = NULL;

	call_dissector_with_data(urlencoded_handle, tvb, &edt->pi, edt->tree, NULL);

	epan_dissect_free(edt);

	return 0;
}