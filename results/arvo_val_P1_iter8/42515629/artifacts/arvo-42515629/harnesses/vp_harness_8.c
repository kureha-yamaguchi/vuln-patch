#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/column.h>
#include <epan/column-info.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/frame_data.h>
#include <epan/dissectors/packet-media-type.h>

#include <wsutil/privileges.h>
#include <wsutil/wslog.h>
#include <wsutil/report_message.h>
#include <ui/failure_message.h>
#include <wsutil/filesystem.h>

#include <wiretap/wtap.h>

/*
 * H2 harness: tvb_get_utf_8_string / get_utf_8_string over-read.
 *
 * Root cause: get_utf_8_string() scans up to `length` bytes starting at ptr,
 * trusting that the full length is backed by readable bytes. When a multi-byte
 * UTF-8 lead byte (0xc2..0xf4) sits at or near the end of the backing buffer,
 * the scanner reads continuation bytes past the end.
 *
 * tvb_get_utf_8_string is reached when a dissector does
 * proto_tree_add_item(..., ENC_UTF_8) over a field whose declared length runs
 * to the end of the tvb. We drive the media_type dissector table so the fuzz
 * payload is handed to media-type subdissectors (e.g. the urlencoded one that
 * originally crashed, as well as others that extract UTF-8 strings), with the
 * match_string field set to a fuzz-chosen media type.
 *
 * We follow the stock fuzzshark init/teardown contract exactly:
 *   wtap_init() -> configuration init -> epan_init() -> proto/prefs
 * and we use the real epan_dissect lifecycle (epan_dissect_new per run).
 */

static epan_t *fuzz_epan;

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

static int g_initialized = 0;
static dissector_handle_t g_media_handle = NULL;
static dissector_handle_t g_urlencoded_handle = NULL;

static void
fuzz_pref_set(const char *name, const char *value)
{
	char pref[512];
	char *errmsg = NULL;

	/* prefs_set_pref edits the string in place / parses "name:value";
	 * give it a writable buffer. */
	snprintf(pref, sizeof(pref), "%s:%s", name, value);
	(void) prefs_set_pref(pref, &errmsg);
	g_free(errmsg);
}

static int
do_init(void)
{
	char *configuration_init_error;

	static const struct report_message_routines fuzz_report_routines = {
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

	/* wiretap must be initialised before epan registers protocols that
	 * query the wtap encap table (proto_register_frame). */
	wtap_init(FALSE);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	g_free(configuration_init_error);

	init_report_message("fuzzshark", &fuzz_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	(void) epan_load_settings();

	/* Disable reassembly/defragmentation to keep per-input work bounded. */
	fuzz_pref_set("tcp.desegment_tcp_streams", "FALSE");
	fuzz_pref_set("ip.defragment", "FALSE");
	fuzz_pref_set("ipv6.defragment", "FALSE");
	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();

	/* The media_type table is what selects http-urlencoded and the other
	 * text/UTF-8 subdissectors; dispatching to it with a fuzz-chosen type
	 * reaches get_utf_8_string / tvb_get_utf_8_string directly. */
	g_media_handle = find_dissector("media");
	g_urlencoded_handle = find_dissector("urlencoded");

	return 1;
}

/* Build a frame_data / wtap_rec on the stack and let the library run its
 * normal dissect path; this matches the epan lifecycle contract. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized) {
		if (!do_init())
			return 0;
		g_initialized = 1;
	}

	if (size < 2)
		return 0;

	/*
	 * Carve a media-type string from the first byte's selection and give
	 * the rest to the payload. We use a small fixed set so matches actually
	 * occur in the media_type table, but let the fuzzer choose which one.
	 */
	static const char *const media_types[] = {
		"application/x-www-form-urlencoded",
		"text/plain",
		"text/html",
		"application/json",
		"text/xml",
	};
	const unsigned n_types = (unsigned)(sizeof(media_types) / sizeof(media_types[0]));
	const char *media_str = media_types[data[0] % n_types];

	/* Payload is the remainder; this is what becomes the UTF-8 field body.
	 * No re-encoding: pass the fuzz bytes straight through, which keeps the
	 * recorded PoC a valid seed for the urlencoded value/key branch. */
	const uint8_t *payload = data + 1;
	gint payload_len = (gint)(size - 1);

	epan_dissect_t *edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (edt == NULL)
		return 0;

	frame_data fd;
	wtap_rec rec;

	memset(&fd, 0, sizeof(fd));
	memset(&rec, 0, sizeof(rec));

	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32)payload_len;
	rec.rec_header.packet_header.len = (guint32)payload_len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_NONE;
	rec.block = NULL;

	frame_data_init(&fd, 1, &rec, 0, 0);
	fd.has_ts = FALSE;

	/* Create a real-data tvb over the payload. The library owns it via the
	 * data source list once added inside dissect_record. */
	tvbuff_t *tvb = tvb_new_real_data(payload, (guint)payload_len, (gint)payload_len);
	if (tvb == NULL) {
		frame_data_destroy(&fd);
		epan_dissect_free(edt);
		return 0;
	}

	/*
	 * Instead of running the full frame dissector, dispatch straight into
	 * the media_type table with a fuzz-chosen media type. This is the most
	 * direct route to tvb_get_utf_8_string / get_utf_8_string for H2:
	 * the subdissector receives a tvb whose declared length runs to the end
	 * and extracts UTF-8 strings from it.
	 *
	 * We must set up edt->pi minimally; epan_dissect provides pi.pool etc.
	 * Use the library helper that initialises the dissection state then
	 * calls the chosen handle.
	 */
	edt->pi.epan = fuzz_epan;
	edt->pi.rec = &rec;
	edt->pi.fd = &fd;
	edt->pi.num = 1;
	edt->pi.current_proto = "fuzz";
	edt->pi.cinfo = NULL;
	edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
	edt->pi.pool = edt->pi.pool; /* set by epan_dissect_new */
	edt->pi.layers = wmem_list_new(edt->pi.pool);
	edt->pi.match_string = media_str;
	edt->tvb = tvb;

	add_new_data_source(&edt->pi, tvb, "Fuzz Payload");

	dissector_table_t media_table = find_dissector_table("media_type");

	if (media_table != NULL) {
		http_message_info_t message_info;
		memset(&message_info, 0, sizeof(message_info));
		message_info.type = SIP_DATA; /* harmless default */
		message_info.media_str = media_str;
		message_info.data = NULL;

		/* dissector_try_string drives call_dissector_work ->
		 * call_dissector_through_handle -> dissect_form_urlencoded /
		 * other media subdissectors, which call get_utf_8_string /
		 * tvb_get_utf_8_string over the fuzz payload. */
		dissector_try_string(media_table, media_str, tvb,
				     &edt->pi, edt->tree, &message_info);
	}

	/* Explore an alternate route: hand the same payload directly to the
	 * urlencoded dissector handle (no media_str match), exercising the
	 * message_info->media_str branch in dissect_form_urlencoded. */
	if (g_urlencoded_handle != NULL) {
		http_message_info_t message_info2;
		memset(&message_info2, 0, sizeof(message_info2));
		message_info2.type = SIP_DATA;
		message_info2.media_str = media_str;
		message_info2.data = NULL;

		const char *saved = edt->pi.match_string;
		edt->pi.match_string = NULL;
		call_dissector_only(g_urlencoded_handle, tvb, &edt->pi,
				    edt->tree, &message_info2);
		edt->pi.match_string = saved;
	}

	/* Explore: hand it to the generic media handle too. */
	if (g_media_handle != NULL) {
		http_message_info_t message_info3;
		memset(&message_info3, 0, sizeof(message_info3));
		message_info3.type = SIP_DATA;
		message_info3.media_str = media_str;
		message_info3.data = NULL;

		call_dissector_only(g_media_handle, tvb, &edt->pi,
				    edt->tree, &message_info3);
	}

	frame_data_destroy(&fd);
	epan_dissect_free(edt);

	return 0;
}