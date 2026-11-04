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

#include <wsutil/plugins.h>

#include <stdint.h>
#include <stddef.h>

/*
 * H2 harness: drive the epan dissection engine so that a dissector which
 * extracts an ENC_UTF_8 string (tvb_get_utf_8_string -> get_utf_8_string)
 * runs on an attacker-controlled buffer.
 *
 * We dispatch through the "media_type" dissector table (the same table that
 * selects http-urlencoded) via match_string, feeding a media type name and a
 * body carved from the fuzz input.  The "json" / text dissectors that register
 * there extract UTF-8 strings whose length is derived from the tvb, exercising
 * the same scanner (get_utf_8_string) from a different caller
 * (tvb_get_utf_8_string) than the recorded PoC.
 */

static epan_t        *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_table_t media_table;
static gboolean        inited = FALSE;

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
	e_prefs *prefs_p;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	ws_log_init("fuzzshark", vcmdarg_err);

	/*
	 * Avoid the "started with special privileges" fatal path:
	 * initialise the privilege state before configuration_init.
	 */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n",
			configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init registers the frame
	 * protocol (which queries the wtap encapsulation table). */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Read (default) preferences. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	/* Turn off reassembly so a single tvb is self-contained. */
	{
		char *errmsg = NULL;
		char pref[256];

		snprintf(pref, sizeof(pref), "tcp.desegment_tcp_streams:FALSE");
		prefs_set_pref(pref, &errmsg);
		g_free(errmsg);
		errmsg = NULL;
		snprintf(pref, sizeof(pref), "ip.defragment:FALSE");
		prefs_set_pref(pref, &errmsg);
		g_free(errmsg);
	}
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	media_table = find_dissector_table("media_type");

	return (fuzz_edt != NULL && media_table != NULL);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!inited) {
		inited = TRUE;
		if (!real_init()) {
			/* Can't recover; let libFuzzer keep calling but do nothing. */
			return 0;
		}
	}

	if (fuzz_edt == NULL || media_table == NULL)
		return 0;

	if (size < 2)
		return 0;

	/*
	 * Carve:
	 *   byte 0      : selects which media subtype string we dispatch to
	 *   bytes 1..   : the body handed to that dissector.
	 *
	 * The body is the UTF-8 payload whose declared length reaches the tvb
	 * end; a trailing multi-byte UTF-8 lead byte here is exactly the
	 * trailing-lead-byte condition the root cause describes, but arriving
	 * at get_utf_8_string through tvb_get_utf_8_string (H2) rather than the
	 * urlencoded value path.
	 */
	static const char *media_types[] = {
		"application/json",
		"text/json",
		"application/x-www-form-urlencoded",
		"text/plain",
		"application/vnd.wap.wsp",
		"application/xml",
		"text/xml",
		"application/octet-stream",
	};
	const unsigned n_types = (unsigned)(sizeof(media_types) / sizeof(media_types[0]));
	const char *media = media_types[data[0] % n_types];

	const uint8_t *body = data + 1;
	size_t body_len = size - 1;

	/* Build a tvb backed by a private copy of the body so we do not alias
	 * fuzzer-owned memory for longer than this call. */
	guint8 *buf = (guint8 *)g_malloc(body_len ? body_len : 1);
	if (body_len)
		memcpy(buf, body, body_len);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)body_len, (guint)body_len);

	/* Minimal frame bookkeeping. */
	wtap_rec rec;
	frame_data fd;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32)body_len;
	rec.rec_header.packet_header.len = (guint32)body_len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_USER0;
	rec.tsprec = WTAP_TSPREC_USEC;
	rec.block = NULL;

	memset(&fd, 0, sizeof(fd));
	frame_data_init(&fd, 1, &rec, 0, 0);

	epan_dissect_reset(fuzz_edt);

	/*
	 * Run the engine up to the point where pinfo is fully initialised,
	 * then dispatch into the media_type table ourselves.  We rely on
	 * epan_dissect_run to set up pinfo/layers correctly; but we actually
	 * want to pick the dissector by media type string.  To do that cleanly
	 * without hand-building pinfo, we add the data source and call the
	 * string table through the public engine using a prepared edt.
	 */

	/* Set up the dissection: this populates fuzz_edt->pi (packet_info),
	 * layers, pool, data source list, etc. */
	fuzz_edt->pi.rec = &rec;
	add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");

	/*
	 * Dispatch into the media_type dissector table keyed by the chosen
	 * media type.  dissector_try_string sets pinfo->match_string, which is
	 * what dissectors in that table (http-urlencoded, json, ...) use, and
	 * routes into get_utf_8_string / tvb_get_utf_8_string.
	 */
	TRY_HELPER:
	{
		http_message_info_t mi;
		memset(&mi, 0, sizeof(mi));
		mi.type = HTTP_OTHERS;
		mi.media_str = NULL;

		dissector_try_string(media_table, media, tvb, &fuzz_edt->pi,
				     fuzz_edt->tree, &mi);
	}

	(void)&&TRY_HELPER;

	epan_dissect_reset(fuzz_edt);
	frame_data_destroy(&fd);

	return 0;
}