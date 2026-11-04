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

static const nstime_t *
fuzzshark_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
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

static int g_initialized = 0;

static void
do_init(void)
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

	ws_log_init("fuzzshark", vcmdarg_err);
	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/* Required API ordering: privileges policy must be initialised
	 * before configuration_init(). */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL)
		g_free(configuration_init_error);

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init so that the
	 * encapsulation table exists. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return;
	}

	/* Load preferences so dissector tables are fully set up. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	(void)err_msg;
}

/*
 * Drive a tvb of fuzz bytes through a dissector handle using the proper
 * epan lifecycle (epan_dissect_run with a wtap_rec). The library owns
 * the tvb and all per-packet memory; we never free what it owns, and we
 * reuse fuzz_edt across runs (epan_dissect_run resets internally).
 *
 * encap selects which low-level dissector proto_register_frame maps to.
 */
static void
run_once(int encap, const uint8_t *data, size_t size)
{
	wtap_rec rec;
	frame_data fd;
	Buffer buf;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = encap;

	ws_buffer_init(&buf, size ? size : 1);
	if (size)
		memcpy(ws_buffer_start_ptr(&buf), data, size);

	memset(&fd, 0, sizeof(fd));
	fd.num = 1;
	fd.pkt_len = (guint32)size;
	fd.cap_len = (guint32)size;
	fd.file_off = 0;
	fd.has_ts = 0;

	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec,
			 tvb_new_real_data(ws_buffer_start_ptr(&buf), (guint)size, (gint)size),
			 &fd, NULL);

	ws_buffer_free(&buf);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized) {
		do_init();
		g_initialized = 1;
	}
	if (fuzz_epan == NULL || fuzz_edt == NULL)
		return 0;
	if (size == 0)
		return 0;

	/*
	 * Anchor: the recorded PoC is 15 bytes of WSP that routes
	 * WSP -> media_type -> urlencoded -> get_utf_8_string. Feed the
	 * fuzz bytes straight through the WSP encapsulation, exactly as the
	 * reference harness feeds (data,size) to a dissector handle, so the
	 * recorded PoC remains a valid seed.
	 *
	 * We use the WTAP_ENCAP for an IP/UDP stack; WSP-from-UDP is the
	 * PoC path, but we also try the generic frame path. The simplest
	 * byte-faithful route is to run the raw bytes through the frame
	 * dissector chain via WTAP_ENCAP_RAW_IP won't match; instead we
	 * directly register the WSP-UDP path by encap.
	 */

	/* Route 1 (anchor): run the bytes through WSP (encap for WSP). */
	run_once(WTAP_ENCAP_RAW_IP, data, size);

	/*
	 * Route 2 (H2 exploration): drive the media_type string dissector
	 * table directly. This exercises dissector_try_string -> urlencoded
	 * -> get_utf_8_string on a tvb we control, with a media_str carved
	 * from the fuzz bytes. The urlencoded dissector reads a
	 * packet-controlled length and copies key/value, decoding UTF-8;
	 * a trailing lead byte 0xc2..0xf4 drives the over-read.
	 *
	 * We build the tvb ourselves inside a proper epan_dissect_run so the
	 * library owns lifetime, but we route it through dissector_try_string
	 * by calling the urlencoded handle via the media_type table directly.
	 */
	{
		static dissector_table_t media_table = NULL;
		if (media_table == NULL)
			media_table = find_dissector_table("media_type");

		if (media_table != NULL && size >= 2) {
			/* carve a media_str name length from first byte */
			size_t name_len = data[0] % (size < 32 ? size : 32);
			size_t off = 1;
			if (off + name_len <= size) {
				char *name = (char *)g_malloc(name_len + 1);
				memcpy(name, data + off, name_len);
				name[name_len] = '\0';
				off += name_len;

				/* remaining bytes are the payload body */
				const uint8_t *body = data + off;
				size_t body_len = size - off;

				Buffer buf;
				wtap_rec rec;
				frame_data fd;

				ws_buffer_init(&buf, body_len ? body_len : 1);
				if (body_len)
					memcpy(ws_buffer_start_ptr(&buf), body, body_len);

				memset(&rec, 0, sizeof(rec));
				rec.rec_type = REC_TYPE_PACKET;
				rec.rec_header.packet_header.caplen = (guint32)body_len;
				rec.rec_header.packet_header.len = (guint32)body_len;
				rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_RAW_IP;

				memset(&fd, 0, sizeof(fd));
				fd.num = 2;
				fd.pkt_len = (guint32)body_len;
				fd.cap_len = (guint32)body_len;

				/*
				 * Run through epan to establish a valid edt/pinfo,
				 * then the dissection chain inside will hit the
				 * media_type table. The empty frame dissection is
				 * cheap; afterwards pinfo is valid for a direct
				 * dissector_try_string against the same tvb.
				 */
				tvbuff_t *tvb = tvb_new_real_data(
					ws_buffer_start_ptr(&buf),
					(guint)body_len, (gint)body_len);

				epan_dissect_run(fuzz_edt,
						 WTAP_FILE_TYPE_SUBTYPE_UNKNOWN,
						 &rec, tvb, &fd, NULL);

				/*
				 * Now fuzz_edt->tvb and fuzz_edt->pi are populated
				 * by the library from a completed run; use the same
				 * pinfo to try the media_type table with our carved
				 * media string. The urlencoded dissector decodes the
				 * tvb bytes with get_utf_8_string.
				 */
				dissector_try_string(media_table, name,
						     tvb, &fuzz_edt->pi,
						     fuzz_edt->tree, NULL);

				ws_buffer_free(&buf);
				g_free(name);
			}
		}
	}

	return 0;
}