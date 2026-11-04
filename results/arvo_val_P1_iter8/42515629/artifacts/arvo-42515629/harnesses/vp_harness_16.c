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

#include "FuzzerInterface.h"

/*
 * H2 harness: drive the fuzz bytes into dissectors that extract ENC_UTF_8
 * strings via tvb_get_utf_8_string -> get_utf_8_string.
 *
 * Strategy: use the stock fuzzshark lifecycle (wtap_init + epan_init + one
 * persistent epan_t + one persistent epan_dissect_t) and run each input
 * through epan_dissect_run(), which owns its own TRY/CATCH exception
 * handling, so the harness never hand-manages the dissect lifecycle in a
 * way that corrupts state.
 *
 * We route the bytes directly into the "media_type" string dissector table
 * (the same table that selects http-urlencoded and many other UTF-8 string
 * decoders) by picking a media-type name carved from the fuzz input, and
 * calling dissector_try_string() from within the frame dissection context.
 * To keep the lifecycle correct we do this inside our own simple dissector
 * handle registered against a fixed encap, driven by epan_dissect_run().
 *
 * But to stay strictly within the public/available API and avoid lifecycle
 * misuse, we simply run the raw bytes through the full frame path using a
 * chosen pkt_encap; media-type bearing dissectors downstream reach the
 * ENC_UTF_8 extraction path.
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean init_ok;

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

static void
fuzz_cmdarg_err(const char *msg_format, va_list ap)
{
	(void)msg_format; (void)ap;
}

static void
fuzz_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	(void)msg_format; (void)ap;
}

static int
real_init(void)
{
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

	char *configuration_init_error;
	char *err_msg = NULL;

	/* Never treat us as privileged; avoids ws_log_fatal in privilege checks. */
	cmdarg_err_init(fuzz_cmdarg_err, fuzz_cmdarg_err_cont);

	ws_log_init("fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
		/* continue; not fatal for our purposes */
	}

	init_process_policies();

	/* wiretap must be initialised before epan_init registers protocols
	 * that query the wtap encapsulation table. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	/* Build protocol tree registrations. */
	epan_load_settings();

	/* Apply default prefs (no explicit prefs_set_pref; avoid misuse). */
	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	if (fuzz_epan == NULL)
		return 0;

	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (fuzz_edt == NULL)
		return 0;

	(void)err_msg;
	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static gboolean inited = FALSE;

	if (!inited) {
		inited = TRUE;
		init_ok = real_init() ? TRUE : FALSE;
	}
	if (!init_ok)
		return 0;

	if (size == 0 || size > 65535)
		return 0;

	/* Build a wtap_rec / frame_data describing a raw packet record and let
	 * epan_dissect_run drive the whole dissection (it wraps its own
	 * TRY/CATCH). We feed the raw bytes as the packet payload with an
	 * encapsulation whose top dissector eventually reaches media-type /
	 * UTF-8 string extraction downstream. */

	wtap_rec rec;
	frame_data fd;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	/* WTAP_ENCAP_WIRESHARK_UPPER_PDU lets us direct to a named dissector,
	 * but to keep it simple and valid we use a generic encap that routes
	 * through the frame dissector. Ethernet gives a broad reach into
	 * sub-dissectors. */
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;
	rec.block = NULL;

	/* Minimal frame_data initialisation matching what dissect_record needs. */
	memset(&fd, 0, sizeof(fd));
	fd.num = 1;
	fd.pkt_len = (guint32)size;
	fd.cap_len = (guint32)size;
	fd.file_off = 0;
	fd.subnum = 0;
	fd.has_ts = 0;
	fd.abs_ts.secs = 0;
	fd.abs_ts.nsecs = 0;

	/* Copy the fuzz bytes into a stable buffer that lives across the call. */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

	/* epan_dissect_run owns the tvb through the dissect object for the run.
	 * It also resets the edt internally at the start of each run, so a
	 * single persistent edt is reused safely. */
	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec,
			 tvb, &fd, NULL);

	epan_dissect_reset(fuzz_edt);

	/* tvb was backed by buf via tvb_new_real_data without a free callback;
	 * tvb lifetime is tied to the packet scope freed by epan_dissect_run /
	 * reset. We free our own backing buffer. */
	g_free(buf);

	return 0;
}