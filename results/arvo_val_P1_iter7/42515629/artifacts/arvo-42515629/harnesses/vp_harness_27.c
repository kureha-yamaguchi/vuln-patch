#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/frame_data.h>
#include <epan/column-info.h>
#include <epan/packet_info.h>

#include <wiretap/wtap.h>

#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>

/* ----- report_message routines: minimal no-op implementations ----- */
static void h_vmessage(const char *fmt, va_list ap) { (void)fmt; (void)ap; }
static void h_open_failure(const char *filename, int err, gboolean for_writing)
{ (void)filename; (void)err; (void)for_writing; }
static void h_read_failure(const char *filename, int err)
{ (void)filename; (void)err; }
static void h_write_failure(const char *filename, int err)
{ (void)filename; (void)err; }

/* epan lifecycle objects */
static epan_t         *fuzz_epan;
static column_info     fuzz_cinfo;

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

static int
do_init(void)
{
	char *configuration_init_error;
	e_prefs *prefs_p;

	/* Required BEFORE configuration_init(): sets up privilege state so
	 * started_with_special_privs() does not fire its fatal assert. */
	init_process_policies();

	/* wiretap must be initialised before epan_init() registers protocols
	 * (proto_register_frame -> wtap_encap_description needs the table). */
	wtap_init(FALSE);

	{
		static const struct report_message_routines report_routines = {
			h_vmessage,       /* vcmdarg_err (reused shape) */
			h_vmessage,
			h_open_failure,
			h_read_failure,
			h_write_failure,
			NULL,
			NULL,
			NULL,
			NULL,
			NULL
		};
		init_report_message("oss-fuzzshark", &report_routines);
	}

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	/* Load default preferences */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	if (fuzz_epan == NULL)
		return 0;

	return 1;
}

/*
 * Run one full dissection of (data,size) with the given encapsulation.
 * Uses the proper epan_dissect lifecycle (no poking at edt internals).
 */
static void
run_encap(int encap, const uint8_t *data, size_t size)
{
	epan_dissect_t *edt;
	wtap_rec        rec;
	frame_data      fd;
	Buffer          buf;

	if (size == 0)
		return;

	/* Prepare a wtap_rec describing a captured packet. */
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len    = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = encap;
	rec.block = NULL;

	/* Wiretap buffer holding the packet bytes (library copies as needed). */
	ws_buffer_init(&buf, size);
	ws_buffer_append(&buf, (guint8 *)(uintptr_t)data, size);

	memset(&fd, 0, sizeof(fd));
	frame_data_init(&fd, 1 /* num */, &rec, 0 /* offset */, 0 /* cum_bytes */);

	edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (edt == NULL) {
		ws_buffer_free(&buf);
		return;
	}

	frame_data_set_before_dissect(&fd, &fuzz_cinfo, NULL, NULL);

	/* Drive the real public dissection path:
	 *   epan_dissect_run -> dissect_record -> dissect_frame -> ... */
	epan_dissect_run(edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec,
			 tvb_new_real_data(ws_buffer_start_ptr(&buf),
					   (guint)size, (gint)size),
			 &fd, &fuzz_cinfo);

	epan_dissect_free(edt);
	ws_buffer_free(&buf);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int inited = 0;

	if (!inited) {
		static const gchar *cols[] = { "Info" };
		if (!do_init()) {
			/* Can't proceed; do not abort the fuzzer. */
			return 0;
		}
		/* A minimal column_info so frame_data_set_before_dissect and
		 * col_* calls during dissection have a valid target. */
		col_setup(&fuzz_cinfo, 1);
		(void)cols;
		inited = 1;
	}

	if (size == 0 || size > 65535)
		return 0;

	/*
	 * ANCHOR: feed the raw (data,size) bytes unmodified as the whole
	 * packet into encapsulations that route into UTF-8 string helpers.
	 *
	 * WSP over UDP user access point -> media_type -> urlencoded ->
	 * get_utf_8_string is the PoC path.  We also try several
	 * link-layer encapsulations so the fuzzer's mutations of the PoC
	 * can reach the sibling helpers (tvb_get_utf_8_string /
	 * tvb_get_utf_8_stringz) through other dissectors in the default
	 * chain that request ENC_UTF_8 strings with packet-controlled
	 * lengths.
	 *
	 * Byte-to-API mapping matches the reference harness: the entire
	 * (data,size) buffer becomes the tvb; no prefix is consumed, no
	 * re-encoding is performed.
	 */

	/* WTAP_ENCAP_USER0..USER15 are stable low numbers that let the WSP
	 * family be reached via preference-mapped user encaps; but the most
	 * reliable PoC-compatible route is raw IP, which carries the WSP/UDP
	 * dispatch. We exercise a handful of encaps per input. */

	run_encap(WTAP_ENCAP_RAW_IP, data, size);
	run_encap(WTAP_ENCAP_ETHERNET, data, size);
	run_encap(WTAP_ENCAP_MTP3, data, size);   /* reaches WSP via SCCP/WTP chains */
	run_encap(WTAP_ENCAP_WFLEET_HDLC, data, size);

	return 0;
}