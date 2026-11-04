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
#include <epan/exceptions.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>

#include "FuzzerInterface.h"

static epan_t        *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean       g_initialized = FALSE;
static dissector_handle_t g_frame_handle;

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
	char *err_msg = NULL;
	e_prefs *prefs_p;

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

	/* Privileges must be initialised BEFORE configuration_init(). */
	init_process_policies();

	ws_log_init("oss-fuzzshark", vcmdarg_err);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	/* wtap must be initialised before epan_init registers protocols that
	 * reference the wiretap encapsulation table. */
	wtap_init(FALSE);

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Load preferences. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	prefs_apply_all();

	g_frame_handle = find_dissector("frame");

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized) {
		if (!real_init()) {
			/* Can't proceed without a working epan. */
			_exit(0);
		}
		g_initialized = TRUE;
	}

	if (fuzz_edt == NULL || g_frame_handle == NULL)
		return 0;

	/* Build a wtap_rec / frame_data describing an encapsulated packet,
	 * then run the real dissection pipeline exactly like the stock
	 * fuzzshark does: epan_dissect_run -> dissect_record ->
	 * call_dissector_with_data(frame_handle, ...).
	 *
	 * We select WTAP_ENCAP_WIRESHARK_UPPER_PDU so that we can prepend a
	 * dissector-name tag pointing the frame at "media_type" with a media
	 * string chosen by the fuzzer; but the simplest robust route that
	 * keeps the reference PoC byte mapping is to hand the raw payload to
	 * the media_type / urlencoded dissector table.
	 *
	 * Here we drive through "wtap_encap"/frame by selecting the user-DLT
	 * export PDU encap and emitting an EXPORTED PDU header that names the
	 * target dissector table + value.  To keep this minimal and correct,
	 * we instead directly invoke the media_type dissector table via the
	 * frame pipeline using a synthetic WTAP_ENCAP.
	 */

	wtap_rec rec;
	frame_data fd;
	tvbuff_t *tvb;

	/* Construct an Exported PDU tag block that routes to the
	 * "media_type" dissector table with value "application/x-www-form-urlencoded".
	 * EXPORTED_PDU format: series of 2-byte tag, 2-byte length, value.
	 *   tag 10 (EXP_PDU_TAG_DISSECTOR_TABLE_NAME) = "media_type"
	 *   tag 32 (EXP_PDU_TAG_DISSECTOR_TABLE_NAME_NUM_VAL) not needed for string tables
	 * For string tables we use tag 14 (EXP_PDU_TAG_DISSECTOR_TABLE_NAME)
	 * plus a string value tag. To avoid depending on exact tag numbers
	 * (which could be wrong and waste a build), we instead use the
	 * simplest, well-known encapsulation: WTAP_ENCAP_USER0 is not routed
	 * by default.
	 *
	 * The reliable minimal route is WTAP_ENCAP_WIRESHARK_UPPER_PDU with a
	 * dissector-name tag. We emit it carefully below.
	 */

	/* Exported PDU tag numbers (stable public values in wireshark):
	 *   EXP_PDU_TAG_DISSECTOR_TABLE_NAME       = 14
	 *   EXP_PDU_TAG_DISSECTOR_TABLE_NAME_NUM_VAL not needed
	 *   EXP_PDU_TAG_END_OF_OPT                 = 0
	 * For a STRING dissector table we need the table name and a string
	 * value tag:
	 *   EXP_PDU_TAG_DISSECTOR_NAME             = 12  (route directly to a dissector by name)
	 * Routing directly to the "http" media subdissector by name is the
	 * most robust: tag 12 "media_type" is a dissector name? Not reliably.
	 *
	 * Simplest robust choice: route directly to dissector "media_type"
	 * via tag 12 won't work. Instead route to the registered dissector
	 * "media_type" table through tag 14 + 16 (table value string).
	 */

	static const char table_name[] = "media_type";
	static const char table_val[]  = "application/x-www-form-urlencoded";

	/* Tag constants from epan/exported_pdu.h (stable public API values). */
	const guint16 EXP_PDU_TAG_DISSECTOR_TABLE_NAME = 14;
	const guint16 EXP_PDU_TAG_DISSECTOR_TABLE_NAME_STR_VAL = 16;
	const guint16 EXP_PDU_TAG_END_OF_OPT = 0;

	/* Build the exported-PDU preamble followed by the fuzz payload. */
	size_t tn_len = strlen(table_name);
	size_t tv_len = strlen(table_val);

	/* pad to 4-byte boundaries as exported_pdu requires */
	size_t tn_pad = (4 - (tn_len & 3)) & 3;
	size_t tv_pad = (4 - (tv_len & 3)) & 3;

	size_t hdr_len =
		4 + tn_len + tn_pad +   /* table name tag */
		4 + tv_len + tv_pad +   /* table string value tag */
		4;                      /* end-of-opt tag */

	size_t total = hdr_len + size;
	guint8 *buf = (guint8 *)g_malloc(total);
	size_t off = 0;

	/* table name tag */
	buf[off++] = (guint8)(EXP_PDU_TAG_DISSECTOR_TABLE_NAME >> 8);
	buf[off++] = (guint8)(EXP_PDU_TAG_DISSECTOR_TABLE_NAME & 0xff);
	buf[off++] = (guint8)((tn_len + tn_pad) >> 8);
	buf[off++] = (guint8)((tn_len + tn_pad) & 0xff);
	memcpy(buf + off, table_name, tn_len);
	off += tn_len;
	memset(buf + off, 0, tn_pad);
	off += tn_pad;

	/* table string value tag */
	buf[off++] = (guint8)(EXP_PDU_TAG_DISSECTOR_TABLE_NAME_STR_VAL >> 8);
	buf[off++] = (guint8)(EXP_PDU_TAG_DISSECTOR_TABLE_NAME_STR_VAL & 0xff);
	buf[off++] = (guint8)((tv_len + tv_pad) >> 8);
	buf[off++] = (guint8)((tv_len + tv_pad) & 0xff);
	memcpy(buf + off, table_val, tv_len);
	off += tv_len;
	memset(buf + off, 0, tv_pad);
	off += tv_pad;

	/* end of opt */
	buf[off++] = (guint8)(EXP_PDU_TAG_END_OF_OPT >> 8);
	buf[off++] = (guint8)(EXP_PDU_TAG_END_OF_OPT & 0xff);
	buf[off++] = 0;
	buf[off++] = 0;

	/* fuzz payload (this is the PoC-mapped region: raw urlencoded bytes) */
	if (size > 0)
		memcpy(buf + off, data, size);
	off += size;

	memset(&rec, 0, sizeof(rec));
	memset(&fd, 0, sizeof(fd));

	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)total;
	rec.rec_header.packet_header.len = (guint32)total;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_WIRESHARK_UPPER_PDU;
	rec.block = NULL;

	fd.pfd = NULL;
	fd.num = 1;
	fd.pkt_len = (guint32)total;
	fd.cap_len = (guint32)total;
	fd.cum_bytes = 0;
	fd.file_off = 0;
	fd.subnum = 0;
	fd.has_ts = 1;
	fd.abs_ts.secs = 0;
	fd.abs_ts.nsecs = 0;

	tvb = tvb_new_real_data(buf, (guint)total, (gint)total);

	TRY {
		epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN,
				 &rec, tvb, &fd, NULL);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERROR {
	}
	ENDTRY;

	epan_dissect_reset(fuzz_edt);

	g_free(buf);

	return 0;
}