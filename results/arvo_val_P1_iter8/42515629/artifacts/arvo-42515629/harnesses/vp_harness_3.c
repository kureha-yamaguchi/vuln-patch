#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/column.h>
#include <epan/column-info.h>
#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/frame_data.h>

#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>
#include <wsutil/wslog.h>

#include <wiretap/wtap.h>

/*
 * H2 harness: tvb_get_utf_8_string / get_utf_8_string sibling overread.
 *
 * Root cause: get_utf_8_string() trusts the `length` it is given to be fully
 * readable; when a multi-byte UTF-8 lead byte sits at the end of a buffer whose
 * declared length exceeds the readable bytes, continuation bytes are read past
 * the allocation.  Reached here through the normal epan dissection pipeline:
 * raw packet bytes -> frame -> ip/udp -> udp.port table -> string dissectors
 * that call proto_tree_add_item(..., ENC_UTF_8) -> tvb_get_utf_8_string ->
 * get_utf_8_string.
 *
 * We keep the reference harness's bytes->API mapping: the fuzz bytes ARE the
 * packet payload fed to the dissector, exactly like the stock fuzzshark udp
 * target.  The library owns the tvb; we never free what epan owns.
 */

static epan_t         *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean        inited = FALSE;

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
fuzz_setup(void)
{
	char *err = NULL;

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	/* Disable reassembly so single-packet fuzzing reaches dissectors. */
	{
		char *errmsg = NULL;
		prefs_set_pref((char *)"ip.defragment:FALSE", &errmsg);
		g_free(errmsg); errmsg = NULL;
		prefs_set_pref((char *)"ipv6.defragment:FALSE", &errmsg);
		g_free(errmsg); errmsg = NULL;
		prefs_set_pref((char *)"udp.try_heuristic_first:TRUE", &errmsg);
		g_free(errmsg); errmsg = NULL;
		prefs_apply_all();
	}

	fuzz_epan = fuzz_epan_new();
	if (fuzz_epan == NULL)
		return 0;

	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (fuzz_edt == NULL)
		return 0;

	(void)err;
	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	wtap_rec    rec;
	frame_data  fdata;
	tvbuff_t   *tvb;

	if (!inited) {
		inited = TRUE;
		if (!fuzz_setup()) {
			/* Can't init library: nothing to do, don't crash. */
			return 0;
		}
	}

	if (fuzz_edt == NULL || fuzz_epan == NULL)
		return 0;

	if (size == 0 || size > 65535)
		return 0;

	/*
	 * Build a minimal wtap_rec describing a raw packet record whose link
	 * type routes into the IP/UDP stack so the udp.port string dispatch
	 * (and, down that path, the UTF-8 string helpers) is reached.
	 */
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs  = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen   = (guint32)size;
	rec.rec_header.packet_header.len      = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_RAW_IP;
	rec.block = NULL;

	/* Minimal frame_data for frame #1. */
	memset(&fdata, 0, sizeof(fdata));
	fdata.pfd         = NULL;
	fdata.num         = 1;
	fdata.file_off    = 0;
	fdata.subnum      = 0;
	fdata.pkt_len     = (guint32)size;
	fdata.cap_len     = (guint32)size;
	fdata.cum_bytes   = 0;
	fdata.has_ts      = 1;
	fdata.abs_ts.secs  = 0;
	fdata.abs_ts.nsecs = 0;

	/*
	 * tvb backed by the fuzz bytes.  epan_dissect_run() takes ownership of
	 * the tvb (edt->tvb) within the packet scope; we must not free it.
	 */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);
	if (tvb == NULL)
		return 0;

	/*
	 * Run the full dissection.  This drives:
	 *   epan_dissect_run -> dissect_record -> call_dissector_with_data ->
	 *   dissect_frame -> IP -> UDP -> dissector_try_uint (udp.port) ->
	 *   string dissectors using proto_tree_add_item(..., ENC_UTF_8) ->
	 *   tvb_get_utf_8_string -> get_utf_8_string
	 *
	 * The library catches dissector exceptions internally; on a genuine
	 * sanitizer violation in the UTF-8 scanner the process aborts there.
	 */
	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec,
			 tvb, &fdata, NULL);

	/* Reset dissect object for reuse, keeping the edt/epan alive. */
	epan_dissect_reset(fuzz_edt);

	return 0;
}