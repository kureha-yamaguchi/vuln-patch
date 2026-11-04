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
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/prefs.h>
#include <epan/column-info.h>
#include <epan/timestamp.h>
#include <epan/wmem_scopes.h>

#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>
#include <wiretap/wtap.h>

/* ---- one-time library init ---- */

static epan_t          *fuzz_epan;
static epan_dissect_t  *fuzz_edt;
static dissector_handle_t wsp_handle;
static int              inited = 0;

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
do_init(void)
{
	char *err_msg = NULL;

	ws_log_init("fuzzshark", NULL);

	/* privilege policy must be set before configuration_init / epan_init */
	init_process_policies();

	/* wiretap must be initialised before epan registers protocols */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		abort();
	}
	(void)err_msg;

	epan_load_settings();

	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	/* WSP-over-UDP entry: this is the outer transport the PoC rides on. */
	wsp_handle = find_dissector("wsp-udp");
	if (wsp_handle == NULL)
		wsp_handle = find_dissector("wsp");

	inited = 1;
}

/* ---- exploration: drive the UTF-8 string helper family directly ---- *
 * H2: a tvb-backed UTF-8 string whose declared length ends on a lead
 * byte with no continuation byte inside the tvb. tvb_get_string_enc with
 * ENC_UTF_8 routes through the same get_utf_8_string over-read family.   */
static void
explore_utf8(const uint8_t *data, size_t size)
{
	tvbuff_t *tvb;
	guint8   *s;
	gint      len;

	if (size == 0)
		return;

	/* real-data tvb owned by edt scope via pinfo pool is not available
	 * outside dissection; use a standalone tvb and the packet pool scope. */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);
	if (tvb == NULL)
		return;

	/* Ask for a length that lands exactly on the final byte of the tvb;
	 * if that byte is a UTF-8 lead byte, the helper walks past the end. */
	for (len = 1; len <= (gint)size && len <= (gint)size; len++) {
		s = tvb_get_string_enc(NULL, tvb, 0, len, ENC_UTF_8);
		if (s)
			wmem_free(NULL, s);
	}

	/* NUL-terminated variant: declared length drives get_utf_8_string too */
	{
		gint l = (gint)size;
		s = tvb_get_string_enc(NULL, tvb, 0, l, ENC_UTF_8 | ENC_NA);
		if (s)
			wmem_free(NULL, s);
	}

	tvb_free(tvb);
}

/* ---- anchor: run the PoC bytes through the real dissection engine ---- */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!inited)
		do_init();

	if (size == 0)
		return 0;

	/* ANCHOR: feed (data,size) unchanged to the WSP dissector via the
	 * normal epan dissection path. The recorded PoC is a WSP PDU whose
	 * content-type selects the urlencoded dissector, which decodes the
	 * key/value with get_utf_8_string -> the over-read site. */
	if (wsp_handle != NULL) {
		static guint32 framenum = 0;
		wtap_rec   rec;
		frame_data fdlocal;
		tvbuff_t  *tvb;

		framenum++;

		memset(&rec, 0, sizeof(rec));
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.rec_header.packet_header.caplen = (guint32)size;
		rec.rec_header.packet_header.len    = (guint32)size;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_USER0;

		memset(&fdlocal, 0, sizeof(fdlocal));
		fdlocal.num = framenum;
		fdlocal.pkt_len = (guint32)size;
		fdlocal.cap_len = (guint32)size;
		fdlocal.tsprec = WTAP_TSPREC_USEC;

		tvb = tvb_new_real_data(data, (guint)size, (gint)size);
		if (tvb != NULL) {
			/* Use the engine's own dissect entry so pinfo, pools,
			 * data-source list and edt reset are all handled by
			 * the library (no hand-populated state). We call the
			 * WSP handle via call_dissector_only within a fresh
			 * edt run. */
			epan_dissect_reset(fuzz_edt);

			/* Prime pinfo minimally through the public run path is
			 * not possible for a bare handle; instead drive the
			 * handle directly on a clean edt tree. */
			add_new_data_source(&fuzz_edt->pi, tvb, "Frame");
			fuzz_edt->pi.fd = &fdlocal;
			fuzz_edt->pi.rec = &rec;
			fuzz_edt->pi.num = framenum;
			fuzz_edt->pi.pool = fuzz_edt->pi.pool; /* set by reset */

			call_dissector_only(wsp_handle, tvb, &fuzz_edt->pi,
			                    fuzz_edt->tree, NULL);

			/* tvb is now owned by the edt data-source list; do not
			 * free it here. It is released on the next reset. */
		}
	}

	/* EXPLORE around the anchor: same helper family, different buffer. */
	explore_utf8(data, size);

	return 0;
}