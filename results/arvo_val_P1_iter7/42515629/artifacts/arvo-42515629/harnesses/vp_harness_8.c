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
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/column-info.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>

#include <wiretap/wtap.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>

/* ------------------------------------------------------------------ */
/* one-time init                                                      */
/* ------------------------------------------------------------------ */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean inited = FALSE;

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

/* report_message routines: provide no-op implementations so we don't
 * depend on ui/failure_message.c symbols. */
static void r_vfail(const char *fmt, va_list ap) { (void)fmt; (void)ap; }
static void r_open_fail(const char *f, int e, gboolean w) { (void)f;(void)e;(void)w; }
static void r_read_fail(const char *f, int e) { (void)f;(void)e; }
static void r_write_fail(const char *f, int e) { (void)f;(void)e; }
static void r_cfile_open(const char *fn, int ft) { (void)fn;(void)ft; }
static void r_cfile_dump_open(const char *fn, int ft, int cm) { (void)fn;(void)ft;(void)cm; }
static void r_cfile_read(const char *fn, void *cf) { (void)fn;(void)cf; }
static void r_cfile_write(const char *fn, const char *dn, int e, void *fi, uint32_t pn, void *cf) {
	(void)fn;(void)dn;(void)e;(void)fi;(void)pn;(void)cf;
}
static void r_cfile_close(const char *fn, void *cf) { (void)fn;(void)cf; }

static void
do_init(void)
{
	static const struct report_message_routines report_routines = {
		r_vfail,
		r_vfail,
		r_open_fail,
		r_read_fail,
		r_write_fail,
		r_cfile_open,
		r_cfile_dump_open,
		r_cfile_read,
		r_cfile_write,
		r_cfile_close
	};

	char *configuration_init_error;

	/* Must come before configuration_init(): the privileges machinery
	 * asserts if not set up. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	g_free(configuration_init_error);

	init_report_message("fuzzshark", &report_routines);

	/* wiretap must be initialised before epan_init (frame proto
	 * registration queries the wtap encap table). */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return;
	}

	epan_load_settings();

	/* Turn off reassembly / fragmentation knobs that complicate single
	 * packet dissection. */
	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
}

/* ------------------------------------------------------------------ */
/* harness                                                            */
/* ------------------------------------------------------------------ */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!inited) {
		do_init();
		inited = TRUE;
	}
	if (fuzz_edt == NULL)
		return 0;

	if (size == 0)
		return 0;

	/* Build a tvb directly from the fuzz bytes, exactly as given
	 * (same byte-to-API mapping as the reference media_type harness:
	 * the whole buffer is the dissected payload, no prefix consumed). */

	dissector_table_t media_table = find_dissector_table("media_type");
	if (media_table == NULL)
		return 0;

	/* Set up frame_data / wtap_rec for this packet. */
	static guint32 framenum = 0;
	framenum++;

	wtap_rec rec;
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

	frame_data fdlocal;
	memset(&fdlocal, 0, sizeof(fdlocal));
	fdlocal.num = framenum;
	fdlocal.pkt_len = (guint32)size;
	fdlocal.cap_len = (guint32)size;
	fdlocal.file_off = 0;
	fdlocal.subnum = 0;
	fdlocal.has_ts = 0;
	fdlocal.abs_ts.secs = 0;
	fdlocal.abs_ts.nsecs = 0;

	/* tvb that owns a copy of data; freed with the edt packet scope. */
	tvbuff_t *tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	/* Route directly into the media_type table using the urlencoded
	 * content-type string, so dissect_form_urlencoded -> get_utf_8_string
	 * runs over the fuzz bytes (the frame named in the crash). This is
	 * the H2 route: reaching the get_utf_8_string helper family with a
	 * packet-controlled length and a truncated trailing lead byte. */
	const char *ct = "application/x-www-form-urlencoded";

	/* epan_dissect wants the packet set up; reset & prime pinfo via
	 * epan_dissect_reset-ish by creating a fresh dissect each time is
	 * expensive, so instead we drive the subtable call directly with a
	 * minimally-initialised pinfo from the edt. */

	epan_dissect_reset(fuzz_edt);

	/* Prepare pinfo like dissect_record does for the minimum fields the
	 * downstream string dissectors touch. */
	packet_info *pinfo = &fuzz_edt->pi;
	pinfo->epan = fuzz_epan;
	pinfo->pool = fuzz_edt->pi.pool;
	pinfo->current_proto = "Fuzz";
	pinfo->fd = &fdlocal;
	pinfo->rec = &rec;
	pinfo->num = framenum;
	pinfo->match_string = NULL;
	pinfo->match_uint = 0;
	pinfo->can_desegment = 0;
	pinfo->saved_can_desegment = 0;
	pinfo->ptype = PT_NONE;
	pinfo->p2p_dir = P2P_DIR_UNKNOWN;
	pinfo->link_dir = LINK_DIR_UNKNOWN;
	pinfo->layers = wmem_list_new(pinfo->pool);
	clear_address(&pinfo->dl_src);
	clear_address(&pinfo->dl_dst);
	clear_address(&pinfo->net_src);
	clear_address(&pinfo->net_dst);
	clear_address(&pinfo->src);
	clear_address(&pinfo->dst);

	fuzz_edt->tvb = tvb;

	add_new_data_source(pinfo, tvb, "Fuzz Data");

	/* Primary route: dissector_try_string into media_type, which calls
	 * call_dissector_work -> dissect_form_urlencoded -> get_utf_8_string.
	 * match_string == ct selects the urlencoded branch. */
	dissector_try_string(media_table, ct, tvb, pinfo, fuzz_edt->tree, NULL);

	/* Exploration: drive the same bytes through a different content-type
	 * string in the same table to reach other media dissectors that use
	 * the tvb_get_utf_8_string helper family (H2 variant). */
	dissector_try_string(media_table, "text/plain", tvb, pinfo, fuzz_edt->tree, NULL);
	dissector_try_string(media_table, "application/json", tvb, pinfo, fuzz_edt->tree, NULL);

	tvb_free(tvb);

	return 0;
}