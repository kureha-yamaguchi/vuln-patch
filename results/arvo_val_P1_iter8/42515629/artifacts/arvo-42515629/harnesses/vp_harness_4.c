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
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>

#include <wsutil/privileges.h>
#include <wiretap/wtap.h>

#include "FuzzerInterface.h"

/*
 * H2: tvb_get_utf_8_string.
 *
 * Root cause: get_utf_8_string (and its wrappers tvb_get_utf_8_string /
 * tvb_get_utf_8_stringz) trusts a length argument that can exceed the number
 * of readable bytes; a multi-byte UTF-8 lead byte (0xc2..0xf4) at the end of
 * the buffer makes the scanner read continuation bytes past the allocation.
 *
 * Route: drive a dissector that performs proto_tree_add_item(...ENC_UTF_8)
 * over a field whose declared length extends to (or past) the tvb end.
 *
 * We reach a UTF-8 string extraction path through a real dissector handle.
 * Several dissectors reachable via the "udp.port" / media-type / string tables
 * extract ENC_UTF_8 strings.  We pick the "json" dissector which performs
 * UTF-8 string extraction over attacker-controlled buffer contents, and also
 * the http-urlencoded media type (same PoC site) so the fuzzer can explore
 * both the value branch and the tvb_get_utf_8_string wrapper.
 *
 * The fuzzer owns the string body: we splice the fuzz bytes directly into the
 * tvb so a trailing UTF-8 lead byte can land at the end of the field.
 */

static epan_t         *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int             initialized;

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
fuzz_init(void)
{
	char *err_msg = NULL;

	/*
	 * wiretap MUST be initialised before epan_init(): proto_register_frame()
	 * reaches wtap_encap_description() which depends on the wiretap tables.
	 */
	init_process_policies();
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	/* Load default (empty) preferences so dissectors are configured. */
	prefs_apply_all();

	(void)err_msg;
	return 1;
}

/*
 * Build a minimal packet_info by hand, but DO use the library's
 * epan_dissect lifecycle so the dissect object is valid.  We call a
 * dissector directly through its handle on a tvb we build, inside the
 * exception machinery of epan, by using call_dissector_with_data under
 * a fresh epan_dissect.
 *
 * To avoid hand-building wtap_rec/frame_data (which caused the earlier
 * invalid-state crash), we drive via a dissector handle on a standalone
 * tvb attached to the dissect's packet_info through add_new_data_source,
 * using the public call_dissector_with_data entry which runs inside epan's
 * own TRY/CATCH (call_dissector_work catches dissector exceptions).
 */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (!fuzz_init()) {
			/* Can't proceed without epan; do nothing further. */
			return 0;
		}
		fuzz_epan = fuzz_epan_new();
		if (fuzz_epan == NULL)
			return 0;
		fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
		if (fuzz_edt == NULL)
			return 0;
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* Pick a target dissector that extracts ENC_UTF_8 strings. */
	/* "json" dissects a payload as JSON; its string tokens go through
	 * tvb_get_string_enc(..., ENC_UTF_8) -> tvb_get_utf_8_string -> the
	 * faulting scanner. */
	dissector_handle_t handle = find_dissector("json");
	if (handle == NULL) {
		/* Fallback: the http-urlencoded media dissector (PoC site). */
		handle = find_dissector("data-text-lines");
	}
	if (handle == NULL)
		return 0;

	/*
	 * Build a tvb from the raw fuzz bytes.  Make the tvb's reported length
	 * equal to the captured length so the dissector that adds an ENC_UTF_8
	 * item over the remaining bytes sees a length that reaches the end.
	 */
	tvbuff_t *tvb = tvb_new_real_data(data, (guint)size, (gint)size);
	if (tvb == NULL)
		return 0;

	/* Reset the dissect object between inputs the proper way. */
	epan_dissect_reset(fuzz_edt);

	/* Prepare the packet_info for a standalone dissection. */
	packet_info *pinfo = &fuzz_edt->pi;

	/* Minimal per-packet setup mirroring what dissect_record does, without
	 * hand-building wtap_rec/frame_data. */
	pinfo->epan            = fuzz_epan;
	pinfo->current_proto   = "Fuzz";
	pinfo->cinfo           = NULL;
	pinfo->presence_flags  = 0;
	pinfo->num             = 1;
	pinfo->pseudo_header   = NULL;
	pinfo->fd              = NULL;
	pinfo->rec             = NULL;
	clear_address(&pinfo->dl_src);
	clear_address(&pinfo->dl_dst);
	clear_address(&pinfo->net_src);
	clear_address(&pinfo->net_dst);
	clear_address(&pinfo->src);
	clear_address(&pinfo->dst);
	pinfo->ptype           = PT_NONE;
	pinfo->p2p_dir         = P2P_DIR_UNKNOWN;
	pinfo->link_dir        = LINK_DIR_UNKNOWN;
	pinfo->can_desegment   = 0;
	pinfo->layers          = wmem_list_new(pinfo->pool);

	/* Register the tvb as a data source so string extraction / truncation
	 * checks have a backing. */
	add_new_data_source(pinfo, tvb, "Fuzz Data");

	/*
	 * call_dissector_with_data runs the dissector inside call_dissector_work,
	 * which installs the epan exception handlers (TRY/CATCH) so a dissector
	 * ReportedBoundsError is caught cleanly.  The ASAN overread we are
	 * hunting (a raw heap read past the allocation) is NOT a caught
	 * exception and will still fire if present.
	 */
	TRY {
		call_dissector_with_data(handle, tvb, pinfo, fuzz_edt->tree, NULL);
	}
	CATCH_ALL {
		/* Swallow dissector exceptions: they are expected on junk input. */
	}
	ENDTRY;

	/* tvb and pinfo->pool allocations are owned by the dissect scope and
	 * are released on the next epan_dissect_reset(); do not free here. */
	return 0;
}