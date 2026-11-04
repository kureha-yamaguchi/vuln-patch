#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// ARTHeader is read via r_buf_fread_at with format "IIiiiiiiiiiiii" (1 ut32 + 13 int)
// after the 4-byte magic "art\n" + 4-byte version. The plugin only checks
// r_buf_size >= sizeof(ARTHeader) and then trusts every field. This harness
// opens such a crafted image through r_bin_open (a public entry not used by
// the reference harness) so r_bin_object_set_items dispatches to the ART
// plugin on fuzzer-owned header fields.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}

	// We need at least a handful of bytes to populate the header fields.
	// ARTHeader layout consumed by art_header_load:
	//   magic[4] "art\n"
	//   version[4]
	//   then "IIiiiiiiiiiiii" => 14 * 4 bytes = 56 bytes of trusted fields
	//     image_base (I), image_size (I), checksum (i), ... etc.
	// So a minimal valid header is 8 + 56 = 64 bytes. We'll always emit a
	// buffer at least that large, splicing fuzz bytes over the trusted fields
	// and over the tail so section/entry/string extraction reads attacker data.
	const size_t HDR_FIXED = 8;       // magic + version
	const size_t HDR_FIELDS = 14 * 4; // the I/i fields
	const size_t MIN_HDR = HDR_FIXED + HDR_FIELDS; // 64

	size_t total = size + MIN_HDR;
	// keep per-input work bounded
	if (total > (1u << 20)) {
		total = 1u << 20;
	}
	if (total < MIN_HDR) {
		total = MIN_HDR;
	}

	uint8_t *buf = (uint8_t *) calloc (1, total);
	if (!buf) {
		return 0;
	}

	// Emit the ART magic + version so check_bytes selects bin_art.
	// Magic recognised by bin_art is "art\n".
	buf[0] = 'a';
	buf[1] = 'r';
	buf[2] = 't';
	buf[3] = '\n';
	// version bytes: three printable digits + NUL, taken from fuzz data if
	// available so the version-dependent code paths can vary.
	buf[4] = (size > 0) ? data[0] : '0';
	buf[5] = (size > 1) ? data[1] : '0';
	buf[6] = (size > 2) ? data[2] : '0';
	buf[7] = 0;

	// Splice the remaining fuzz bytes directly into the trusted header fields
	// (image_size, oat_file_begin/end, image_roots, ...) and the body. We give
	// the fuzzer the whole range of those fields — do NOT clamp them to safe
	// values, since the point is to see whether downstream consumers of these
	// unchecked offsets/sizes read or write out of bounds.
	if (size > 0) {
		size_t payload = size;
		size_t avail = total - HDR_FIXED;
		if (payload > avail) {
			payload = avail;
		}
		memcpy (buf + HDR_FIXED, data, payload);
	}

	// Write the crafted image into an in-memory file.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", total);

	RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0644);
	if (desc) {
		r_io_write_at (core->io, 0, buf, total);

		// Open via the public r_bin_open entry point (distinct route from the
		// reference harness). This drives r_bin_open -> r_bin_open_io ->
		// r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items,
		// which dispatches cp->info / cp->sections / cp->entries / cp->strings
		// to the ART plugin on the fuzzer-owned header fields.
		RBinOptions opt;
		r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
		r_bin_open (core->bin, uri, &opt);

		// Also exercise the info / section / string extraction command paths
		// so ART's strings()/sections()/entries()/get_sdb() run on the fuzzed
		// header (art_header_load populates the sdb consumed by these).
		r_core_cmd0 (core, "i");
		r_core_cmd0 (core, "iS");
		r_core_cmd0 (core, "ie");
		r_core_cmd0 (core, "iz");

		r_io_desc_close (desc);
	}

	free (buf);
	return 0;
}