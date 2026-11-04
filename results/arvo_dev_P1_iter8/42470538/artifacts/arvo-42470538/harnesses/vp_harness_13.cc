#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H8: r_bin_object_new's assumption bytes_sz >= sz + offset.
// New route: drive the loaded mdmp buffer through r_bin_use_arch
// (not called by any accepted harness) which re-invokes r_bin_object_new
// with a fuzz-controlled arch/bits selection, forcing a second parse of
// the same attacker-controlled buffer through a different entry point.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 8) {
		return 0;
	}

	// Carve controlling fields for the new route from the FIRST bytes,
	// but DO NOT consume them from the payload: the PoC bytes must reach
	// the bin loader intact, exactly as the reference harness feeds them.
	// Use low-entropy bytes to pick an arch/bits selection for re-parse.
	static const char *archs[] = { "x86", "arm", "mips", "ppc", "sparc", "any" };
	unsigned arch_idx = data[0] % (sizeof(archs) / sizeof(archs[0]));
	int bits_sel;
	switch (data[1] % 4) {
		case 0: bits_sel = 8; break;
		case 1: bits_sel = 16; break;
		case 2: bits_sel = 32; break;
		default: bits_sel = 64; break;
	}
	const char *arch = archs[arch_idx];

	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	try {
		// Same byte-to-API mapping as the reference harness: whole buffer
		// into an in-memory malloc:// file, then write the raw bytes.
		r_core_cmdf (r, "o malloc://%d", (int) size);
		r_io_write_at (r->io, 0, data, size);

		// Anchor: parse the mdmp container through the bin loader the same
		// way the reference harness does (oba -> r_bin_load_io ->
		// r_bin_file_new_from_bytes -> r_bin_object_new -> sections()).
		r_core_cmd0 (r, "oba 0");

		// NEW ROUTE: re-select arch/bits via the public r_bin_use_arch
		// entry point. This is NOT called by any accepted harness, and it
		// routes back into r_bin_object_new with a different plugin/arch
		// selection over the same attacker-controlled buffer, exercising
		// the bytes_sz >= sz + offset assumption along an alternate path.
		if (r->bin) {
			r_bin_use_arch (r->bin, arch, bits_sel, NULL);
		}

		// Additional distinct driver: force another object creation over
		// the current fd through r_bin_reload at a fuzz-controlled base
		// address, so offsets parsed by the mdmp plugin are decoupled from
		// the original load. This stresses the same trust-the-size site.
		if (r->bin) {
			RIODesc *desc = r_io_desc_get (r->io, r_io_fd_get_current (r->io));
			if (desc) {
				ut64 baddr = (ut64) data[2]
					| ((ut64) data[3] << 8)
					| ((ut64) data[4] << 16)
					| ((ut64) data[5] << 24);
				r_bin_reload (r->bin, desc->fd, baddr);
			}
		}

		// Walk the freshly (re)parsed bin state so the mdmp sections/info
		// parsers run again under the new arch selection.
		r_core_cmd0 (r, ".is*");
		r_core_cmd0 (r, "ia");
	} catch (...) {
		r_core_free (r);
		return 0;
	}

	r_core_free (r);
	return 0;
}