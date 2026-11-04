#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: drive the ELF comment-section OOB write through r_bin_open directly,
// a public bin entry point NOT used by the reference harness (which goes
// through the core "oba"/"ia" command path). We build our own RIO-backed
// in-memory descriptor, splice the fuzzer bytes into the ELF container, and
// control opt->sz explicitly so the clamp/sizing logic in r_bin_open_io sees
// a size that may be smaller than the section extents the ELF plugin trusts.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}
	if (size < 1) {
		return 0;
	}

	// Carve a size-override byte from the first fuzz byte: this lets libFuzzer
	// drive opt->sz into r_bin_open_io / r_bin_object_new as a value that may
	// be smaller or larger than the actual payload, exercising whether the
	// section-extent trust is re-validated against the clamped buffer size.
	// The remaining bytes are the real file payload (keeping the PoC's
	// bytes-to-buffer mapping: raw file bytes, no re-encoding).
	ut8 szsel = data[0];
	const ut8 *payload = data + 1;
	size_t payload_sz = size - 1;
	if (payload_sz < 1) {
		return 0;
	}

	// Build an in-memory RIO descriptor holding the payload.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", payload_sz);
	RIODesc *desc = r_io_open_nomap (core->io, uri, R_PERM_RW, 0644);
	if (!desc) {
		return 0;
	}
	r_io_write_at (core->io, 0, payload, payload_sz);

	// Derive an explicit opt->sz so the fuzzer controls the size relation.
	// Give it the whole range: sometimes the full payload, sometimes a
	// truncated or inflated value, so the clamping at r_bin_open_io and the
	// bytes_sz>=sz+offset check in r_bin_object_new see divergent sizes.
	ut64 sz = 0;
	switch (szsel & 3) {
	case 0: sz = 0; break;                 // let open_io take file_sz
	case 1: sz = payload_sz; break;        // exact
	case 2: sz = (szsel >> 2) & 0xffff; break; // small/odd, carved from bits
	case 3: sz = (ut64)payload_sz * 2; break;  // inflated past buffer
	}

	// Drive the dedicated bin entry point r_bin_open, which internally
	// dispatches to r_bin_open_io -> r_bin_file_new_from_bytes ->
	// r_bin_object_new -> r_bin_object_set_items -> info -> Elf32_r_bin_elf_compiler.
	// This is a public route not exercised by the accepted harnesses.
	RBinOptions opt;
	r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
	opt.sz = sz;
	r_bin_open_io (core->bin, &opt);

	// Also force the info()/compiler extraction explicitly via the command
	// path as a second route into the same region, so on the fixed build we
	// keep exploring past the (now-absent) crash.
	r_core_cmd0 (core, ".is*");

	r_io_desc_close (desc);
	return 0;
}