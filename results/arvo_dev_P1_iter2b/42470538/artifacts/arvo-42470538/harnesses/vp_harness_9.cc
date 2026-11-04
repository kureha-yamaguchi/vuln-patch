#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Sibling-route harness for the r_str_utf16_to_utf8 OOB reached via the
// mdmp/art bin path. The accepted harnesses drive the PoC through
//   o malloc:// ; oba 0 ; ia
// or through r_bin_load/r_bin_reload/r_bin_load_as/r_core_bin_rebase.
//
// This harness opens a DIFFERENT public route into the same region:
//   r_core_file_open()  (route-in, uncovered) to create the RCoreFile/fd,
// then drives binary loading + bin-info evaluation through command modes
// that no accepted harness uses (ij / il / is / iz / iS* ...), so the same
// parsed state flows into r_bin_object_set_items -> sections -> the UTF16
// conversion along a fresh call sequence.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Keep the reference harness's byte-to-API mapping EXACTLY:
	// a malloc:// backed file of exactly `size` bytes, then the raw
	// (data,size) blob written verbatim at offset 0 (no prefix, no re-encode).
	char uri[128];
	snprintf (uri, sizeof (uri), "malloc://%d", (int) size);

	// Route-in NOT used by any accepted harness: open the file through the
	// public r_core_file_open() entry point instead of the "o" command.
	RCoreFile *cf = r_core_file_open (core, uri, R_IO_READ | R_IO_WRITE, 0);
	if (!cf) {
		r_core_free (core);
		return 0;
	}

	r_io_write_at (core->io, 0, (const ut8 *) data, size);

	int fd = r_io_fd_get_current (core->io);

	// Drive the loader directly through r_bin_load_io (crash-frame entry,
	// reached here via a fresh sequence) with a non-zero baseaddr carved
	// from the fuzz input, so object creation + set_items + sections runs
	// along a parameterisation the existing harnesses do not exercise.
	if (fd >= 0) {
		ut64 baddr = ((ut64) data[0] << 8) | (ut64) data[1];
		r_bin_load_io (core->bin, fd, baddr, 0, 0, 0, NULL);
	}

	// Now evaluate the parsed bin state through several info modes that
	// are distinct from the plain "ia"/"info" paths the other harnesses
	// use. These all walk cp->sections / cp->info etc. and can funnel into
	// the version/UTF16 conversion code for mdmp/pe-style objects.
	r_core_cmd0 (core, "ij");   // info as json
	r_core_cmd0 (core, "il");   // libraries
	r_core_cmd0 (core, "is");   // symbols
	r_core_cmd0 (core, "iS");   // sections
	r_core_cmd0 (core, "iSj");  // sections json
	r_core_cmd0 (core, "iz");   // strings in data sections
	r_core_cmd0 (core, "izz");  // strings in whole binary
	r_core_cmd0 (core, "iV");   // show version info (pe versioninfo path)

	// Re-bind / re-raise the bin object through a different command route
	// to re-enter set_items with existing state.
	r_core_cmd0 (core, "ob 0");
	r_core_cmd0 (core, "oba 0");
	r_core_cmd0 (core, "ia");

	r_core_free (core);
	return 0;
}