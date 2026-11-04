#include <stdio.h>
#include <r_core.h>

// First harness: most direct route from the fuzz entrypoint into
// bin_pe_get_certificate -> r_buf_read_at -> r_buf_read via the PE loader.
//
// Root cause: bin_pe_get_certificate reads the SECURITY data directory using
//   len = r_buf_read_at (bin->b, vaddr + 8, data, size - 8);
// where `size` is an attacker-controlled directory size. When size < 8 the
// expression `size - 8` (computed in a size_t/int context and passed down to
// r_buf_read as `len`) becomes a huge/negative value, and r_buf_read's
//   memset (buf + r, b->Oxff_priv, len - r)
// is driven with a bogus length -> negative-size-param. A sibling is any other
// PE whose SECURITY directory size is in (0,8) or otherwise mis-sized while
// still passing the vaddr bounds check.
//
// We anchor on the reference harness's byte mapping (raw bytes -> malloc://
// backing store via r_io_write_at), then drive the PE object loader through
// `oba 0` (cmd_open -> cmd_open_bin -> r_bin_open_io -> ... -> bin_pe_init ->
// bin_pe_get_certificate), which is exactly the crash call chain. We diverge
// from the reference harness by exercising additional bin reload / re-open
// paths over the same parsed buffer so the same directory-size computation is
// re-entered along sibling routes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > (64 * 1024)) {
		return 0;
	}

	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Same bytes-to-API mapping as the reference harness: back a malloc://
	// IO buffer with the raw fuzz bytes. No re-encoding, no length prefix.
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, size);

	// Primary anchor route: open a bin object from the current fd at offset 0.
	// This forces the PE plugin's load path (Pe32_r_bin_pe_new_buf ->
	// bin_pe_init -> bin_pe_get_certificate -> r_buf_read_at -> r_buf_read).
	r_core_cmd0 (r, "oba 0");

	// Sibling route A: re-open the bin from IO at a non-zero map/base address.
	// cmd_open_bin's "oba <addr>" path takes a different RBinOptions setup
	// (opt.sz = 1MB, loadaddr/baseaddr from the arg) into r_bin_open_io, so the
	// same certificate-size computation is reached under different sizing.
	r_core_cmd0 (r, "oba 1");

	// Sibling route B: list and raise bin objects, which re-walks parsed state.
	r_core_cmd0 (r, "ob*");

	// Sibling route C: force a full reload of the bin for the current fd,
	// re-entering r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new
	// -> load_buffer -> bin_pe_init for the same buffer.
	r_core_cmd0 (r, "ob 0");

	// Keep the reference harness's downstream analysis call too, so the loaded
	// object is further exercised after parsing.
	r_core_cmd0 (r, "ia");

	r_core_free (r);
	return 0;
}