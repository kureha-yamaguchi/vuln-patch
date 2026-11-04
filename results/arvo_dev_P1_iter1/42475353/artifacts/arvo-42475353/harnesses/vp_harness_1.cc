#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Root cause: bin_pe_get_certificate() reads the PE SECURITY data-directory
// using a size taken straight from the file and computes r_buf_read_at(..,
// size - 8) without validating that size >= 8. When size is in {1..7} the
// subtraction underflows to a huge/negative length that eventually reaches
// r_buf_read() with a negative-size memset. The crash is reached through
// r_bin_open_io() -> r_bin_file_new_from_bytes() -> ... -> bin_pe_init() ->
// bin_pe_get_certificate(). The public route in is loading a buffer as a PE
// bin and running bin-level analysis, exactly like the reference harness but
// explicitly forcing the PE plugin path and re-entering the load repeatedly to
// probe sibling violations of the same unchecked-size assumption.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Keep the reference harness's bytes-to-API mapping: raw (data,size)
	// written into a malloc:// buffer, no re-encoding, no length prefix.
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, size);

	// Anchor: drive the same parsed state into the PE certificate path.
	// "oba 0" rebinds the current fd as a bin at offset 0 -> r_bin_open_io
	// -> r_bin_file_new_from_bytes -> r_bin_object_new -> load_buffer ->
	// Pe32_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate.
	r_core_cmd0 (core, "oba 0");

	// Explore: exercise several bin-level analysis/listing commands that walk
	// the just-parsed PE object, re-entering the cert/bin init paths and other
	// r_buf_read consumers around the same root cause.
	r_core_cmd0 (core, "ia");
	r_core_cmd0 (core, "iH");  // headers (dumps cert / data directories)
	r_core_cmd0 (core, "iC");  // signature / certificate info
	r_core_cmd0 (core, "ii");  // imports
	r_core_cmd0 (core, "iS");  // sections

	// Re-entrant use: force the PE plugin explicitly and reload, driving
	// r_bin_open_io again with a different plugin-name path through the same
	// unchecked certificate-size computation.
	r_core_cmd0 (core, "ob pe 0");
	r_core_cmd0 (core, "iC");

	// Sibling entry point: reload the bin from the current fd (r_bin_reload
	// -> r_bin_open_io) to re-walk bin_pe_init a second time.
	if (core->bin && core->io) {
		int fd = r_io_fd_get_current (core->io);
		if (fd >= 0) {
			r_bin_reload (core->bin, fd, 0);
			r_core_cmd0 (core, "iC");
		}
	}

	r_core_free (core);
	return 0;
}