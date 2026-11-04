#include <stdio.h>
#include <r_core.h>

// Root cause: bin_pe_get_certificate() computes
//   size = data_directory[SECURITY].Size   (attacker-controlled, ut64)
// then calls r_buf_read_at(bin->b, vaddr + 8, data, size - 8).
// When size < 8 (but != 0), size - 8 underflows into a huge/negative
// length that reaches r_buf_read() -> memset with negative-size-param.
// The vaddr bounds check (vaddr+size > bin->size) does NOT validate the
// size-8 subtraction, so any PE whose SECURITY directory has 0 < Size < 8
// (and a valid-looking vaddr) triggers the same fault.
//
// This harness drives a PE buffer straight into r_bin_open_io ->
// r_bin_file_new_from_bytes -> r_bin_object_new -> load_buffer ->
// Pe32_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate,
// using the "oba 0" route that the reference harness used for the PoC,
// so the recorded PoC remains a valid seed. We then diverge by exercising
// additional reload / re-open paths into the same region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Map the fuzz bytes into an io buffer exactly as the PoC expects.
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, size);

	// Anchor: the exact route the recorded PoC took into bin_pe_init /
	// bin_pe_get_certificate. "oba 0" -> cmd_open_bin -> r_bin_open_io ->
	// r_bin_file_new_from_bytes -> r_bin_object_new -> load_buffer ->
	// Pe32_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate ->
	// r_buf_read_at -> r_buf_read.
	r_core_cmd0 (core, "oba 0");

	// Explore sibling routes into r_bin_open_io / object re-parse that the
	// reference harness never drove, re-walking the same certificate code.
	r_core_cmd0 (core, "ob");          // r_core_bin_list on current bins
	r_core_cmd0 (core, "obr 0");       // rebase / reload path
	r_core_cmd0 (core, "ob*");         // enumerate bin objects

	// Reload the same io fd through the bin layer again: r_bin_reload ->
	// r_bin_open_io re-parses the PE and re-enters bin_pe_get_certificate.
	int fd = r_io_fd_get_current (core->io);
	if (fd >= 0) {
		r_bin_reload (core->bin, fd, 0);
	}

	// Touch the info path that reads back the parsed object.
	r_core_cmd0 (core, "ia");

	r_core_free (core);
	return 0;
}