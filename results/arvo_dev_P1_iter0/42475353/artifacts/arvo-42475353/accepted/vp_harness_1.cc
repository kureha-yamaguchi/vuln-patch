#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// Harness probing the root cause of the PE certificate negative-size-param
// crash: bin_pe_get_certificate() reads `size - 8` bytes into a buffer sized
// `size` where `size` is attacker-controlled from the SECURITY data directory.
// When that Size field is < 8, `size - 8` underflows to a huge value passed
// into r_buf_read as a size_t -> negative-size-param.
//
// The reference harness drives the generic "oba 0" / "ia" path. Here we keep
// the SAME bytes->API mapping (malloc:// + write_at), anchoring the recorded
// PoC, then diverge by driving the parsed buffer through several distinct
// public entry points that each re-reach r_bin_open_io / bin_pe_init, so the
// fuzzer can explore sibling paths into the certificate parser.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1 || size > (1 << 20)) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Keep the reference harness's byte->API mapping exactly: the PoC bytes
	// become the backing store of a malloc:// file, written verbatim.
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, size);

	// Anchor path #1: the original "oba 0" route into cmd_open_bin ->
	// r_bin_open_io -> r_bin_file_new_from_bytes -> bin_pe_init ->
	// bin_pe_get_certificate -> r_buf_read.
	r_core_cmd0 (core, "oba 0");

	// Explore: run analysis on the (possibly) parsed PE, like reference.
	r_core_cmd0 (core, "ia");

	// Sibling path #2: "ob" variants re-raise / re-open bin objects, driving
	// cmd_open_bin through additional branches that lead back to r_bin_open_io.
	r_core_cmd0 (core, "oba 0 0");
	r_core_cmd0 (core, "ob*");

	// Sibling path #3: explicit bin reload for the current fd. This reaches
	// r_bin_reload -> r_bin_open_io -> ... -> bin_pe_init a second time,
	// re-entering the certificate parser on the same bytes.
	{
		int fd = r_io_fd_get_current (core->io);
		if (fd >= 0) {
			r_bin_reload (core->bin, fd, 0);
		}
	}

	// Sibling path #4: direct public r_bin_open_io with a fresh RBinOptions,
	// forcing the PE plugin by name, bypassing the generic autodetect route so
	// we reach Pe32_r_bin_pe_new_buf on a distinct call path.
	{
		int fd = r_io_fd_get_current (core->io);
		if (fd >= 0) {
			RBinOptions opt;
			r_bin_options_init (&opt, fd, 0, 0, core->bin->rawstr);
			opt.pluginname = (char *)"pe";
			r_bin_open_io (core->bin, &opt);
		}
	}

	// Sibling path #5: dump certificate-related info, forcing lazy parsing /
	// re-walk of signature structures if any survived the above.
	r_core_cmd0 (core, "iC");
	r_core_cmd0 (core, "ic");

	r_core_free (core);
	return 0;
}