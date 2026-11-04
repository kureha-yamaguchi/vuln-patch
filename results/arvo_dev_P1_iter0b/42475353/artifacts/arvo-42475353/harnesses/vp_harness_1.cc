#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// Root cause: bin_pe_get_certificate() trusts the PE SECURITY data directory
// Size field. It allocates calloc(1, size) but then reads size-8 bytes via
// r_buf_read_at(). When size < 8, "size - 8" underflows to a huge/negative
// size_t that flows into r_buf_read() -> buf_read() as a negative-size param.
// The vaddr+size>bin->size guard checks totals but not the relationship
// between size and the fixed 8-byte header skip, so any PE whose SECURITY
// directory has a nonzero Size smaller than 8 (or where vaddr+8 overflows,
// etc.) violates the same assumption.
//
// To reach it we must drive a PE buffer through r_bin_open_io() ->
// r_bin_file_new_from_bytes() -> r_bin_object_new() -> load_buffer ->
// Pe32_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate.
//
// The reference harness maps (data,size) 1:1 into a malloc:// io buffer and
// then runs "oba 0" which lands in cmd_open_bin -> r_bin_open_io. We keep
// that exact mapping (the recorded PoC is a valid seed), and EXPLORE by
// driving the same parsed state through several additional bin/open entry
// points and re-entrant opens that all funnel into the same certificate
// parsing path along routes the generic target does not exercise.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > (1 << 20)) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Keep output quiet/deterministic.
	r_config_set_i (core->config, "scr.interactive", 0);
	r_config_set_i (core->config, "scr.color", 0);
	r_config_set_i (core->config, "bin.cache", 0);

	// --- ANCHOR: same bytes-to-API mapping as the reference harness. ---
	// malloc:// buffer sized exactly to the input, then overwrite it.
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, (const ut8 *)data, (ut64)size);

	// Primary path (reference): cmd_open_bin("oba 0") -> r_bin_open_io ->
	// r_bin_file_new_from_bytes -> r_bin_object_new -> load_buffer ->
	// Pe32_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate ->
	// r_buf_read_at -> r_buf_read.
	r_core_cmd0 (core, "oba 0");

	// EXPLORE 1: re-run certificate / bin info parsing through "ia" and
	// related info commands, which walk the already-parsed PE object.
	r_core_cmd0 (core, "ia");
	r_core_cmd0 (core, "ic");   // certificate info
	r_core_cmd0 (core, "iC");   // signature / cms
	r_core_cmd0 (core, "ii");   // imports
	r_core_cmd0 (core, "iE");   // exports

	// EXPLORE 2: force a reload of the bin from the same fd. This drives a
	// second, independent trip through r_bin_open_io / r_bin_file_new_from_bytes
	// (the "obb"/"ob" re-entrant open path), re-parsing the certificate.
	{
		int fd = r_io_fd_get_current (core->io);
		if (fd >= 0) {
			r_bin_reload (core->bin, fd, 0);
		}
	}

	// EXPLORE 3: open the same buffer through a fresh RBinOptions directly
	// against r_bin_open_io with a different base/load address. Same parsed
	// state, different route in that cmd_open_bin's generic path does not take.
	{
		int fd = r_io_fd_get_current (core->io);
		if (fd >= 0) {
			RBinOptions opt;
			r_bin_options_init (&opt, fd, 0, 0, core->bin->rawstr);
			opt.sz = (ut64)size;
			r_bin_open_io (core->bin, &opt);
		}
	}

	// EXPLORE 4: force PE plugin selection explicitly via r_bin_open with a
	// pluginname, so get_plugin() cannot fall back to a non-PE handler and we
	// stay on the Pe32_r_bin_pe_new_buf -> bin_pe_get_certificate path even
	// when the DOS stub is ambiguous (the PoC starts "MZ" then "ELF").
	{
		RBinOptions opt;
		r_bin_options_init (&opt, r_io_fd_get_current (core->io), 0, 0,
			core->bin->rawstr);
		opt.pluginname = (char *)"pe";
		opt.sz = (ut64)size;
		r_bin_open_io (core->bin, &opt);
	}

	r_core_free (core);
	return 0;
}