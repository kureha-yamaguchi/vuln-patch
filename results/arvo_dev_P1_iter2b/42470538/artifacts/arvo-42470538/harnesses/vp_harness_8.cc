#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// Sibling-route harness for the r_str_utf16_to_utf8 heap-buffer-overflow
// reached via the mdmp/art bin plugin "sections" path.
//
// Reference harness drove the bytes through:
//   o malloc://N ; write ; oba 0 ; ia
//
// This harness keeps the EXACT same byte->API mapping (malloc:// buffer +
// r_io_write_at, no prefix, no re-encoding) so the recorded PoC is still a
// valid seed, but opens a NEW ROUTE into the same region by using public
// entry points NOT called by any accepted harness:
//
//   - r_core_file_open()          (uncovered route-in, libr/core/cfile.c)
//   - r_bin_use_arch()            (uncovered route-in -> r_bin_object_new)
//   - r_bin_file_new_from_fd()    (uncovered route-in -> r_bin_object_new)
//   - r_cmd_call_long() via r_cmd (uncovered route-in -> r_cmd_call region)
//
// Each of these drives r_bin_object_new -> r_bin_object_set_items -> sections,
// the same call graph that reaches r_str_utf16_to_utf8, but through code paths
// the existing set never walked. On the fixed build (crash gone) the fuzzer
// then explores these new routes from the parsed state.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// ---- Anchor: identical byte->API mapping as the reference harness ----
	// Open a malloc:// backing of exactly `size` bytes and write the raw
	// fuzz bytes into it with no transformation. This makes the recorded
	// PoC a valid seed for this harness too.
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, size);

	// ---- New route #1: r_core_file_open on a malloc:// URI ----
	// This is a public entry point (libr/core/cfile.c:726) that no accepted
	// harness calls. It drives r_core_file_do_load_for_io_plugin ->
	// r_bin_load_io -> r_bin_file_new_from_bytes -> r_bin_object_new, a
	// different entry into the touched region than cmd_open_bin/oba.
	{
		char uri[160];
		snprintf (uri, sizeof (uri), "malloc://%d", (int)size);
		RCoreFile *cf = r_core_file_open (core, uri, R_IO_READ, 0);
		if (cf) {
			// Force bin parsing of the freshly opened file.
			r_core_bin_load (core, uri, UT64_MAX);
		}
	}

	// ---- Drive the anchored bin-parse so the PoC still reproduces first ----
	// Same route the reference harness takes to load bin from current fd.
	r_core_cmd0 (core, "oba 0");

	// ---- New route #2: r_bin_use_arch (uncovered route-in) ----
	// r_bin_use_arch -> r_bin_object_new -> r_bin_object_set_items -> sections.
	// Pull an arch/bits selector out of the first bytes so mutations vary it.
	{
		int fd = r_io_fd_get_current (core->io);
		if (fd >= 0) {
			ut8 b0 = data[0];
			const char *archs[] = { "x86", "arm", "ppc", "mips", "any" };
			const char *arch = archs[b0 % (sizeof (archs) / sizeof (archs[0]))];
			int bits = (data[1] & 1) ? 64 : 32;
			// Public API: libr/bin/bin.c:1039, not called by any harness.
			r_bin_use_arch (core->bin, arch, bits, NULL);
		}
	}

	// ---- New route #3: r_bin_file_new_from_fd (uncovered route-in) ----
	// Directly build a bin file from the current io fd via the public
	// RBinFileOptions entry point (libr/bin/bfile.c:416). This reaches
	// r_bin_object_new along a path distinct from r_bin_load_io2.
	{
		int fd = r_io_fd_get_current (core->io);
		if (fd >= 0) {
			RBinFileOptions opt;
			memset (&opt, 0, sizeof (opt));
			opt.rawstr = (data[0] & 1);
			opt.fd = fd;
			opt.baseaddr = 0;
			opt.loadaddr = 0;
			opt.sz = size;
			opt.xtr_idx = 0;
			opt.pluginname = NULL;
			r_bin_file_new_from_fd (core->bin, fd, &opt);
		}
	}

	// ---- New route #4: r_cmd_call_long (uncovered route-in) ----
	// r_cmd_call_long -> r_cmd_call, a sibling command-dispatch path that
	// no accepted harness exercises. Build a command from the input tail so
	// mutation can steer it into bin-info / section printing commands that
	// walk the same parsed object (and thus the versioninfo/utf16 path).
	if (core->rcmd) {
		static const char *cmds[] = {
			"iV",   // versioninfo -> bin_pe_versioninfo -> r_str_utf16_to_utf8
			"iS",   // sections
			"is",   // symbols
			"ia",   // all
			"ic",   // classes
			"i",    // info
		};
		ut8 sel = data[size - 1];
		const char *c = cmds[sel % (sizeof (cmds) / sizeof (cmds[0]))];
		r_cmd_call_long (core->rcmd, c);
	}

	// ---- Also walk the version-info path directly via the command API ----
	// iV routes through bin_pe_versioninfo -> r_str_utf16_to_utf8, the
	// direct caller of the crashing function per the call graph.
	r_core_cmd0 (core, "iV");

	r_core_free (core);
	return 0;
}