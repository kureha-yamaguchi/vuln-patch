#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H9: bin_pe_versioninfo — drive the PE object (parsed via the same
// bin_pe_init -> bin_pe_get_certificate path that underflows r_buf_read)
// into the info/version print path ("iV") so bin_pe_versioninfo walks the
// sdb built during PE parsing. New route: this set has never called
// r_core_bin_load / the "iV" version-info print mode, nor r_bin_reload.
//
// We keep the reference harness's byte-to-API mapping for the PoC:
//   o malloc://<size> ; r_io_write_at(0, data, size) ; load the bin.
// The PoC's own SECURITY-directory underflow still fires during parse,
// re-entering bin_pe_get_certificate -> r_buf_read exactly as the anchor
// requires, but we reach it through r_core_bin_load (a public entry point
// not used by any accepted harness) instead of "oba 0", and then exercise
// the versioninfo print path which no prior harness touched.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Keep per-input work small; bail on trivially short input.
	if (size < 4) {
		return 0;
	}

	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
		// Keep things non-interactive and avoid the unrelated line-cache
		// path (cb_linesto / r_core_lines_initcache) that a prior harness
		// stumbled into: do not touch lines.* / seek-driven stages.
		r_config_set_i (core->config, "scr.interactive", 0);
		r_config_set_i (core->config, "scr.color", 0);
		r_config_set_i (core->config, "bin.strings", 0);
	}

	// 1) Create a fresh in-memory file sized to the input and write the
	//    fuzz bytes verbatim — SAME byte-to-API mapping as the reference
	//    harness so the recorded PoC remains a valid seed.
	if (r_core_cmdf (core, "o malloc://%u", (unsigned)size) == -1) {
		return 0;
	}
	r_io_write_at (core->io, 0, data, size);

	// 2) Open/parse the bin via a public entry point NOT used by the
	//    accepted set: r_core_bin_load. This runs the full PE plugin
	//    load (bin_pe_init -> bin_pe_get_certificate -> r_buf_read),
	//    which is the anchored underflow site.
	r_core_bin_load (core, NULL, UT64_MAX);

	// Also exercise r_bin_reload (another uncovered region entry point)
	// against the current fd, re-driving the PE parse a second time so
	// the Pe32/Pe64 template instantiations both get reached.
	{
		RIODesc *desc = r_io_desc_get (core->io, core->io ? core->io->desc ? core->io->desc->fd : -1 : -1);
		(void)desc;
		if (core->io && core->io->desc) {
			r_bin_reload (core->bin, core->io->desc->fd, 0);
		}
	}

	// 3) New route into the region: the version-info print path
	//    (bin_pe_versioninfo), which walks the sdb produced during PE
	//    parsing and trusts file-derived version/stringtable/string
	//    counts — the H9 parallel site. No accepted harness drives "iV".
	r_core_cmd0 (core, "iV");
	r_core_cmd0 (core, "iVj");

	// Clean up the file list each round so state does not accumulate;
	// keep the RCore alive across inputs for speed.
	r_core_cmd0 (core, "o--");

	return 0;
}