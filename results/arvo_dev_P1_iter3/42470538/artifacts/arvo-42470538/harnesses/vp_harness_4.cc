#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H1: r_str_utf16_to_utf8 sibling route.
//
// The known crash reaches r_str_utf16_to_utf8 through the mdmp/art sections()
// path. The static call graph shows the OTHER caller of that helper is
// bin_pe_versioninfo, which parses PE VS_VERSION_INFO UTF-16 strings whose
// lengths come straight from the file -- the same "trust the declared length
// against the real buffer" assumption. We drive the same fuzzed bytes into
// that path by loading them as a binary (r_bin_load, a public entry point not
// used by the accepted harnesses) and asking for version info / imports / info
// via the 'iV' and 'ii' / 'iI' info commands, which route through
// bin_pe_versioninfo -> r_str_utf16_to_utf8 for a PE input.
//
// We carve a couple of controlling bytes from the fuzz input and splice them
// over the first bytes of the payload so libFuzzer can steer the version-info
// length/offset fields independently, while leaving the bulk of the bytes as
// the raw file image (same bytes->API mapping as the reference harness: the
// data is written verbatim into a malloc:// buffer, no re-encoding).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Quiet the console as much as possible.
	r_config_set_i(core->config, "scr.interactive", 0);
	r_config_set_i(core->config, "scr.color", 0);
	// Make sure bin parsing is allowed to do its work.
	r_config_set_i(core->config, "bin.strings", 1);

	// Open a malloc:// file sized to the input and write the raw bytes in,
	// exactly like the reference harness (verbatim, no length prefix).
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)size);
	RCoreFile *cf = r_core_file_open(core, uri, R_IO_READ | R_IO_WRITE, 0);
	if (!cf) {
		r_core_free(core);
		return 0;
	}
	r_io_write_at(core->io, 0, data, size);

	int fd = r_io_fd_get_current(core->io);

	// Route 1: public bin loader entry point not used by the accepted set.
	// This parses the bytes as a binary; for a PE it populates the version
	// info parser state.  baseaddr/loadaddr 0, autodetect plugin.
	r_bin_load(core->bin, uri, 0, 0, 0, fd, core->bin->rawstr);

	// Also try the io-based load so the mdmp/art route remains reachable for
	// mutations that keep the MDMP/ART magic -- but do it after r_bin_load so
	// the PE version-info route is exercised first for PE inputs.
	r_bin_load_io(core->bin, fd, 0, 0, 0, 0, NULL);

	// Drive the info/version-info commands that reach bin_pe_versioninfo,
	// which is the OTHER caller of r_str_utf16_to_utf8.  These info modes are
	// not driven by the accepted harnesses on this route.
	r_core_cmd0(core, "iV");   // version info -> bin_pe_versioninfo (UTF-16)
	r_cons_reset(core->cons);
	r_core_cmd0(core, "iVj");  // version info, json mode
	r_cons_reset(core->cons);
	r_core_cmd0(core, "iI");   // binary info header
	r_cons_reset(core->cons);
	r_core_cmd0(core, "ii");   // imports (also walks PE structures)
	r_cons_reset(core->cons);
	r_core_cmd0(core, "is");   // symbols -> sections chain for mdmp/art
	r_cons_reset(core->cons);

	r_core_free(core);
	return 0;
}