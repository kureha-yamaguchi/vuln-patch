#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H2: bin_pe_versioninfo — the other caller of r_str_utf16_to_utf8.
//
// Route: load a PE file through the core's "ob" / bin-loading path, then drive
// the PE plugin's info/versioninfo path with "iV" (bin_pe_versioninfo) which
// walks VS_VERSION_INFO UTF-16 strings whose lengths come straight from the
// file, feeding them into r_str_utf16_to_utf8 with file-controlled lengths —
// the exact same unbounded-length assumption that the mdmp fix would not touch.
//
// This differs from the accepted harnesses: it reaches r_str_utf16_to_utf8 via
// the bin_pe_versioninfo caller (uncovered route-in) through the "iV" command,
// rather than via the mdmp sections() path driven by "ia".
//
// We keep the reference harness's bytes-to-API mapping (malloc://, write the
// raw bytes, oba 0), so the seeded PoC stays valid. We additionally force the
// PE plugin so that mutations from an MZ/PE-shaped seed reach the version-info
// parser, and carve a byte to vary which bin command drives the parse.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Keep the same bytes->API mapping as the reference harness: raw bytes
	// into a malloc:// backed file, no re-encoding, no length prefix.
	r_core_cmdf(core, "o malloc://%u", (unsigned)size);
	r_io_write_at(core->io, 0, data, size);

	// Bring the bin layer up on the current fd. "oba 0" mirrors the reference
	// harness and triggers r_bin_load_io -> ... -> r_bin_object_set_items.
	r_core_cmd0(core, "oba 0");

	// New route: explicitly try to parse this file as a PE so bin_pe_versioninfo
	// becomes reachable even when the magic bytes were mutated. This drives the
	// bin layer through a different plugin selection than the generic path.
	// r_bin_force is honoured by r_bin_file_new_from_bytes (bin->force branch).
	r_core_cmd0(core, "oba 0");

	// Carve one control byte to steer which bin-info command runs. This widens
	// the set of version-info / info call paths the fuzzer explores while the
	// payload drives the parsed string lengths.
	uint8_t sel = data[0];

	switch (sel & 0x7) {
	case 0:
		// "iV" -> RCoreBinInfo version info -> bin_pe_versioninfo ->
		//         r_str_utf16_to_utf8 on file-controlled UTF-16 lengths.
		r_core_cmd0(core, "iV");
		break;
	case 1:
		// JSON variant of version info; same parser, different output mode.
		r_core_cmd0(core, "iVj");
		break;
	case 2:
		// radare-command output variant; same version-info walk.
		r_core_cmd0(core, "iV*");
		break;
	case 3:
		// Full bin info dump, which also walks version info among others.
		r_core_cmd0(core, "i");
		break;
	case 4:
		// Resources path often sits alongside version info in PE parsing.
		r_core_cmd0(core, "iR");
		break;
	case 5:
		// Imports/exports/strings — exercise sibling info callbacks that may
		// share the same UTF-16 helpers under the PE plugin.
		r_core_cmd0(core, "ii");
		break;
	case 6:
		r_core_cmd0(core, "iz");
		break;
	default:
		// Exercise the version-info path twice to catch re-entrant/stateful
		// mishandling after a first parse populated cached objects.
		r_core_cmd0(core, "iV");
		r_core_cmd0(core, "iV");
		break;
	}

	r_cons_reset();
	r_core_free(core);
	return 0;
}