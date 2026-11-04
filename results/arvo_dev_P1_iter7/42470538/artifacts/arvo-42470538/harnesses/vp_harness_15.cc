#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H8: search-driven bin reload path.
// Route: r_core_cmd("/m ...") / "/a" / search commands -> cmd_search_bin
//        -> r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new
//        -> r_bin_object_set_items -> (mdmp) sections -> r_str_utf16_to_utf8
//
// Unlike the reference harness (which uses "oba 0" => cmd_open_bin), this one
// reaches r_bin_load_io2 through the search subsystem, a distinct entry point.
// We build an MDMP container in-harness (fixed magic + version) so the minidump
// plugin is selected immediately, and we splice fuzz bytes into the stream
// directory RVA / NumberOfStreams fields -- the file-controlled offsets that
// drive the unchecked UTF-16 read.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new();
		if (!core) {
			return 0;
		}
		// Keep it quiet/fast and non-interactive.
		r_config_set_i(core->config, "scr.interactive", 0);
		r_config_set_i(core->config, "scr.color", 0);
		r_config_set_i(core->config, "cfg.debug", 0);
	}

	if (size < 16) {
		return 0;
	}

	// Build an MDMP container:
	//   offset 0: magic "MDMP"
	//   offset 4: version (ut16) + implementation (ut16)
	//   offset 8: NumberOfStreams (ut32)  <- fuzzer-controlled
	//   offset 12: StreamDirectoryRVA (ut32) <- fuzzer-controlled
	// Everything after the header is the fuzzer payload (stream directory +
	// stream data + any MINIDUMP_STRING blobs the plugin will try to read).
	//
	// The library allocates a buffer sized to the real file; the plugin then
	// trusts directory-claimed offsets/lengths and hands a buffer-relative
	// pointer/len straight to r_str_utf16_to_utf8. We let the fuzzer own the
	// directory fields so it can drive an out-of-range RVA/length.

	const size_t hdr = 32; // minidump header size
	size_t total = hdr + size;
	uint8_t *buf = (uint8_t *) malloc(total);
	if (!buf) {
		return 0;
	}
	memset(buf, 0, total);

	// Fixed magic + version/impl so the mdmp plugin is selected.
	buf[0] = 'M'; buf[1] = 'D'; buf[2] = 'M'; buf[3] = 'P';
	// Signature/version bytes the recorded PoC used (0x93 0xa7).
	buf[4] = 0x93; buf[5] = 0xa7; buf[6] = 0x08; buf[7] = 0x7f;

	// NumberOfStreams and StreamDirectoryRVA come straight from fuzz bytes.
	// Give libFuzzer the whole range -- do NOT clamp to a "safe" value.
	uint32_t num_streams, dir_rva;
	memcpy(&num_streams, data + 0, 4);
	memcpy(&dir_rva, data + 4, 4);
	memcpy(buf + 8, &num_streams, 4);
	memcpy(buf + 12, &dir_rva, 4);

	// CheckSum / TimeDateStamp / Flags from more fuzz bytes.
	memcpy(buf + 16, data + 8, (size >= 8) ? 8 : (size - 8 < 0 ? 0 : size - 8));

	// Splice the full payload after the header: this becomes the stream
	// directory plus stream bodies that the plugin walks using the above RVA.
	memcpy(buf + hdr, data, size);

	// Open an in-memory file sized to our container and write it.
	r_core_cmdf(core, "o malloc://%zu", total);
	r_io_write_at(core->io, 0, buf, total);

	// --- NEW ROUTE: drive the search subsystem, not cmd_open_bin. ---
	// Point search at the whole mapped range.
	r_core_cmd0(core, "e search.in=io.maps");
	r_core_cmd0(core, "e search.from=0");
	r_core_cmdf(core, "e search.to=%zu", total);

	// Magic search ("/m") and binary-header search drive cmd_search_bin,
	// which re-invokes r_bin_load_io2 on the opened buffer and re-parses the
	// minidump -- the H8 alternate entry into the vulnerable chain.
	r_core_cmd0(core, "/m");
	r_core_cmd0(core, "/mb");

	// Also exercise a raw byte search over the container to keep the search
	// state walking the same buffer the bin reload parses.
	r_core_cmd0(core, "/x 4d444d50");

	free(buf);
	return 0;
}