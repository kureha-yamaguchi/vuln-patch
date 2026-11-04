#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H6: reach r_buf_read via the wasm plugin's check_bytes_buf + section parsing,
// a different bin-plugin entry point than the PoC's PE path. The wasm plugin
// reads LEB-encoded section sizes that become r_buf_read lengths, exercising
// the same unhardened callee along a route the PE fix cannot have hardened.
//
// ANCHOR: we keep the reference harness byte->API mapping intact first
// (o malloc://, write, oba 0, ia) so the recorded PoC still reproduces the
// known crash immediately. Then we EXPLORE the wasm route by synthesizing a
// WASM container whose section size bytes are owned by the fuzzer, forcing the
// wasm plugin so check_bytes_buf and subsequent section parsing run.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// ---- ANCHOR: identical byte-to-API mapping as the reference harness ----
	r_core_cmdf(core, "o malloc://%d", (int)size);
	r_io_write_at(core->io, 0, data, size);
	r_core_cmd0(core, "oba 0");
	r_core_cmd0(core, "ia");

	// ---- EXPLORE: drive the SAME bytes through the wasm plugin route ----
	// Build a minimal WASM container in-harness: 4-byte magic, 4-byte version,
	// then one or more sections whose id + size LEB come straight from the
	// fuzz bytes. The section size LEB becomes a read length inside the wasm
	// plugin -> r_buf_read, which never validates len for negative/huge values.
	//
	// Layout of the synthesized buffer:
	//   "\0asm" | version(4) | [section id | size LEB | payload...] from fuzz
	{
		// \0asm magic + version 1
		static const ut8 wasm_hdr[8] = {
			0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
		};

		size_t total = sizeof(wasm_hdr) + size;
		ut8 *wbuf = (ut8 *)malloc(total);
		if (wbuf) {
			memcpy(wbuf, wasm_hdr, sizeof(wasm_hdr));
			// splice the fuzz bytes directly after the header: the fuzzer owns
			// every section id and LEB-encoded size that follows, so mutation
			// steers the read lengths that reach r_buf_read.
			memcpy(wbuf + sizeof(wasm_hdr), data, size);

			// Load this synthesized container via a fresh malloc:// fd and
			// force the wasm plugin explicitly so check_bytes_buf runs and the
			// generic PE/any plugin selection is bypassed.
			char uri[64];
			snprintf(uri, sizeof(uri), "malloc://%d", (int)total);
			RIODesc *desc = r_io_open(core->io, uri, R_PERM_RW, 0644);
			if (desc) {
				r_io_write_at(core->io, 0, wbuf, total);
				RBinOptions opt;
				r_bin_options_init(&opt, desc->fd, 0, 0, core->bin->rawstr);
				opt.pluginname = "wasm";
				// This is the H6 route: r_bin_open_io -> r_bin_file_new_from_bytes
				// -> r_bin_object_new -> load_buffer/load with the wasm plugin,
				// whose check_bytes_buf and section parsing call r_buf_read with
				// fuzz-controlled lengths.
				r_bin_open_io(core->bin, &opt);
				// trigger deeper parsing of the just-loaded wasm object
				r_core_cmd0(core, ".is*");
				r_io_desc_close(desc);
			}
			free(wbuf);
		}
	}

	r_core_free(core);
	return 0;
}