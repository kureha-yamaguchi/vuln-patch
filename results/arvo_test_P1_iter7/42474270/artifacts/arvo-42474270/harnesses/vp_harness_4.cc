#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H3: drive an ELFCLASS64 container through the io-plugin open path so the
// 64-bit ELF info()/compiler-extraction code is reached.
//
// Route differences from the reference harness:
//   - uses r_bin_reload (public entry into r_bin_open_io), a function not in
//     the accepted-harness call list, as a distinct route into the touched
//     region (r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new
//     -> r_bin_object_set_items -> info).
//   - forces the ELFCLASS64 branch by overwriting e_ident[EI_CLASS]=2 in a
//     copy of the fuzz bytes, so mutations start inside the 64-bit dialect.
//
// The ANCHOR (reference byte-to-API mapping) is preserved: the raw (data,size)
// bytes are written verbatim into malloc:// and opened via "oba 0" + "ia",
// exactly as the reference harness does, so the recorded PoC still triggers.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// --- ANCHOR: exact reference mapping (keeps the PoC valid) ---
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	// --- EXPLORE: force ELFCLASS64 and open it via a different public route ---
	// Build an ELF64 variant from the fuzzed bytes: keep the ELF magic, set
	// e_ident[EI_CLASS]=2 (ELFCLASS64), leave section header fields (e_shoff,
	// e_shnum, sh_offset, sh_size of .comment) to the fuzzer by splicing the
	// remaining fuzz bytes unchanged. This drives the 64-bit info path.
	if (size >= 64) {
		uint8_t *buf = (uint8_t *)malloc(size);
		if (buf) {
			memcpy(buf, data, size);
			// ELF magic
			buf[0] = 0x7f;
			buf[1] = 'E';
			buf[2] = 'L';
			buf[3] = 'F';
			// EI_CLASS = ELFCLASS64
			buf[4] = 2;
			// EI_VERSION = 1
			buf[6] = 1;

			char uri[64];
			snprintf(uri, sizeof(uri), "malloc://%d", (int)size);
			RIODesc *desc = r_io_open_nomap(r->io, uri, R_PERM_RW, 0644);
			if (desc) {
				r_io_write_at(r->io, 0, buf, size);
				// r_bin_reload -> r_bin_open_io -> ... -> info (64-bit branch)
				r_bin_reload(r->bin, desc->fd, 0);
			}
			free(buf);
		}
	}

	r_core_free(r);
	return 0;
}