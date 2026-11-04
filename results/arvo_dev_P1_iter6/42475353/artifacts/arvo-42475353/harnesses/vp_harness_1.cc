#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: Pe32_r_bin_pe_new_buf
//
// Root cause: bin_pe_get_certificate trusts
//   data_directory[SECURITY].Size and computes `size - 8` as the
//   r_buf_read length. For 1 <= Size < 8 the subtraction underflows a
//   size_t that is interpreted as a negative int, hitting the
//   negative-size-param in r_buf_read.
//
// This harness builds a minimal PE32 container in-harness so the fuzzer
// starts inside the PE32 dialect, and lets the mutator vary the SECURITY
// data-directory Size/VirtualAddress fields (carved from the fuzz bytes,
// NOT clamped) around the 0/8 boundary. The resulting buffer is driven
// through the public bin API via the core 'oba' command path, which calls
// r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new ->
// load_buffer -> Pe32_r_bin_pe_new_buf -> bin_pe_init ->
// bin_pe_get_certificate.
//
// The reference harness feeds (data,size) to a malloc:// device and runs
// bin loading commands; we preserve that bytes-to-API mapping so the
// recorded PoC remains a valid seed, but we additionally splice the
// controlling PE fields so mutation can explore around the assumption.

static inline void w16(uint8_t *p, uint16_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
}
static inline void w32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

// Build a minimal PE32 image. The SECURITY (entry 4) data-directory
// Size and VirtualAddress are taken from the fuzz bytes verbatim.
// Returns a malloc'd buffer (caller frees) and sets *out_len.
static uint8_t *build_pe32(const uint8_t *data, size_t size, size_t *out_len) {
	// Carve the controlling fields from the front of the input.
	// Leave the full range available to the fuzzer (no clamping).
	uint32_t sec_size = 0;
	uint32_t sec_vaddr = 0;
	if (size >= 4) {
		sec_size = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
			((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
	}
	if (size >= 8) {
		sec_vaddr = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
			((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
	}

	// Layout:
	//   0x00 : DOS header (MZ, e_lfanew at 0x3c -> 0x40)
	//   0x40 : "PE\0\0"
	//   0x44 : IMAGE_FILE_HEADER (20 bytes)
	//   0x58 : IMAGE_OPTIONAL_HEADER32 (up to data dirs)
	//          data dirs follow; we want at least 5 entries (index 4 = SECURITY)
	//   then : trailing payload (remaining fuzz bytes)
	const size_t dos_sz = 0x40;
	const size_t sig_sz = 4;
	const size_t file_hdr_sz = 20;
	// Optional header standard+windows fields up to DataDirectory.
	// For PE32, DataDirectory starts at offset 96 within the optional header.
	const size_t opt_before_dirs = 96;
	const uint16_t num_dirs = 6;           // enough to include index 4
	const size_t dirs_sz = (size_t)num_dirs * 8;
	const size_t opt_hdr_sz = opt_before_dirs + dirs_sz;

	// Keep room for a payload region that VirtualAddress can point into.
	size_t payload_sz = 256;
	size_t header_total = dos_sz + sig_sz + file_hdr_sz + opt_hdr_sz;
	size_t total = header_total + payload_sz;

	uint8_t *buf = (uint8_t *)calloc(1, total);
	if (!buf) {
		return NULL;
	}

	// DOS header
	buf[0] = 'M';
	buf[1] = 'Z';
	w32(buf + 0x3c, (uint32_t)dos_sz); // e_lfanew -> 0x40

	uint8_t *pe = buf + dos_sz;
	pe[0] = 'P';
	pe[1] = 'E';
	pe[2] = 0;
	pe[3] = 0;

	// IMAGE_FILE_HEADER
	uint8_t *fh = pe + sig_sz;
	w16(fh + 0, 0x14c);                      // Machine = IMAGE_FILE_MACHINE_I386
	w16(fh + 2, 0);                          // NumberOfSections = 0
	w32(fh + 4, 0);                          // TimeDateStamp
	w32(fh + 8, 0);                          // PointerToSymbolTable
	w32(fh + 12, 0);                         // NumberOfSymbols
	w16(fh + 16, (uint16_t)opt_hdr_sz);      // SizeOfOptionalHeader
	w16(fh + 18, 0x0102);                    // Characteristics (executable)

	// IMAGE_OPTIONAL_HEADER32
	uint8_t *oh = fh + file_hdr_sz;
	w16(oh + 0, 0x10b);                      // Magic = PE32
	// Most other fields can stay zero; set NumberOfRvaAndSizes so the
	// data directory array is considered populated.
	w32(oh + 92, num_dirs);                  // NumberOfRvaAndSizes

	// DataDirectory array begins at oh + 96.
	uint8_t *dirs = oh + opt_before_dirs;
	// SECURITY is index 4. Each entry: VirtualAddress(4) + Size(4).
	uint8_t *sec = dirs + 4 * 8;
	w32(sec + 0, sec_vaddr);                 // fuzzer-controlled
	w32(sec + 4, sec_size);                  // fuzzer-controlled (the trusted length)

	// Copy any remaining fuzz bytes into the trailing payload so that a
	// VirtualAddress pointing into the file has real content, and so
	// mutations of the body still reach the parser.
	if (size > 8) {
		size_t extra = size - 8;
		if (extra > payload_sz) {
			extra = payload_sz;
		}
		memcpy(buf + header_total, data + 8, extra);
	}

	*out_len = total;
	return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	size_t pe_len = 0;
	uint8_t *pe = build_pe32(data, size, &pe_len);
	if (!pe) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		free(pe);
		return 0;
	}

	// Same bytes-to-API mapping as the reference harness: open an
	// in-memory device and write the (constructed) buffer into it, then
	// drive bin loading through the core command path, which reaches
	// r_bin_open_io -> ... -> Pe32_r_bin_pe_new_buf.
	r_core_cmdf(core, "o malloc://%d", (int)pe_len);
	r_io_write_at(core->io, 0, pe, pe_len);

	// 'oba 0' loads bin info from fd 0 -> cmd_open_bin -> r_bin_open_io.
	r_core_cmd0(core, "oba 0");

	r_core_free(core);
	free(pe);
	return 0;
}