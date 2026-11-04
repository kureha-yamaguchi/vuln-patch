#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

static void wr16(ut8 *p, ut16 v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void wr32(ut8 *p, ut32 v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

// Load a byte buffer as the current core file and drive it through
// r_core_bin_load (-> r_core_file_do_load_for_io_plugin -> r_bin_open_io
// -> r_bin_file_new_from_bytes -> r_bin_object_new -> PE load_buffer
// -> bin_pe_init -> bin_pe_get_certificate -> r_buf_read).
static void load_via_core_bin_load(const uint8_t *buf, size_t n) {
	if (n < 1 || n > 0x7fffffff) {
		return;
	}
	RCore *r = r_core_new ();
	if (!r) {
		return;
	}
	r_core_cmdf (r, "o malloc://%d", (int)n);
	r_io_write_at (r->io, 0, buf, (int)n);
	r_core_bin_load (r, NULL, 0);
	r_core_cmd0 (r, "iI");
	r_core_free (r);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 2 || size > (1 << 20)) {
		return 0;
	}

	// Pass 1: raw bytes exactly as the reference harness maps them,
	// but loaded through r_core_bin_load instead of "oba".
	load_via_core_bin_load (data, size);

	// Pass 2: synthesized PE32 container; fuzzer owns the SECURITY
	// data-directory Size / VirtualAddress (full range, no clamping).
	if (size < 6) {
		return 0;
	}
	ut32 sec_size = (ut32)data[0] | ((ut32)data[1] << 8) | ((ut32)data[2] << 16) | ((ut32)data[3] << 24);
	ut32 sec_vaddr = (ut32)data[4] | ((ut32)data[5] << 8);
	const uint8_t *payload = data + 6;
	size_t plen = size - 6;
	if (plen > 0x10000) {
		plen = 0x10000;
	}

	const size_t hdr = 0x400;
	size_t total = hdr + plen;
	ut8 *pe = (ut8 *)calloc (1, total);
	if (!pe) {
		return 0;
	}
	// DOS header
	pe[0] = 'M'; pe[1] = 'Z';
	wr32 (pe + 0x3c, 0x40);
	// NT signature
	ut8 *nt = pe + 0x40;
	nt[0] = 'P'; nt[1] = 'E'; nt[2] = 0; nt[3] = 0;
	// IMAGE_FILE_HEADER
	ut8 *fh = nt + 4;
	wr16 (fh + 0, 0x14c);   // Machine i386
	wr16 (fh + 2, 1);       // NumberOfSections
	wr16 (fh + 16, 0xE0);   // SizeOfOptionalHeader
	wr16 (fh + 18, 0x102);  // Characteristics
	// IMAGE_OPTIONAL_HEADER32
	ut8 *oh = fh + 20;
	wr16 (oh + 0, 0x10b);       // Magic PE32
	wr32 (oh + 16, 0x1000);     // AddressOfEntryPoint
	wr32 (oh + 28, 0x400000);   // ImageBase
	wr32 (oh + 32, 0x1000);     // SectionAlignment
	wr32 (oh + 36, 0x200);      // FileAlignment
	wr16 (oh + 40, 4);          // MajorOSVersion
	wr16 (oh + 48, 4);          // MajorSubsystemVersion
	wr32 (oh + 56, 0x2000);     // SizeOfImage
	wr32 (oh + 60, 0x200);      // SizeOfHeaders
	wr16 (oh + 68, 2);          // Subsystem GUI
	wr32 (oh + 92, 16);         // NumberOfRvaAndSizes
	// DataDirectory[4] = SECURITY (file offset + size)
	ut8 *dd = oh + 96;
	wr32 (dd + 4 * 8 + 0, sec_vaddr);
	wr32 (dd + 4 * 8 + 4, sec_size);
	// Section header
	ut8 *sh = oh + 0xE0;
	memcpy (sh, ".text", 5);
	wr32 (sh + 8, 0x1000);       // VirtualSize
	wr32 (sh + 12, 0x1000);      // VirtualAddress
	wr32 (sh + 16, 0x200);       // SizeOfRawData
	wr32 (sh + 20, 0x200);       // PointerToRawData
	wr32 (sh + 36, 0x60000020);  // Characteristics
	// Payload after headers
	if (plen) {
		memcpy (pe + hdr, payload, plen);
	}

	load_via_core_bin_load (pe, total);
	free (pe);
	return 0;
}