#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: drive r_str_utf16_to_utf8 through the PE/COFF VS_VERSIONINFO path.
//
// The root cause is that r_str_utf16_to_utf8 trusts a file-controlled
// (src, len_src) pair and overreads src beyond the real buffer. The mdmp
// sections() site is one caller; bin_pe_versioninfo is another, reached via
// "iV" / r_core_bin_info which extracts version info from a PE .rsrc section
// and feeds resource-derived UTF-16 lengths into r_str_utf16_to_utf8.
//
// We build a minimal PE container in the harness so the fuzzer starts inside
// the PE dialect, splice the fuzz bytes into the resource / version-info
// region (the length fields that drive len_src are fuzzer-owned), and ask the
// core to parse version info. The recorded mdmp PoC is still a valid seed:
// we also pass (data,size) through verbatim via "o malloc://" + write, so a
// seed that happens to be an mdmp still exercises the generic load path.

static RCore *g_core = NULL;

static void ensure_core(void) {
	if (!g_core) {
		g_core = r_core_new();
	}
}

// Append little-endian helpers into a growable byte buffer.
static void put8(RBuffer *b, ut8 v) { r_buf_append_bytes((RBuffer*)b, &v, 1); }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_core();
	if (!g_core) {
		return 0;
	}
	if (size < 8) {
		return 0;
	}

	RCore *core = g_core;

	// --- Build a PE container whose version-info region is fuzzer controlled ---
	//
	// We don't try to produce a perfectly valid PE; we just need enough header
	// bytes that the pe plugin is selected and walks the directory. The bytes
	// that matter for H2 are the UTF-16 length fields inside the version block,
	// which we carve directly from the fuzz input so the fuzzer owns len_src.

	// Carve a couple of controlling fields from the first bytes.
	ut16 u16len = (ut16)(data[0] | (data[1] << 8));          // fuzzer-owned length
	ut16 u16extra = (ut16)(data[2] | (data[3] << 8));        // fuzzer-owned length
	const uint8_t *payload = data + 4;
	size_t payload_sz = size - 4;

	// Assemble the synthetic PE into a RBuffer.
	RBuffer *pe = r_buf_new();
	if (!pe) {
		return 0;
	}

	// DOS header: "MZ" then pad; e_lfanew at offset 0x3c points to PE header.
	static const ut8 dos[0x40] = {
		'M','Z', 0x90,0x00, 0x03,0x00,0x00,0x00, 0x04,0x00,0x00,0x00,
		0xff,0xff,0x00,0x00, 0xb8,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
		0x40,0x00,0x00,0x00, 0,0,0,0, 0,0,0,0, 0,0,0,0,
		0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
		0x40,0x00,0x00,0x00 /* e_lfanew = 0x40 */ , 0,0,0,0,0,0,0,0,0,0,0,0
	};
	r_buf_append_bytes(pe, (ut8*)dos, sizeof(dos));

	// PE signature "PE\0\0" at 0x40.
	ut8 sig[4] = {'P','E',0,0};
	r_buf_append_bytes(pe, sig, 4);

	// COFF file header (20 bytes). Machine x86, 1 section.
	ut8 coff[20];
	memset(coff, 0, sizeof(coff));
	coff[0] = 0x4c; coff[1] = 0x01;       // Machine = 0x014c (i386)
	coff[2] = 0x01; coff[3] = 0x00;       // NumberOfSections = 1
	coff[16] = 0xe0; coff[17] = 0x00;     // SizeOfOptionalHeader = 0xe0
	coff[18] = 0x02; coff[19] = 0x01;     // Characteristics
	r_buf_append_bytes(pe, coff, sizeof(coff));

	// Splice in the rest of the fuzz input as the optional header + section +
	// resource payload. The pe plugin reads directory RVAs and sizes out of
	// these bytes; by handing the fuzzer the whole range we let it construct a
	// resource/version-info descriptor whose length fields overrun the buffer.
	// Prepend the fuzzer-owned length fields so they land where the version
	// block's wLength / wValueLength style fields are read.
	ut8 lenfields[4];
	lenfields[0] = (ut8)(u16len & 0xff);
	lenfields[1] = (ut8)(u16len >> 8);
	lenfields[2] = (ut8)(u16extra & 0xff);
	lenfields[3] = (ut8)(u16extra >> 8);
	r_buf_append_bytes(pe, lenfields, 4);

	if (payload_sz > 0) {
		r_buf_append_bytes(pe, (ut8*)payload, payload_sz);
	}

	// Get the raw bytes and feed them to the core as an in-memory file.
	ut64 pe_sz = r_buf_size(pe);
	const ut8 *pe_bytes = r_buf_buffer(pe);
	if (pe_bytes && pe_sz > 0) {
		r_core_cmdf(core, "o malloc://%" PFMT64u, pe_sz);
		r_io_write_at(core->io, 0, pe_bytes, pe_sz);
		r_core_cmd0(core, "oba 0");
		// Drive version-info extraction -> bin_pe_versioninfo -> r_str_utf16_to_utf8
		r_core_cmd0(core, "iV");
		r_core_cmd0(core, "iVj");
		r_core_cmd0(core, "iV*");
	}
	r_buf_free(pe);

	// --- Also exercise the generic load path with the raw fuzz input ---
	// Keeps the recorded PoC (an mdmp) a valid seed for this harness and opens
	// the shared r_bin_object_set_items -> sections/strings dispatch route.
	r_core_cmdf(core, "o malloc://%zu", size);
	r_io_write_at(core->io, 0, data, size);
	r_core_cmd0(core, "oba 0");
	r_core_cmd0(core, "iV");
	r_core_cmd0(core, "ia");

	// Clean up opened files to keep per-input state small/fast, but keep the
	// core itself alive across runs (library owns it).
	r_core_cmd0(core, "o-*");

	return 0;
}