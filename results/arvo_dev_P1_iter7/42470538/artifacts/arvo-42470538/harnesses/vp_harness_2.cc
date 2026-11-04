#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H2: drive r_str_utf16_to_utf8 through the PE versioninfo path.
// bin_pe_versioninfo() is the indexed caller of r_str_utf16_to_utf8,
// reached via the "iV" core command (r_core_bin_info -> versioninfo).
//
// We construct a minimal PE container (MZ + PE header + section table +
// a .rsrc section carrying a VS_VERSIONINFO-like block whose UTF-16
// string lengths are fuzzer-controlled) so the fuzzer starts inside the
// PE dialect, then feed the whole blob through the same malloc:// / oba
// load path as the reference harness, and finally invoke "iV".
//
// The fuzzer owns the resource/version lengths and string bytes, so a
// len_src larger than the mapped resource exercises the same unchecked
// src-length assumption in r_str_utf16_to_utf8 that the mdmp PoC hit.

static void init_once() {
	static bool done = false;
	if (!done) {
		done = true;
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	init_once();

	// Build a PE scaffold and splice fuzz bytes into the resource area.
	// Keep it small and fast.

	// Minimal DOS header (64 bytes), e_lfanew -> 0x40.
	// Then a PE header immediately after.
	static const uint8_t dos_stub[0x40] = {
		'M','Z', 0x90,0x00, 0x03,0x00,0x00,0x00,
		0x04,0x00,0x00,0x00, 0xFF,0xFF,0x00,0x00,
		0xB8,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
		0x40,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
		0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
		0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
		0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
		/* e_lfanew = 0x40 at offset 0x3C */
		0x40,0x00,0x00,0x00, 0x00,0x00,0x00,0x00
	};

	// We'll assemble: DOS(0x40) + PE sig(4) + COFF(20) + OptHdr(0xF0 PE32)
	// + 1 section header(40) + section data (the fuzz-controlled resource).
	// Keep the section a ".rsrc" so the PE plugin tries to walk resources.

	// Reserve a small header area; the remainder of our output is fuzz bytes.
	const uint8_t *payload = data;
	size_t payload_sz = size;

	// Total image buffer.
	// headers: 0x40 + 4 + 20 + 0xF0 + 40 = 0x40 + 0x108 = 0x148 roughly
	const uint32_t pe_off = 0x40;
	const uint32_t coff_off = pe_off + 4;
	const uint32_t opt_off = coff_off + 20;
	const uint16_t opt_size = 0xE0; // PE32 optional header size
	const uint32_t sect_hdr_off = opt_off + opt_size;
	const uint32_t sect_data_off = sect_hdr_off + 40;
	// Align section data file offset to 0x200 for realism.
	uint32_t data_off = (sect_data_off + 0x1FF) & ~0x1FFu;

	size_t total = data_off + payload_sz;
	if (total < data_off + 16) {
		total = data_off + 16; // minimum resource area
	}

	uint8_t *buf = (uint8_t *)calloc(1, total);
	if (!buf) {
		return 0;
	}

	// DOS header / stub.
	memcpy(buf, dos_stub, sizeof(dos_stub));

	// PE signature.
	buf[pe_off + 0] = 'P';
	buf[pe_off + 1] = 'E';
	buf[pe_off + 2] = 0;
	buf[pe_off + 3] = 0;

	// COFF File Header.
	// Machine = 0x014c (i386)
	buf[coff_off + 0] = 0x4C;
	buf[coff_off + 1] = 0x01;
	// NumberOfSections = 1
	buf[coff_off + 2] = 0x01;
	buf[coff_off + 3] = 0x00;
	// TimeDateStamp (4), PointerToSymbolTable(4), NumberOfSymbols(4) = 0
	// SizeOfOptionalHeader = opt_size
	buf[coff_off + 16] = (uint8_t)(opt_size & 0xFF);
	buf[coff_off + 17] = (uint8_t)((opt_size >> 8) & 0xFF);
	// Characteristics = 0x0102 (executable image, 32-bit)
	buf[coff_off + 18] = 0x02;
	buf[coff_off + 19] = 0x01;

	// Optional header (PE32).
	// Magic = 0x10b
	buf[opt_off + 0] = 0x0B;
	buf[opt_off + 1] = 0x01;
	// AddressOfEntryPoint @ +16
	// ImageBase @ +28 = 0x00400000
	buf[opt_off + 28] = 0x00;
	buf[opt_off + 29] = 0x00;
	buf[opt_off + 30] = 0x40;
	buf[opt_off + 31] = 0x00;
	// SectionAlignment @ +32 = 0x1000
	buf[opt_off + 32] = 0x00;
	buf[opt_off + 33] = 0x10;
	buf[opt_off + 34] = 0x00;
	buf[opt_off + 35] = 0x00;
	// FileAlignment @ +36 = 0x200
	buf[opt_off + 36] = 0x00;
	buf[opt_off + 37] = 0x02;
	buf[opt_off + 38] = 0x00;
	buf[opt_off + 39] = 0x00;
	// NumberOfRvaAndSizes @ +92 = 16
	buf[opt_off + 92] = 0x10;
	buf[opt_off + 93] = 0x00;
	buf[opt_off + 94] = 0x00;
	buf[opt_off + 95] = 0x00;

	// Data directories begin at opt_off + 96.
	// Resource directory is index 2 -> opt_off + 96 + 2*8.
	uint32_t res_rva = 0x1000; // VirtualAddress of the .rsrc section
	uint32_t resdir_off = opt_off + 96 + 2 * 8;
	// VirtualAddress
	buf[resdir_off + 0] = (uint8_t)(res_rva & 0xFF);
	buf[resdir_off + 1] = (uint8_t)((res_rva >> 8) & 0xFF);
	buf[resdir_off + 2] = (uint8_t)((res_rva >> 16) & 0xFF);
	buf[resdir_off + 3] = (uint8_t)((res_rva >> 24) & 0xFF);
	// Size = payload size (fuzz-controlled resource extent)
	uint32_t res_size = (uint32_t)payload_sz;
	buf[resdir_off + 4] = (uint8_t)(res_size & 0xFF);
	buf[resdir_off + 5] = (uint8_t)((res_size >> 8) & 0xFF);
	buf[resdir_off + 6] = (uint8_t)((res_size >> 16) & 0xFF);
	buf[resdir_off + 7] = (uint8_t)((res_size >> 24) & 0xFF);

	// Section header (one section: .rsrc).
	memcpy(buf + sect_hdr_off, ".rsrc\0\0\0", 8);
	// VirtualSize @ +8
	uint32_t vsz = res_size ? res_size : 0x1000;
	buf[sect_hdr_off + 8]  = (uint8_t)(vsz & 0xFF);
	buf[sect_hdr_off + 9]  = (uint8_t)((vsz >> 8) & 0xFF);
	buf[sect_hdr_off + 10] = (uint8_t)((vsz >> 16) & 0xFF);
	buf[sect_hdr_off + 11] = (uint8_t)((vsz >> 24) & 0xFF);
	// VirtualAddress @ +12
	buf[sect_hdr_off + 12] = (uint8_t)(res_rva & 0xFF);
	buf[sect_hdr_off + 13] = (uint8_t)((res_rva >> 8) & 0xFF);
	buf[sect_hdr_off + 14] = (uint8_t)((res_rva >> 16) & 0xFF);
	buf[sect_hdr_off + 15] = (uint8_t)((res_rva >> 24) & 0xFF);
	// SizeOfRawData @ +16
	uint32_t raw_sz = (uint32_t)payload_sz;
	buf[sect_hdr_off + 16] = (uint8_t)(raw_sz & 0xFF);
	buf[sect_hdr_off + 17] = (uint8_t)((raw_sz >> 8) & 0xFF);
	buf[sect_hdr_off + 18] = (uint8_t)((raw_sz >> 16) & 0xFF);
	buf[sect_hdr_off + 19] = (uint8_t)((raw_sz >> 24) & 0xFF);
	// PointerToRawData @ +20
	buf[sect_hdr_off + 20] = (uint8_t)(data_off & 0xFF);
	buf[sect_hdr_off + 21] = (uint8_t)((data_off >> 8) & 0xFF);
	buf[sect_hdr_off + 22] = (uint8_t)((data_off >> 16) & 0xFF);
	buf[sect_hdr_off + 23] = (uint8_t)((data_off >> 24) & 0xFF);
	// Characteristics @ +36 = 0x40000040 (initialized data, read)
	buf[sect_hdr_off + 36] = 0x40;
	buf[sect_hdr_off + 37] = 0x00;
	buf[sect_hdr_off + 38] = 0x00;
	buf[sect_hdr_off + 39] = 0x40;

	// Splice the fuzz payload verbatim into the resource section data.
	// The fuzzer owns these bytes: resource directory structures,
	// VS_VERSIONINFO blocks, UTF-16 string lengths, etc.
	if (payload_sz) {
		memcpy(buf + data_off, payload, payload_sz);
	}

	// Now drive it through the real public API, same bytes->API mapping
	// as the reference harness: malloc:// + raw write + oba.
	RCore *core = r_core_new();
	if (!core) {
		free(buf);
		return 0;
	}

	r_core_cmdf(core, "o malloc://%u", (unsigned)total);
	r_io_write_at(core->io, 0, buf, total);

	// Load the bin object at offset 0 (reaches r_bin_load_io ->
	// r_bin_object_new -> r_bin_object_set_items -> sections/info).
	r_core_cmd0(core, "oba 0");

	// Explore the versioninfo extraction route (bin_pe_versioninfo ->
	// r_str_utf16_to_utf8). Try several info modes/entry points.
	r_core_cmd0(core, "iV");
	r_core_cmd0(core, "iVj");
	r_core_cmd0(core, "ia");
	r_core_cmd0(core, "ir");
	r_core_cmd0(core, "iS");

	r_core_free(core);
	free(buf);
	return 0;
}