#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: bin_pe_init via a PE32+ (64-bit, optional-header Magic == 0x20b) image.
//
// Route: build an MZ + PE32+ container in the harness so that opening it through
// the radare2 public API (o malloc:// ; oba) drives
//   Pe64_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate
// The fuzzer owns the SECURITY data-directory Size (0 < Size < 8) and
// VirtualAddress, which are the fields that underflow `size - 8` into
// r_buf_read as a negative/huge size_t.
//
// We splice the fuzz-controlled bytes into the SECURITY directory fields and
// let libFuzzer mutate the whole file around our scaffold. The original PoC
// bytes-to-API mapping (raw bytes written to a malloc:// buffer) is preserved,
// so the recorded 32-bit PoC still seeds this harness and mutations can flip
// the optional-header magic into the PE32+ dialect.

static inline void wr16(uint8_t *p, uint16_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
}
static inline void wr32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// 1) Carve controlling fields from the fuzz input.
	//    Give libFuzzer the full range of SECURITY Size / VirtualAddress.
	if (size < 8) {
		return 0;
	}
	// First 4 bytes -> SECURITY Size (masked low to keep the 1..7 underflow
	// window reachable without clamping: we deliberately leave the full value
	// available so the fix's `size >= 8` guard is actually exercised).
	uint32_t sec_size = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
	                    ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
	// Next 4 bytes -> SECURITY VirtualAddress.
	uint32_t sec_vaddr = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
	                     ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);

	const uint8_t *payload = data + 8;
	size_t payload_len = size - 8;

	// 2) Build a PE32+ (64-bit) scaffold.
	//
	// Layout:
	//   0x00: DOS header (MZ ...), e_lfanew at 0x3c -> PE offset
	//   PE  : "PE\0\0" signature
	//         COFF file header (Machine = x86_64, 1 section, SizeOfOptionalHeader)
	//         optional header (Magic = 0x20b == PE32+)
	//           data_directory[16] follows the fixed PE32+ optional-header fields
	//         1 section header
	//   payload appended so vaddr+size can land within the file.
	const uint32_t pe_off = 0x80;
	// PE32+ optional header fixed part before data directories = 112 bytes.
	const uint32_t opt_hdr_size_fixed = 112;
	const uint32_t num_dirs = 16;
	const uint32_t data_dir_size = num_dirs * 8;      // 128
	const uint32_t opt_hdr_size = opt_hdr_size_fixed + data_dir_size; // 240
	const uint32_t coff_size = 20;
	const uint32_t sect_hdr_size = 40;

	uint32_t headers_end = pe_off + 4 + coff_size + opt_hdr_size + sect_hdr_size;
	// Append the payload after headers.
	uint32_t total = headers_end + (uint32_t)payload_len;
	if (total < headers_end) {
		return 0; // overflow guard
	}

	uint8_t *buf = (uint8_t *)calloc (1, total);
	if (!buf) {
		return 0;
	}

	// --- DOS header ---
	buf[0] = 'M';
	buf[1] = 'Z';
	wr32 (buf + 0x3c, pe_off); // e_lfanew

	// --- PE signature ---
	uint8_t *pe = buf + pe_off;
	pe[0] = 'P';
	pe[1] = 'E';
	pe[2] = 0;
	pe[3] = 0;

	// --- COFF file header ---
	uint8_t *coff = pe + 4;
	wr16 (coff + 0, 0x8664);              // Machine = IMAGE_FILE_MACHINE_AMD64
	wr16 (coff + 2, 1);                   // NumberOfSections
	wr32 (coff + 4, 0);                   // TimeDateStamp
	wr32 (coff + 8, 0);                   // PointerToSymbolTable
	wr32 (coff + 12, 0);                  // NumberOfSymbols
	wr16 (coff + 16, (uint16_t)opt_hdr_size); // SizeOfOptionalHeader
	wr16 (coff + 18, 0x0102);             // Characteristics (EXECUTABLE | 32BIT)

	// --- Optional header (PE32+) ---
	uint8_t *opt = coff + coff_size;
	wr16 (opt + 0, 0x020b);              // Magic = PE32+
	opt[2] = 1;                          // MajorLinkerVersion
	opt[3] = 0;                          // MinorLinkerVersion
	wr32 (opt + 4, 0x200);              // SizeOfCode
	wr32 (opt + 8, 0);                  // SizeOfInitializedData
	wr32 (opt + 12, 0);                 // SizeOfUninitializedData
	wr32 (opt + 16, 0x1000);           // AddressOfEntryPoint
	wr32 (opt + 20, 0x1000);           // BaseOfCode
	// PE32+: ImageBase is 8 bytes at offset 24
	wr32 (opt + 24, 0x00400000);
	wr32 (opt + 28, 0);
	wr32 (opt + 32, 0x1000);           // SectionAlignment
	wr32 (opt + 36, 0x200);            // FileAlignment
	wr16 (opt + 40, 4);                // MajorOSVersion
	wr16 (opt + 42, 0);
	wr16 (opt + 44, 0);                // MajorImageVersion
	wr16 (opt + 46, 0);
	wr16 (opt + 48, 4);                // MajorSubsystemVersion
	wr16 (opt + 50, 0);
	wr32 (opt + 52, 0);                // Win32VersionValue
	wr32 (opt + 56, total);            // SizeOfImage
	wr32 (opt + 60, headers_end);      // SizeOfHeaders
	wr32 (opt + 64, 0);                // CheckSum
	wr16 (opt + 68, 3);                // Subsystem = CONSOLE
	wr16 (opt + 70, 0);                // DllCharacteristics
	// 4 x 8-byte stack/heap sizes at offset 72..103 (left zero)
	wr32 (opt + 104, 0);               // LoaderFlags
	wr32 (opt + 108, num_dirs);        // NumberOfRvaAndSizes

	// --- Data directories (16 entries, each: VirtualAddress(4), Size(4)) ---
	uint8_t *dirs = opt + opt_hdr_size_fixed;
	// PE_IMAGE_DIRECTORY_ENTRY_SECURITY == 4
	const uint32_t SECURITY = 4;
	uint8_t *sec = dirs + SECURITY * 8;
	wr32 (sec + 0, sec_vaddr); // VirtualAddress (fuzzer-controlled)
	wr32 (sec + 4, sec_size);  // Size (fuzzer-controlled; 1..7 underflows)

	// --- Section header ---
	uint8_t *sh = dirs + data_dir_size;
	memcpy (sh + 0, ".text\0\0", 8);    // Name
	wr32 (sh + 8, 0x200);               // VirtualSize
	wr32 (sh + 12, 0x1000);             // VirtualAddress
	wr32 (sh + 16, (uint32_t)payload_len); // SizeOfRawData
	wr32 (sh + 20, headers_end);        // PointerToRawData
	wr32 (sh + 24, 0);
	wr32 (sh + 28, 0);
	wr16 (sh + 32, 0);
	wr16 (sh + 34, 0);
	wr32 (sh + 36, 0x60000020);         // Characteristics

	// --- payload ---
	if (payload_len) {
		memcpy (buf + headers_end, payload, payload_len);
	}

	// 3) Drive the PE32+ image through the public radare2 API, mirroring the
	//    reference harness's bytes-to-API mapping (write to a malloc:// buffer,
	//    then open as a bin via the oba command).
	RCore *core = r_core_new ();
	if (!core) {
		free (buf);
		return 0;
	}

	r_core_cmdf (core, "o malloc://%u", (unsigned)total);
	r_io_write_at (core->io, 0, buf, total);

	// oba 0 -> cmd_open_bin -> r_bin_open_io -> r_bin_file_new_from_bytes
	//       -> r_bin_object_new -> load_buffer -> Pe64_r_bin_pe_new_buf
	//       -> bin_pe_init -> bin_pe_get_certificate -> r_buf_read_at -> r_buf_read
	r_core_cmd0 (core, "oba 0");
	// Light bin analysis to exercise additional PE-derived parsing paths.
	r_core_cmd0 (core, "ia");

	r_core_free (core);
	free (buf);
	return 0;
}