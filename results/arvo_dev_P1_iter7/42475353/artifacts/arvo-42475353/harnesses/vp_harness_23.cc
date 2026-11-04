#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// H2: drive a PE32+ (Magic 0x20b) image through r_bin_open (a public bin
// entry point not exercised by the accepted set) so that
//   Pe64_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate
// executes and the fuzzer-controlled SECURITY data-directory Size (1..7)
// underflows size-8 into r_buf_read.

static void w16(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void w32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}

	// Carve the two controlling fields (unclamped) from the fuzz bytes.
	// SECURITY directory Size and VirtualAddress.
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

	// Build a minimal PE32+ container in memory.
	// Layout: DOS header (e_lfanew at 0x3c) -> PE signature -> COFF header
	//         -> optional header (PE32+, Magic 0x20b, with 16 data dirs).
	const uint32_t e_lfanew = 0x80;
	// PE32+ optional header size up to and including 16 data directories.
	// standard fields(24) + windows-specific PE32+(88) + 16*8 dirs(128) = 240
	const uint16_t opt_hdr_size = 240;
	const uint32_t pe_off = e_lfanew;
	const uint32_t coff_off = pe_off + 4;              // after "PE\0\0"
	const uint32_t opt_off = coff_off + 20;            // after COFF header
	const uint32_t datadir_off = opt_off + 112;        // PE32+ dirs start

	// We need enough room so that vaddr+size can be within bin->size.
	// Append the fuzz payload after the headers so the fuzzer can also
	// control the certificate body region.
	const uint32_t header_end = datadir_off + 16 * 8;
	size_t payload = size;
	size_t total = header_end + payload + 64;
	if (total < 1024) {
		total = 1024;
	}

	uint8_t *buf = (uint8_t *)calloc (1, total);
	if (!buf) {
		return 0;
	}

	// DOS header
	buf[0] = 'M'; buf[1] = 'Z';
	w32 (buf + 0x3c, e_lfanew);

	// PE signature
	buf[pe_off + 0] = 'P'; buf[pe_off + 1] = 'E';
	buf[pe_off + 2] = 0; buf[pe_off + 3] = 0;

	// COFF file header
	w16 (buf + coff_off + 0, 0x8664);          // Machine = AMD64
	w16 (buf + coff_off + 2, 1);               // NumberOfSections
	w32 (buf + coff_off + 4, 0);               // TimeDateStamp
	w32 (buf + coff_off + 8, 0);               // PointerToSymbolTable
	w32 (buf + coff_off + 12, 0);              // NumberOfSymbols
	w16 (buf + coff_off + 16, opt_hdr_size);   // SizeOfOptionalHeader
	w16 (buf + coff_off + 18, 0x0022);         // Characteristics

	// Optional header (PE32+)
	w16 (buf + opt_off + 0, 0x20b);            // Magic = PE32+
	buf[opt_off + 2] = 14;                     // MajorLinkerVersion
	buf[opt_off + 3] = 0;                      // MinorLinkerVersion
	w32 (buf + opt_off + 4, 0x200);            // SizeOfCode
	w32 (buf + opt_off + 8, 0);                // SizeOfInitializedData
	w32 (buf + opt_off + 12, 0);               // SizeOfUninitializedData
	w32 (buf + opt_off + 16, 0x1000);          // AddressOfEntryPoint
	w32 (buf + opt_off + 20, 0x1000);          // BaseOfCode
	// ImageBase (8 bytes at +24 for PE32+)
	w32 (buf + opt_off + 24, 0x00400000);
	w32 (buf + opt_off + 28, 0);
	w32 (buf + opt_off + 32, 0x1000);          // SectionAlignment
	w32 (buf + opt_off + 36, 0x200);           // FileAlignment
	w16 (buf + opt_off + 40, 6);               // MajorOSVersion
	w16 (buf + opt_off + 42, 0);
	w16 (buf + opt_off + 44, 0);
	w16 (buf + opt_off + 46, 0);
	w16 (buf + opt_off + 48, 6);               // MajorSubsystemVersion
	w16 (buf + opt_off + 50, 0);
	w32 (buf + opt_off + 52, 0);               // Win32VersionValue
	w32 (buf + opt_off + 56, (uint32_t)total); // SizeOfImage
	w32 (buf + opt_off + 60, header_end);      // SizeOfHeaders
	w32 (buf + opt_off + 64, 0);               // CheckSum
	w16 (buf + opt_off + 68, 3);               // Subsystem = CUI
	w16 (buf + opt_off + 70, 0);               // DllCharacteristics
	// Stack/heap reserve/commit are 8-byte each for PE32+ (72..103)
	// NumberOfRvaAndSizes at +108
	w32 (buf + opt_off + 108, 16);

	// Data directories: entry index 4 is SECURITY.
	// Each entry is {VirtualAddress(4), Size(4)}.
	const uint32_t sec_entry = datadir_off + 4 * 8;
	w32 (buf + sec_entry + 0, sec_vaddr);      // fuzzer-controlled VA
	w32 (buf + sec_entry + 4, sec_size);       // fuzzer-controlled Size

	// Splice the remaining fuzz payload into the body region, so the cert
	// body (what r_buf_read_at reads) is also driven by the fuzzer.
	if (payload > 0) {
		size_t avail = total - header_end;
		size_t n = payload < avail ? payload : avail;
		memcpy (buf + header_end, data, n);
	}

	// Open through r_io then drive it in via r_bin_open — a public bin
	// entry point not used by the accepted set, which calls r_bin_open_io
	// -> r_bin_file_new_from_bytes -> r_bin_object_new -> load_buffer ->
	// Pe64_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", total);

	RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0644);
	if (desc) {
		r_io_write_at (core->io, 0, buf, total);

		RBinOptions opt;
		r_bin_options_init (&opt, desc->fd, 0, 0, 0);
		// Force the PE plugin branch by not naming it; let detection run.
		r_bin_open (core->bin, uri, &opt);

		r_io_desc_close (desc);
	}

	free (buf);
	return 0;
}