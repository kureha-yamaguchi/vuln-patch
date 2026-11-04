#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H1: bin_pe_get_certificate size-8 underflow.
//
// ROUTE DIVERGENCE: the reference harness reaches the PE plugin via
//   "o malloc://" + "oba 0".  Earlier harnesses in this set already drive
//   r_bin_open_io / r_bin_reload / r_core_bin_load.  This harness opens a
//   NEW public route into the same region through r_bin_open(), which is in
//   the 'not yet exercised' list and whose 'called by' chain reaches
//   r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new ->
//   load_buffer -> Pe32_r_bin_pe_new_buf -> bin_pe_init ->
//   bin_pe_get_certificate -> r_buf_read_at -> r_buf_read.
//
// It also builds the PE container in the harness so the fuzzer starts
// inside the right dialect: a 32-bit PE whose SECURITY data-directory Size
// is carved directly from the fuzz bytes (full range, unclamped) so that a
// value of 1..7 underflows `size - 8`.

static RCore *g_core = NULL;

// Little-endian stores.
static void w16(uint8_t *p, uint16_t v) { p[0] = v; p[1] = v >> 8; }
static void w32(uint8_t *p, uint32_t v) {
	p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
	}

	// We need a few bytes to carve the attacker-controlled fields.
	// Lay out: [0..3] SECURITY.VirtualAddress, [4..7] SECURITY.Size,
	// remainder = extra payload appended to the PE so that
	// vaddr + size <= bin->size can be satisfied for small sizes.
	if (size < 8) {
		return 0;
	}
	uint32_t sec_vaddr = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
	                     ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
	uint32_t sec_size  = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
	                     ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);

	// --- Build a minimal-but-valid-enough PE32 in memory. ---
	// Layout:
	//   0x00: DOS header (MZ ...), e_lfanew @ 0x3c -> 0x40
	//   0x40: PE signature "PE\0\0"
	//   0x44: COFF file header (20 bytes)
	//   0x58: optional header (PE32, with data directory)
	// Keep the PE region small; append fuzz remainder after it so the file
	// is large enough that vaddr+size can be <= bin->size for small sizes.
	const uint32_t e_lfanew   = 0x40;
	const uint32_t pe_sig     = e_lfanew;          // "PE\0\0"
	const uint32_t coff_hdr   = pe_sig + 4;        // 20 bytes
	const uint32_t opt_hdr    = coff_hdr + 20;     // optional header start
	// PE32 optional header fields up to NumberOfRvaAndSizes = 0x60 bytes,
	// then DataDirectory entries (8 bytes each).
	const uint32_t datadir    = opt_hdr + 0x60;
	const int      NUM_DIRS   = 16;                // include SECURITY (idx 4)
	const uint32_t pe_end     = datadir + NUM_DIRS * 8;

	// Base PE blob + remainder of fuzz input appended as "overlay" bytes.
	size_t extra = (size > 8) ? (size - 8) : 0;
	size_t blob_sz = pe_end + extra;
	if (blob_sz < pe_end) {
		return 0;
	}
	uint8_t *blob = (uint8_t *)calloc (1, blob_sz);
	if (!blob) {
		return 0;
	}

	// DOS header.
	blob[0] = 'M';
	blob[1] = 'Z';
	w32 (blob + 0x3c, e_lfanew);

	// PE signature.
	blob[pe_sig + 0] = 'P';
	blob[pe_sig + 1] = 'E';
	blob[pe_sig + 2] = 0;
	blob[pe_sig + 3] = 0;

	// COFF file header.
	w16 (blob + coff_hdr + 0, 0x014c);             // Machine = i386
	w16 (blob + coff_hdr + 2, 0);                  // NumberOfSections
	w32 (blob + coff_hdr + 4, 0);                  // TimeDateStamp
	w32 (blob + coff_hdr + 8, 0);                  // PointerToSymbolTable
	w32 (blob + coff_hdr + 12, 0);                 // NumberOfSymbols
	w16 (blob + coff_hdr + 16, 0x60);              // SizeOfOptionalHeader
	w16 (blob + coff_hdr + 18, 0x0102);            // Characteristics

	// Optional header (PE32).
	w16 (blob + opt_hdr + 0, 0x010b);              // Magic = PE32 (32-bit)
	// MajorLinkerVersion etc. left zero.
	w32 (blob + opt_hdr + 16, 0);                  // AddressOfEntryPoint
	w32 (blob + opt_hdr + 28, 0x00400000);         // ImageBase
	w32 (blob + opt_hdr + 32, 0x1000);             // SectionAlignment
	w32 (blob + opt_hdr + 36, 0x200);              // FileAlignment
	w32 (blob + opt_hdr + 56, (uint32_t)blob_sz);  // SizeOfImage
	w32 (blob + opt_hdr + 60, pe_end);             // SizeOfHeaders
	w16 (blob + opt_hdr + 68, 2);                  // Subsystem
	w32 (blob + opt_hdr + 92, NUM_DIRS);           // NumberOfRvaAndSizes

	// Data directory: index 4 = SECURITY. Each entry {VirtualAddress, Size}.
	uint32_t sec_entry = datadir + 4 * 8;
	w32 (blob + sec_entry + 0, sec_vaddr);         // attacker-controlled
	w32 (blob + sec_entry + 4, sec_size);          // attacker-controlled

	// Fill overlay region with the remaining fuzz bytes so mutations drive
	// the certificate payload area and bin->size.
	if (extra) {
		memcpy (blob + pe_end, data + 8, extra);
	}

	// --- Open through the NEW public route: r_bin_open on a malloc:// URI. ---
	// Back the URI with an IO descriptor populated with our PE blob, then
	// invoke r_bin_open, which internally calls r_bin_open_io and runs the
	// PE plugin's load chain into bin_pe_get_certificate.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", blob_sz);

	RIODesc *desc = r_io_open (g_core->io, uri, R_PERM_RW, 0644);
	if (!desc) {
		free (blob);
		return 0;
	}
	r_io_write_at (g_core->io, 0, blob, blob_sz);

	RBinOptions opt;
	r_bin_options_init (&opt, desc->fd, 0, 0, g_core->bin->rawstr);
	// r_bin_open: distinct public entry point not used by prior harnesses.
	r_bin_open (g_core->bin, uri, &opt);

	// Clean up what we own; the library owns the bin objects it created.
	r_io_desc_close (desc);
	free (blob);
	return 0;
}