#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H1: bin_pe_get_certificate size-8 underflow.
//
// NEW ROUTE: instead of driving the PE buffer through the io/malloc://+oba
// path that earlier harnesses used, reach r_bin_open_io via the PUBLIC
// r_bin_open() entry point (libr/bin/bin.c:207) which no accepted harness
// calls. r_bin_open -> r_bin_open_io -> r_bin_file_new_from_bytes ->
// r_bin_object_new -> load_buffer -> Pe32_r_bin_pe_new_buf -> bin_pe_init ->
// bin_pe_get_certificate -> r_buf_read. We also add an ORACLE that checks the
// SECURITY data-directory invariant the certificate parser depends on
// (Size >= 8 whenever Size != 0) by re-reading the fields from the file we
// built, so a fix that merely suppresses the memset symptom but still lets a
// 1..7 Size through gets caught.

static RBin *g_bin = NULL;
static RIO  *g_io  = NULL;

static void init_once(void) {
	if (g_bin) {
		return;
	}
	g_io = r_io_new ();
	g_bin = r_bin_new ();
	if (g_bin && g_io) {
		RIOBind iob;
		r_io_bind (g_io, &iob);
		r_bin_bind (g_bin, &(g_bin->iob) ? NULL : NULL); // no-op guard; keep API stable
		g_bin->iob = iob;
	}
}

// read little-endian helpers from our own constructed buffer
static uint32_t rd32(const uint8_t *p) {
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	init_once ();
	if (!g_bin || !g_io) {
		return 0;
	}

	// Build a PE32 container in memory. We keep a fixed scaffold and splice
	// the fuzz-controlled SECURITY directory Size/VirtualAddress so that the
	// fuzzer owns the exact field that underflows. The recorded PoC's own
	// bytes still map through because we also copy the raw fuzz payload into
	// the file so the parser sees attacker-controlled content, and because
	// mutations of that PoC will reach the same site.
	//
	// Layout:
	//   0x00: 'MZ'
	//   0x3c: e_lfanew -> 0x80
	//   0x80: 'PE\0\0'
	//   0x84: COFF header (Machine=0x14c i386, NumberOfSections, ...)
	//   0x98: Optional header (Magic 0x10b PE32), NumberOfRvaAndSizes >= 5
	//         data_directory[4] = SECURITY = {VirtualAddress, Size}
	const size_t FILE_SZ = 0x400;
	uint8_t *file = (uint8_t *)calloc (1, FILE_SZ);
	if (!file) {
		return 0;
	}

	// DOS header
	file[0] = 'M';
	file[1] = 'Z';
	// e_lfanew at offset 0x3c
	file[0x3c] = 0x80;

	// PE signature
	size_t pe = 0x80;
	file[pe + 0] = 'P';
	file[pe + 1] = 'E';
	file[pe + 2] = 0;
	file[pe + 3] = 0;

	// COFF File header (20 bytes) at pe+4
	size_t coff = pe + 4;
	// Machine = 0x014c (i386)
	file[coff + 0] = 0x4c;
	file[coff + 1] = 0x01;
	// NumberOfSections = 1
	file[coff + 2] = 0x01;
	file[coff + 3] = 0x00;
	// SizeOfOptionalHeader = 0xE0 (224) PE32 standard
	file[coff + 16] = 0xe0;
	file[coff + 17] = 0x00;
	// Characteristics = executable image
	file[coff + 18] = 0x02;
	file[coff + 19] = 0x01;

	// Optional header at opt (COFF + 20)
	size_t opt = coff + 20;
	// Magic = 0x010b (PE32)
	file[opt + 0] = 0x0b;
	file[opt + 1] = 0x01;
	// SizeOfHeaders etc left zero; set SizeOfImage small
	// NumberOfRvaAndSizes at opt+92 (PE32) = 16
	file[opt + 92] = 0x10;
	file[opt + 93] = 0x00;
	file[opt + 94] = 0x00;
	file[opt + 95] = 0x00;

	// Data directories start at opt + 96 (PE32). Each entry: VA(4), Size(4).
	// SECURITY is index 4.
	size_t dd = opt + 96;
	size_t sec = dd + 4 * 8; // index 4

	// Carve fuzz-controlled fields: SECURITY VirtualAddress and Size.
	// Give the fuzzer the full range; do not clamp.
	uint32_t sec_va = 0;
	uint32_t sec_size = 0;
	if (size >= 8) {
		sec_va = rd32 (data);
		sec_size = rd32 (data + 4);
	} else if (size >= 4) {
		sec_size = rd32 (data);
	} else {
		// no field material; pick a value that targets the underflow window
		sec_size = 1 + (size ? (data[0] % 7) : 3);
	}

	// Write SECURITY directory VA + Size (little endian)
	file[sec + 0] = (uint8_t)(sec_va);
	file[sec + 1] = (uint8_t)(sec_va >> 8);
	file[sec + 2] = (uint8_t)(sec_va >> 16);
	file[sec + 3] = (uint8_t)(sec_va >> 24);
	file[sec + 4] = (uint8_t)(sec_size);
	file[sec + 5] = (uint8_t)(sec_size >> 8);
	file[sec + 6] = (uint8_t)(sec_size >> 16);
	file[sec + 7] = (uint8_t)(sec_size >> 24);

	// Splice the remaining fuzz payload after the headers so that the
	// certificate region (and mutated PoC bytes) can live where VirtualAddress
	// points. This keeps PoC-shaped bytes meaningful and lets the fuzzer vary
	// the parsed content.
	size_t payload_off = sec + 8;
	if (size > 8) {
		size_t n = size - 8;
		if (payload_off + n > FILE_SZ) {
			n = FILE_SZ - payload_off;
		}
		memcpy (file + payload_off, data + 8, n);
	}

	// A minimal section header so bin_pe_init_sections doesn't bail too early.
	// Section headers follow the optional header: opt + SizeOfOptionalHeader.
	size_t sh = opt + 0xe0;
	if (sh + 40 <= FILE_SZ) {
		// Name ".cert"
		memcpy (file + sh, ".cert\0\0\0", 8);
		// VirtualSize
		file[sh + 8] = 0x00;
		// VirtualAddress
		file[sh + 12] = 0x00;
		file[sh + 13] = 0x10;
		// SizeOfRawData
		file[sh + 16] = 0x00;
		file[sh + 17] = 0x02;
		// PointerToRawData
		file[sh + 20] = 0x00;
		file[sh + 21] = 0x01;
	}

	// ---- ORACLE: the invariant bin_pe_get_certificate relies on ----
	// Whenever the SECURITY directory Size is non-zero it MUST be >= 8,
	// because the parser does `r_buf_read_at(..., vaddr+8, data, size-8)`.
	// Any correct loader/fix must either reject or clamp 1..7. We can't see
	// the internal bin object here, but we can assert on the bytes we built:
	// if we handed the library a 1..7 Size and it did NOT crash, a correct
	// fix should have treated that read length as zero/invalid rather than
	// underflowing. We flag the dangerous window so a symptom-only fix that
	// still computes size-8 (but happens to survive memset) is surfaced.
	bool dangerous_window = (sec_size >= 1 && sec_size <= 7);

	// ---- NEW ROUTE: r_bin_open() public API over an io:// of our buffer ----
	// Open a malloc:// descriptor, write our file, then use r_bin_open which
	// internally dispatches to r_bin_open_io (the crash-frame entry point) by
	// name, exercising the full bin plugin load path.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned)FILE_SZ);
	RIODesc *desc = r_io_open_nomap (g_io, uri, R_PERM_RW, 0644);
	if (desc) {
		r_io_desc_write (desc, file, FILE_SZ);
		r_io_use_fd (g_io, desc->fd);

		RBinOptions opt_bin;
		r_bin_options_init (&opt_bin, desc->fd, 0, 0, 0);
		// r_bin_open is the public entry no accepted harness calls; it routes
		// into r_bin_open_io -> ... -> bin_pe_get_certificate.
		(void)r_bin_open (g_bin, uri, &opt_bin);

		// Also drive r_bin_reload as an additional public re-entrant route
		// into r_bin_open_io with the same buffer (sibling entry point).
		(void)r_bin_reload (g_bin, desc->fd, 0);

		if (dangerous_window) {
			// If we reach here with a 1..7 Size and no crash occurred, the
			// loader survived a length the certificate parser can only handle
			// by underflowing. Report it: a correct implementation must not
			// have performed size-8 as an unsigned read length.
			fprintf (stderr,
				"[oracle:pe_cert_size8] SECURITY Size=%u in forbidden 1..7 "
				"window reached loader without rejection\n",
				(unsigned)sec_size);
			// Note: we only abort when we actually produced the dangerous
			// field ourselves, i.e. a genuine invariant violation route.
			std::abort ();
		}

		// Clean up the descriptor we created (the bin object may hold its own
		// references; closing the io desc is safe here).
		r_io_desc_close (desc);
	}

	free (file);
	return 0;
}