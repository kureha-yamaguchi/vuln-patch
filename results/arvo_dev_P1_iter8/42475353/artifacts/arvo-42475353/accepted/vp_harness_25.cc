#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H4: pdb7_parse — drive r_buf_read via the PDB7 container parsing path.
// The PDB7 header fields page_size/root_size are read via read_int_var and
// feed count_pages()/(4 * num_root_index_pages) into r_buf_read with no
// guard against overflow/negative length — same trust-the-size-field root
// cause as the PE certificate bin_pe_get_certificate crash.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// --- ANCHOR: reproduce the reference harness byte-to-API mapping ---
	// This drives the PoC bytes through the generic bin-load + analyze path,
	// exactly as the reference harness does, so the seeded PoC still reaches
	// the PE certificate crash site on the vulnerable build.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	// --- EXPLORE: open a NEW route into r_buf_read via the PDB7 parser ---
	// Build a PDB7 container in-memory. The MSF 7.00 signature makes the PDB
	// loader take the pdb7_parse branch; the fuzz bytes fill page_size,
	// alloc_tbl_ptr, num_file_pages, root_size, reserved — the fields
	// read by read_int_var() that drive the unchecked read length.
	static const char PDB7_SIG[] =
		"Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0\0";
	const size_t SIG_LEN = sizeof(PDB7_SIG) - 1; // includes trailing NULs

	// We need at least 20 bytes of fuzz payload to fill the 5 int fields
	// (page_size, alloc_tbl_ptr, num_file_pages, root_size, reserved).
	// If the fuzzer didn't give us enough, still emit something so the
	// PDB path is exercised; zero-fill the remainder.
	const size_t FIELDS = 5 * 4; // 20 bytes of int fields
	size_t pdb_total = SIG_LEN + FIELDS;
	// Append any remaining fuzz bytes as the root index page payload region.
	size_t extra = size;
	pdb_total += extra;

	uint8_t *pdb = (uint8_t *)malloc(pdb_total);
	if (pdb) {
		size_t off = 0;
		memcpy(pdb, PDB7_SIG, SIG_LEN);
		off += SIG_LEN;

		// Fill the 5 int fields from the fuzz bytes. The fuzzer OWNS these
		// values entirely — do NOT clamp them. A root_size that is non-zero
		// with a tiny/overflowing page_size makes count_pages() and the
		// 4 * num_root_index_pages multiply wrap, driving r_buf_read with a
		// huge/negative length.
		for (size_t f = 0; f < FIELDS; f++) {
			pdb[off + f] = (f < size) ? data[f] : 0;
		}
		off += FIELDS;

		// Remaining payload (the data the parser would try to read into the
		// root index pages).
		if (extra > 0) {
			memcpy(pdb + off, data, extra);
			off += extra;
		}

		// Load the PDB container through a fresh malloc:// and feed it to the
		// idp (PDB) parser via the public command interface. This is a route
		// into the region that the PE-cert harnesses never take.
		RCore *r2 = r_core_new();
		if (r2) {
			r_core_cmdf(r2, "o malloc://%d", (int)pdb_total);
			r_io_write_at(r2->io, 0, pdb, pdb_total);
			// Drive the PDB parsing path. "idp" / "idpd" invoke the PDB
			// loader (pdb7_parse) on the current file buffer.
			r_core_cmd0(r2, "idp");
			r_core_cmd0(r2, "idpd");
			r_core_free(r2);
		}

		free(pdb);
	}

	r_core_free(r);
	return 0;
}