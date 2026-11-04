#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H4: drive fuzz bytes into pdb7_parse via the radare2 PDB load path (idp),
// while keeping the reference harness's exact byte->API mapping as the anchor
// so the recorded PE PoC still reaches bin_pe_get_certificate -> r_buf_read.

static const char PDB7_SIG[] = "Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\x00\x00\x00";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// ---- ANCHOR: identical byte->API mapping to the reference harness ----
	// This is what makes the recorded PoC a valid seed: the whole (data,size)
	// buffer is loaded as a malloc:// file and parsed by the bin layer,
	// reaching bin_pe_get_certificate -> r_buf_read for PE inputs.
	{
		RCore *r = r_core_new ();
		if (r) {
			r_core_cmdf (r, "o malloc://%d", (int)size);
			if (size > 0) {
				r_io_write_at (r->io, 0, data, size);
			}
			r_core_cmd0 (r, "oba 0");
			r_core_cmd0 (r, "ia");
			r_core_free (r);
		}
	}

	// ---- NEW ROUTE: PDB7 container feeding pdb7_parse / r_buf_read (H4) ----
	// We build a real PDB7 file on disk-less malloc:// IO and parse it through
	// the core's `idp` command, which drives the PDB parser. The controlling
	// fields page_size and root_size are carved directly from the fuzz bytes
	// (no clamping) so count_pages()/num_root_index_pages can go out of range
	// and the length passed to r_buf_read becomes nonsensical.

	// Header layout after the PDB7 signature (little-endian int32 each):
	//   page_size, alloc_tbl_ptr, num_file_pages, root_size, reserved
	const size_t sig_len = sizeof (PDB7_SIG) - 1; // exclude trailing NUL
	const size_t hdr_ints = 5;
	const size_t hdr_bytes = sig_len + hdr_ints * 4;

	// Build the container: fixed signature + fuzz-controlled int fields,
	// then append whatever fuzz payload remains as page data.
	size_t payload = size;
	size_t total = hdr_bytes + payload;
	uint8_t *buf = (uint8_t *)malloc (total ? total : 1);
	if (buf) {
		memcpy (buf, PDB7_SIG, sig_len);

		// Carve the five header integers from the leading fuzz bytes.
		// Give the fuzzer the whole 32-bit range for each; do not sanitize.
		uint32_t fields[hdr_ints];
		for (size_t i = 0; i < hdr_ints; i++) {
			uint32_t v = 0;
			size_t off = i * 4;
			for (size_t b = 0; b < 4; b++) {
				v |= ((off + b < size) ? (uint32_t)data[off + b] : 0u) << (8 * b);
			}
			fields[i] = v;
		}
		uint8_t *p = buf + sig_len;
		for (size_t i = 0; i < hdr_ints; i++) {
			p[0] = (uint8_t)(fields[i] & 0xff);
			p[1] = (uint8_t)((fields[i] >> 8) & 0xff);
			p[2] = (uint8_t)((fields[i] >> 16) & 0xff);
			p[3] = (uint8_t)((fields[i] >> 24) & 0xff);
			p += 4;
		}
		// Append remaining fuzz bytes as page body.
		if (payload > 0) {
			memcpy (buf + hdr_bytes, data, payload);
		}

		RCore *r2 = r_core_new ();
		if (r2) {
			// Load the PDB container as a malloc:// file so the PDB parser
			// reads through the same RBuffer -> r_buf_read path.
			r_core_cmdf (r2, "o malloc://%d", (int)total);
			r_io_write_at (r2->io, 0, buf, total);
			// Drive the PDB parse route explicitly. `idp` loads/parses PDB.
			r_core_cmd0 (r2, "idp");
			r_core_free (r2);
		}
		free (buf);
	}

	return 0;
}