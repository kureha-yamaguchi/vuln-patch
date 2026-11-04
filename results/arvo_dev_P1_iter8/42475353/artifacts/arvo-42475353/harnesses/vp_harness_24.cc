#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// PDB7 signature as read by pdb7_parse (PDB7_SIGNATURE_LEN bytes), followed by
// the integer header fields read by read_int_var():
//   page_size, alloc_tbl_ptr, num_file_pages, root_size, reserved
// pdb7_parse computes:
//   num_root_pages       = count_pages(root_size, page_size)
//   num_root_index_pages = count_pages(num_root_pages*4, page_size)
//   r_buf_read(..., 4 * num_root_index_pages)   <-- can wrap negative
// We want the fuzzer to own page_size and root_size so that computed length
// underflows / goes negative, reaching r_buf_read with an attacker length.

static const char PDB7_SIG[] = "Microsoft C/C++ MSF 7.00\r\n\x1a""DS\0\0";
// Length of the signature portion radare2 expects (PDB7_SIGNATURE_LEN).
// The classic PDB7 magic string + "DS\0\0\0" trailer is 32 bytes.
static const size_t PDB7_SIG_LEN = 32;

static void le32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need at least 20 bytes to carve the five header ints the PDB7 parser
	// reads right after the signature.
	if (size < 20) {
		return 0;
	}

	// Carve the five file-controlled 32-bit header fields explicitly from the
	// fuzz bytes. Give libFuzzer the whole range (no clamping) so page_size /
	// root_size can drive the length computation into underflow.
	uint32_t page_size      = (uint32_t)(data[0]  | (data[1]  << 8) | (data[2]  << 16) | (data[3]  << 24));
	uint32_t alloc_tbl_ptr  = (uint32_t)(data[4]  | (data[5]  << 8) | (data[6]  << 16) | (data[7]  << 24));
	uint32_t num_file_pages = (uint32_t)(data[8]  | (data[9]  << 8) | (data[10] << 16) | (data[11] << 24));
	uint32_t root_size      = (uint32_t)(data[12] | (data[13] << 8) | (data[14] << 16) | (data[15] << 24));
	uint32_t reserved       = (uint32_t)(data[16] | (data[17] << 8) | (data[18] << 16) | (data[19] << 24));

	const uint8_t *payload = data + 20;
	size_t payload_len = size - 20;

	// Build the PDB7 container in-harness: fixed signature + the carved
	// header ints + the remaining fuzz bytes as the page/body region that
	// r_buf_read ultimately reads from.
	size_t hdr_len = PDB7_SIG_LEN + 5 * 4;
	size_t total = hdr_len + payload_len;
	uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
	if (!buf) {
		return 0;
	}

	memcpy(buf, PDB7_SIG, PDB7_SIG_LEN);
	uint8_t *h = buf + PDB7_SIG_LEN;
	le32(h + 0,  page_size);
	le32(h + 4,  alloc_tbl_ptr);
	le32(h + 8,  num_file_pages);
	le32(h + 12, root_size);
	le32(h + 16, reserved);
	if (payload_len) {
		memcpy(buf + hdr_len, payload, payload_len);
	}

	RCore *core = NULL;
	char *uri = NULL;
	try {
		core = r_core_new();
		if (!core) {
			free(buf);
			return 0;
		}

		// Open an in-memory IO backing of the right size (new route: we build
		// the file ourselves and feed it to the PDB parser, instead of the
		// oba/ia bin-load anchor the reference harness uses).
		uri = r_str_newf("malloc://%zu", total);
		if (!uri) {
			r_core_free(core);
			free(buf);
			return 0;
		}

		r_core_cmdf(core, "o %s", uri);
		r_io_write_at(core->io, 0, buf, total);

		// Tell radare where the PDB file is and drive the PDB parser command
		// family. This is the public command route into pdb7_parse via
		// read_int_var -> count_pages -> r_buf_read, which no accepted
		// harness exercises.
		r_core_cmd0(core, "o");             // force IO state settle
		r_core_cmdf(core, "idp %s", uri);   // parse pdb from this uri
		r_core_cmd0(core, "idpi");          // dump parsed pdb info
		r_core_cmd0(core, "idpd");          // more pdb sub-dumps

		r_core_free(core);
		core = NULL;
	} catch (...) {
		if (core) {
			r_core_free(core);
		}
		free(uri);
		free(buf);
		return 0;
	}

	free(uri);
	free(buf);
	return 0;
}