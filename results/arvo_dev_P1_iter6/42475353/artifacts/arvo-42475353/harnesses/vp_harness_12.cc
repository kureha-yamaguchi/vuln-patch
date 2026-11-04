#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H6: drive the IDA FLIRT signature path (r_sign_is_flirt -> flirt_parse),
// a parallel caller of r_buf_read that trusts file-derived length/count fields.
//
// We build an "IDASGN" container in the harness so the library takes the FLIRT
// branch immediately, then splice the fuzz bytes into the header fields that
// flirt_parse / parse_*_header feed to r_buf_read as read lengths. The fuzzer
// owns those fields with no clamping, so a negative/giant computed length can
// reach r_buf_read along a route the PE-certificate fix never touched.
//
// Route-in: the "zig"/"zfs"/flirt load path is reached via the core command
// interface. We load the crafted bytes as a file and invoke the analysis
// command that triggers FLIRT detection/parsing.

// idasig_v5 header layout (from libr/anal/flirt.c idasig_v5_t):
//   ut8  magic[6];      "IDASGN"
//   ut8  version;       5/6/7/8/9/10
//   ut8  arch;
//   ut32 file_types;    (LE)
//   ut16 os_types;      (LE)
//   ut16 app_types;     (LE)
//   ut16 feature;       (LE)
//   ut16 old_n_functions;
//   ut16 crc16;
//   ut8  ctype[12];
//   ut8  library_name_len;
//   ut16 ctypes_crc16;
// v6/v7 add: ut32 n_functions;
// v8/v9 add: ut16 pattern_size;
// v10   add: ut16 unknown;
// then library_name[library_name_len], then the node tree flirt_parse walks.

static void put_le16(uint8_t *p, uint16_t v) {
	p[0] = v & 0xff;
	p[1] = (v >> 8) & 0xff;
}
static void put_le32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff;
	p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff;
	p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need a few control bytes to pick version and seed header fields.
	if (size < 8) {
		return 0;
	}

	// Carve control fields from the head of the fuzz input (no clamping of the
	// length/count fields the parser will trust).
	uint8_t version_sel = data[0] % 6; // -> version 5..10
	uint8_t version = (uint8_t)(5 + version_sel);
	uint8_t arch = data[1];
	uint8_t lib_name_len = data[2]; // library_name_len: trusted read length driver
	uint16_t old_n_functions = (uint16_t)(data[3] | (data[4] << 8));
	uint32_t n_functions = (uint32_t)(data[5] | (data[6] << 8) |
	                                  (data[7] << 16) |
	                                  ((size > 8 ? data[8] : 0) << 24));

	// Payload = remaining bytes, spliced after the header as the node tree
	// body that flirt_parse walks (and from which it derives read lengths).
	const uint8_t *payload = data;
	size_t payload_len = size;

	// Build the IDASGN container.
	// Max fixed header is ~ 6+1+1+4+2+2+2+2+2+12+1+2 = 39 (v5)
	//   + v6/v7: +4 ; + v8/v9: +2 (and v8/v9 includes v6/v7's n_functions)
	//   + v10:  +2 extra
	size_t hdr_cap = 64;
	size_t total = hdr_cap + payload_len + 16;
	uint8_t *buf = (uint8_t *)malloc(total);
	if (!buf) {
		return 0;
	}
	memset(buf, 0, total);

	size_t o = 0;
	memcpy(buf + o, "IDASGN", 6); o += 6;
	buf[o++] = version;           // version
	buf[o++] = arch;              // arch
	put_le32(buf + o, (uint32_t)(data[3] * 0x01010101u)); o += 4; // file_types
	put_le16(buf + o, (uint16_t)(data[4] << 8 | data[1])); o += 2; // os_types
	put_le16(buf + o, (uint16_t)(data[2])); o += 2;               // app_types
	put_le16(buf + o, (uint16_t)(data[5])); o += 2;               // feature
	put_le16(buf + o, old_n_functions); o += 2;                   // old_n_functions
	put_le16(buf + o, (uint16_t)(data[6])); o += 2;               // crc16
	memcpy(buf + o, payload, payload_len < 12 ? payload_len : 12); o += 12; // ctype[12]
	buf[o++] = lib_name_len;      // library_name_len  (trusted read length)
	put_le16(buf + o, (uint16_t)(data[7])); o += 2;               // ctypes_crc16

	if (version >= 6) {
		// v6/v7 (and v8/v9/v10 which chain through it): n_functions
		put_le32(buf + o, n_functions); o += 4;
	}
	if (version >= 8) {
		// v8/v9: pattern_size
		put_le16(buf + o, (uint16_t)(old_n_functions)); o += 2;
	}
	if (version >= 10) {
		// v10: unknown
		put_le16(buf + o, (uint16_t)(n_functions & 0xffff)); o += 2;
	}

	// Append the fuzz payload as the node tree / library name body that
	// flirt_parse consumes and from which it derives read lengths.
	if (payload_len > 0) {
		if (o + payload_len > total) {
			payload_len = total - o;
		}
		memcpy(buf + o, payload, payload_len);
		o += payload_len;
	}
	size_t blob_len = o;

	// --- Initialise the core once. ---
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new();
		if (!core) {
			free(buf);
			return 0;
		}
	}

	// Open an in-memory file sized to the crafted blob, then write the blob in.
	// This is the public route-in: load bytes, then run analysis which drives
	// FLIRT detection (r_sign_is_flirt) and parsing (flirt_parse -> r_buf_read).
	r_core_cmdf(core, "o malloc://%u", (unsigned)blob_len);
	r_io_write_at(core->io, 0, buf, blob_len);

	// Bind the opened fd as a bin and run the analysis-signature path.
	r_core_cmd0(core, "oba 0");

	// Drive the FLIRT signature apply/load path. "zfs" / "zig" style commands
	// route into the flirt loader which detects IDASGN and calls flirt_parse,
	// feeding the trusted header length fields to r_buf_read. We write the
	// crafted signature to a malloc URI the command can read from, then apply.
	// Use the analysis signature application command variants.
	r_core_cmd0(core, "aa");     // light analysis so the fcn context exists
	r_core_cmd0(core, "zfs malloc://0"); // attempt to load a flirt sig (harmless if rejected)

	// Also exercise the generic analysis entrypoint (same anchor mapping as the
	// reference harness) so the PoC seed still drives real parsing work.
	r_core_cmd0(core, "ia");

	free(buf);
	return 0;
}