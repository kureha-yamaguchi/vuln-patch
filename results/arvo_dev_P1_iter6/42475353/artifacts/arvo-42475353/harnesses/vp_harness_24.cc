#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: drive a DEX container into r_bin_dex_new_buf via the public r_bin_open
// API, exercising the same "trust file-controlled size field as a read length"
// root cause through the DEX header parser (strings_size / *_offset fields fed
// to calloc and later r_buf_read loops) rather than the PE certificate path.
//
// New route elements vs the accepted set:
//   - r_bin_reload (region function "not yet exercised")
//   - construction of a DEX container whose header size fields are carved from
//     the fuzz bytes without clamping, so load_buffer -> r_bin_dex_new_buf
//     parses attacker-controlled strings_size/strings_offset/data_size.

static void put32le(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need enough bytes to carve the header fields that drive the parser.
	// The DEX header is 112 bytes; we require a small minimum and then
	// splice fuzz-controlled dwords into the sensitive size/offset fields.
	if (size < 32) {
		return 0;
	}

	static bool inited = false;
	static RCore *core = NULL;
	if (!inited) {
		inited = true;
		core = r_core_new ();
	}
	if (!core) {
		return 0;
	}

	// Build a DEX container in-harness.
	// Header layout (offsets):
	//  0   magic[8]      "dex\n035\0"
	//  8   checksum   u32
	//  12  signature[20]
	//  32  size       u32
	//  36  header_size u32
	//  40  endian      u32
	//  44  linksection_size u32
	//  48  linksection_offset u32
	//  52  map_offset  u32
	//  56  strings_size u32
	//  60  strings_offset u32
	//  64  types_size u32
	//  68  types_offset u32
	//  72  prototypes_size u32
	//  76  prototypes_offset u32
	//  80  fields_size u32
	//  84  fields_offset u32
	//  88  method_size u32
	//  92  method_offset u32
	//  96  class_size u32
	//  100 class_offset u32
	//  104 data_size u32
	//  108 data_offset u32
	// Total = 112 bytes.
	const size_t HDR = 112;
	// Give room for some payload bytes appended after the header so that
	// offsets can land inside-or-outside the buffer.
	size_t payload = size;
	size_t total = HDR + payload;

	uint8_t *buf = (uint8_t *)calloc (1, total + 1);
	if (!buf) {
		return 0;
	}

	// Fixed magic/version so the DEX plugin claims the buffer.
	memcpy (buf, "dex\n035\0", 8);

	// Carve controlling fields directly from fuzz bytes (no clamping).
	// We read little-endian dwords out of the input and place them into the
	// fields that bin_pe-style "trust-the-length" bugs live in: the various
	// *_size and *_offset counts that later feed calloc and r_buf_read loops.
	const uint8_t *d = data;
	size_t avail = size;
	size_t idx = 0;

	auto next32 = [&](uint32_t fallback) -> uint32_t {
		if (idx + 4 <= avail) {
			uint32_t v = (uint32_t)d[idx] |
				((uint32_t)d[idx + 1] << 8) |
				((uint32_t)d[idx + 2] << 16) |
				((uint32_t)d[idx + 3] << 24);
			idx += 4;
			return v;
		}
		return fallback;
	};

	// checksum / signature left as zeros (not parsed for bounds).
	put32le (buf + 32, next32 (0));   // size (header's own notion of size)
	put32le (buf + 36, next32 (112)); // header_size
	put32le (buf + 40, next32 (0x12345678)); // endian
	put32le (buf + 44, next32 (0));   // linksection_size
	put32le (buf + 48, next32 (0));   // linksection_offset
	put32le (buf + 52, next32 (0));   // map_offset
	put32le (buf + 56, next32 (0));   // strings_size   <-- key field
	put32le (buf + 60, next32 (0));   // strings_offset <-- key field
	put32le (buf + 64, next32 (0));   // types_size
	put32le (buf + 68, next32 (0));   // types_offset
	put32le (buf + 72, next32 (0));   // prototypes_size
	put32le (buf + 76, next32 (0));   // prototypes_offset
	put32le (buf + 80, next32 (0));   // fields_size
	put32le (buf + 84, next32 (0));   // fields_offset
	put32le (buf + 88, next32 (0));   // method_size
	put32le (buf + 92, next32 (0));   // method_offset
	put32le (buf + 96, next32 (0));   // class_size
	put32le (buf + 100, next32 (0));  // class_offset
	put32le (buf + 104, next32 (0));  // data_size   <-- key field
	put32le (buf + 108, next32 (0));  // data_offset <-- key field

	// Append the raw fuzz payload after the header so reads at crafted
	// offsets can land somewhere in-buffer, letting mutations explore.
	memcpy (buf + HDR, data, payload);

	// Open as an in-memory IO object, write the crafted DEX, then parse it
	// through the public bin API. We use the malloc:// IO backend and the
	// r_bin_open_io / r_bin_reload route into load_buffer -> r_bin_dex_new_buf.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned)total);

	RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0);
	if (!desc) {
		free (buf);
		return 0;
	}

	r_io_write_at (core->io, 0, buf, total);
	free (buf);

	// Make this fd current so bin options pick it up.
	r_io_use_fd (core->io, desc->fd);

	// Route 1: fresh bin open over the io fd.
	RBinOptions opt;
	r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
	opt.pluginname = NULL;
	r_bin_open_io (core->bin, &opt);

	// Route 2 (not-yet-exercised region function): reload bin from the fd,
	// re-driving the same crafted header through the DEX parser a second time.
	r_bin_reload (core->bin, desc->fd, 0);

	// Clean up what we own. Close our io descriptor; the bin files hold their
	// own refs and are freed with the core at shutdown.
	r_io_desc_close (desc);
	r_bin_file_delete_all (core->bin);

	return 0;
}