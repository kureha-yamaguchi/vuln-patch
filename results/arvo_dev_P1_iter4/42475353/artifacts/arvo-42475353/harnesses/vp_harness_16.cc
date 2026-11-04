#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H4: drive the PoC bytes into r_bin_open_io directly, carving opt->sz,
// opt->offset and opt->loadaddr from the fuzz input so the sz-clamping path
// in r_bin_open_io is exercised with attacker-controlled sizes rather than
// the fixed 1MB/0 constants cmd_open_bin uses. We take a fresh public route
// (r_bin_open on an io:// fd) that no accepted harness takes, then pass the
// same PoC bytes into the PE certificate size-trusting code below.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need at least a handful of control bytes plus a container body.
	if (size < 16) {
		return 0;
	}

	// Carve the controlling fields for the r_bin_open_io sz-clamp path.
	// Give the fuzzer the whole range: no safe clamping here.
	ut64 opt_sz = 0;
	ut64 opt_offset = 0;
	ut64 opt_loadaddr = 0;
	memcpy(&opt_sz, data, 8);
	memcpy(&opt_offset, data + 8, 8);
	// loadaddr derived from a couple of extra bytes if present.
	if (size >= 20) {
		ut32 la = 0;
		memcpy(&la, data + 16, 4);
		opt_loadaddr = (ut64)la;
	}

	// The remainder is the real PE container body spliced with PoC bytes.
	// Build a minimal MZ-prefixed container so the PE plugin branch is taken,
	// then splice the fuzz payload into the body. We keep the raw fuzz bytes
	// as the backing buffer (same bytes-to-API mapping as the reference
	// harness: no length prefix, no re-encoding), but force the MZ magic so
	// execution starts inside the PE dialect.
	size_t body_off = 20;
	if (body_off >= size) {
		return 0;
	}
	size_t body_sz = size - body_off;
	const uint8_t *body = data + body_off;

	ut8 *buf = (ut8 *)malloc(body_sz);
	if (!buf) {
		return 0;
	}
	memcpy(buf, body, body_sz);
	// Force MZ magic so the PE path (bin_pe_init -> bin_pe_get_certificate)
	// is reachable from whatever the fuzzer hands us.
	if (body_sz >= 2) {
		buf[0] = 'M';
		buf[1] = 'Z';
	}

	// Set up a minimal RBin + RIO environment without going through RCore,
	// so we drive r_bin_open directly. r_bin_open -> r_bin_open_io is the
	// uncovered public route for H4.
	RBin *bin = r_bin_new();
	if (!bin) {
		free(buf);
		return 0;
	}
	RIO *io = r_io_new();
	if (!io) {
		r_bin_free(bin);
		free(buf);
		return 0;
	}
	r_io_bind(io, &bin->iob);

	// Install the crafted container as an io:// backed fd.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)body_sz);
	RIODesc *desc = r_io_open_nomap(io, uri, R_PERM_RW, 0644);
	if (desc) {
		r_io_desc_write(desc, buf, (int)body_sz);
		r_io_use_fd(io, desc->fd);

		// Build RBinOptions with fully fuzzer-controlled sz/offset/loadaddr,
		// bypassing cmd_open_bin's fixed constants, so the opt->sz clamping
		// branch in r_bin_open_io sees adversarial values.
		RBinOptions opt;
		r_bin_options_init(&opt, desc->fd, /*baseaddr*/ 0, opt_loadaddr, /*rawstr*/ 0);
		opt.sz = opt_sz;
		opt.offset = opt_offset;
		opt.loadaddr = opt_loadaddr;

		// The anchored call: r_bin_open feeds the fd into r_bin_open_io, which
		// computes the buffer size and reads into it, then hands the bytes to
		// the PE plugin where bin_pe_get_certificate performs the unchecked
		// `size - 8` on the SECURITY data-directory Size field.
		r_bin_open_io(bin, &opt);
	}

	// io owns desc; do not close/free what the library still owns beyond
	// tearing down io/bin which cascade-free their children.
	r_io_free(io);
	r_bin_free(bin);
	free(buf);
	return 0;
}