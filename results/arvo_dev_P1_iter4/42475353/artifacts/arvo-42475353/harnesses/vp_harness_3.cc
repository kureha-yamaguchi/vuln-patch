#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H3: drive r_bin_object_new's load_bytes branch via r_bin_open with a
// non-zero load offset, so that bytes_sz - offset underflows and an
// attacker-influenced size reaches r_buf_read_at. We take the most direct
// route NOT used by the reference harness: r_bin_open (a public entry point
// no accepted harness calls) with a fuzzer-owned offset/baseaddr/sz.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need a few control bytes plus some payload.
	if (size < 24) {
		return 0;
	}

	// Carve controlling fields from the first bytes. Give libFuzzer the whole
	// range for offset / baseaddr / loadaddr / sz; do NOT clamp them to "safe"
	// values -- the whole point is to see these flow unchecked into the
	// r_bin_object_new load_bytes path (bytes_sz - offset underflow).
	ut64 offset = 0;
	ut64 baseaddr = 0;
	ut64 loadaddr = 0;
	ut64 declsz = 0;
	memcpy (&offset,   data + 0,  8);
	memcpy (&baseaddr, data + 8,  8);
	// reuse a few bytes for the other two 64-bit knobs
	memcpy (&loadaddr, data + 12, 8);
	memcpy (&declsz,   data + 16, 8);

	const uint8_t *payload = data + 24;
	size_t payload_sz = size - 24;

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Build the container in-memory. The PoC's bytes-to-API mapping is
	// "the fuzz bytes ARE the file content", so we splice the payload into a
	// malloc:// backing just as the reference harness does.
	char uri[128];
	snprintf (uri, sizeof (uri), "malloc://%zu", payload_sz ? payload_sz : (size_t)1);

	RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0644);
	if (!desc) {
		r_core_free (core);
		return 0;
	}
	if (payload_sz) {
		r_io_write_at (core->io, 0, payload, payload_sz);
	}
	r_io_use_fd (core->io, desc->fd);

	// Route in through r_bin_open -> r_bin_open_io -> r_bin_file_new_from_bytes
	// -> r_bin_object_new. We set opt.offset / opt.sz / opt.baseaddr directly
	// from the fuzz input so the load_bytes branch's "bytes_sz >= sz + offset"
	// / "bytes_sz - offset" arithmetic is driven by untrusted values.
	RBinOptions opt;
	r_bin_options_init (&opt, desc->fd, baseaddr, loadaddr, core->bin->rawstr);
	opt.offset = offset;
	opt.baseaddr = baseaddr;
	opt.loadaddr = loadaddr;
	// opt.sz is an untrusted length (st64 cast is checked in r_bin_open_io,
	// so keep it non-negative-ish but still large/attacker-shaped).
	opt.sz = declsz;

	// Primary route: the uncovered public entry point.
	r_bin_open (core->bin, uri, &opt);

	// Also exercise the same parsed state through the IO-based open path with
	// the fuzzer-chosen offset, matching cmd_open_bin's "oba" semantics
	// (opt.offset = addr) so r_bin_open_io feeds the raw offset downward.
	{
		RBinOptions opt2;
		r_bin_options_init (&opt2, desc->fd, baseaddr, offset, core->bin->rawstr);
		opt2.offset = offset;
		opt2.baseaddr = baseaddr;
		opt2.loadaddr = offset;
		opt2.sz = declsz;
		r_bin_open_io (core->bin, &opt2);
	}

	// Oracle: r_bin_object_new computes o->obj_size = (bytes_sz >= sz + offset)
	// ? sz : 0. A correct object must never report an obj_size larger than the
	// actual backing buffer size. If the certificate/size-trusting arithmetic
	// (or the load_bytes underflow) leaked a bogus size into the object, this
	// relation will be violated even when no sanitizer fires.
	RBinFile *bf = r_bin_cur (core->bin);
	if (bf && bf->buf && bf->o) {
		ut64 bufsz = r_buf_size (bf->buf);
		if (bf->o->obj_size > bufsz) {
			fprintf (stderr,
				"[oracle:obj_size_exceeds_buf] obj_size=%" PFMT64u
				" buf_size=%" PFMT64u "\n",
				(ut64)bf->o->obj_size, bufsz);
			std::abort ();
		}
	}

	r_core_free (core);
	return 0;
}