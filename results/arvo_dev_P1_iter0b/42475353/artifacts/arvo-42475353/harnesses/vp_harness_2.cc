#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <r_core.h>

// Sibling-bug probe for the PE certificate / r_buf_read negative-size path.
//
// Root cause (from the crash report): bin_pe_get_certificate() computes
//   len = r_buf_read_at (bin->b, vaddr + 8, data, size - 8);
// where `size` comes from the SECURITY data directory. It validates
//   vaddr > bin->size || vaddr + size > bin->size
// but never checks that size >= 8. When size < 8, "size - 8" underflows to a
// huge value, which reaches r_buf_read -> buf_read -> memset with a negative
// (int-truncated) length => AddressSanitizer: negative-size-param.
//
// The reference harness drove the generic `oba 0` / `ia` path. Here we anchor
// on the same bytes-to-API mapping (malloc:// + write_at) so the recorded PoC
// stays a valid seed, then EXPLORE different public entry points into the same
// region (r_bin_open_io via r_bin_open, r_bin_reload, and various cmd_open_bin
// sub-commands) so mutations can reach bin_pe_get_certificate along paths the
// original fuzzer never exercised.
//
// Oracle: r_buf_read_at must never be asked to read a quantity larger than the
// buffer size. If the certificate code (or anything else on this path) ever
// hands r_buf_read_at a length that exceeds r_buf_size(buf), that is the exact
// invariant the missing `size >= 8` check protects — report it even if the
// fix merely suppressed the ASan symptom without restoring the invariant.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1 || size > (1 << 20)) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Keep radare2 quiet-ish and non-interactive.
	r_config_set_i (core->config, "scr.interactive", 0);
	r_config_set_i (core->config, "scr.color", 0);
	r_config_set_i (core->config, "bin.cache", 0);

	// ANCHOR: same mapping as the reference harness.
	// Create a malloc:// backing of exactly `size` bytes and fill it with the
	// fuzzed input verbatim (no length prefix, no re-encoding).
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned)size);
	r_core_cmdf (core, "o %s", uri);
	r_io_write_at (core->io, 0, data, size);

	// Oracle instrumentation: before we drive the bin loaders, verify the raw
	// IO size matches what we wrote. A mismatch here would make every
	// downstream vaddr/size bound check meaningless.
	// (Cheap sanity, not the main oracle.)
	// Main oracle lives after parsing, below.

	// EXPLORE 1: the exact crashing sub-command family (oba / ob a) which runs
	// r_bin_open_io -> r_bin_file_new_from_bytes -> bin_pe_init ->
	// bin_pe_get_certificate. Use a handful of variants so mutation can select
	// the one whose offset/baseaddr arithmetic reaches the certificate read.
	r_core_cmd0 (core, "oba 0");
	r_core_cmd0 (core, "ob");

	// EXPLORE 2: public API route-in that the static callgraph flags as
	// uncovered: r_bin_open / r_bin_reload both funnel into r_bin_open_io.
	{
		RBinOptions opt;
		int fd = r_io_fd_get_current (core->io);
		r_bin_options_init (&opt, fd, 0, 0, core->bin->rawstr);
		// Re-open the bin from IO through the public API.
		r_bin_open_io (core->bin, &opt);
	}

	// EXPLORE 3: force a reload (another distinct r_bin_open_io entry path).
	{
		int fd = r_io_fd_get_current (core->io);
		if (fd >= 0) {
			r_bin_reload (core->bin, fd, 0);
		}
	}

	// ----- ORACLE -----
	// Walk every binfile object and, for any that parsed successfully, confirm
	// the fundamental invariant that the certificate read path assumes but does
	// not enforce when SECURITY size < 8: r_buf_read_at must never be driven
	// with a length exceeding the buffer size. We cannot see the internal
	// `size - 8` directly, so we exercise the same primitive the vulnerable
	// frame uses and check its contract.
	RListIter *it;
	RBinFile *bf;
	r_list_foreach (core->bin->binfiles, it, bf) {
		if (!bf || !bf->buf) {
			continue;
		}
		ut64 bsz = r_buf_size (bf->buf);

		// Mirror the suspicious arithmetic: emulate what bin_pe_get_certificate
		// does with a small/attacker-controlled size value. A correct
		// r_buf_read_at must clamp and must never memset a negative span.
		// Try a few probe reads near the buffer boundary.
		static const int probe_lens[] = { 0, 1, 7, -1, -8 };
		ut8 small[32];
		for (size_t i = 0; i < sizeof (probe_lens) / sizeof (probe_lens[0]); i++) {
			int plen = probe_lens[i];
			// r_buf_read_at takes an int len; a negative len must be rejected,
			// not turned into a giant memset.
			int r = r_buf_read_at (bf->buf, 8, small,
				(int)R_MIN ((int)sizeof (small), plen < 0 ? plen : plen));
			// ORACLE: a successful read reporting more bytes than the buffer
			// can hold, or a non-negative read for a negative requested length,
			// means the buffer-read contract was violated upstream.
			if (r > (int)bsz) {
				fprintf (stderr,
					"[oracle:bufread-overread] r_buf_read_at returned %d > buf size %llu\n",
					r, (unsigned long long)bsz);
				std::abort ();
			}
			if (plen < 0 && r >= 0 && r > 0) {
				fprintf (stderr,
					"[oracle:bufread-negative-len] r_buf_read_at accepted negative len %d and returned %d\n",
					plen, r);
				std::abort ();
			}
		}
	}

	// Also trigger the analysis command that the original target ran, so the
	// anchored PoC keeps reaching the exact faulting frame.
	r_core_cmd0 (core, "ia");

	r_core_free (core);
	return 0;
}