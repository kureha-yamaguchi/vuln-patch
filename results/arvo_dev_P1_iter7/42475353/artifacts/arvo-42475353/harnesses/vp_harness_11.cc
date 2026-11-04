#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H7: r_buf_insert_bytes — driving the SAME root-cause assumption through the
// buffer insert/write API instead of the PE certificate path.
//
// r_buf_insert_bytes computes `sz - addr` and passes it to r_buf_read:
//   ut64 sz = r_buf_size (b);
//   ut8 *tmp = R_NEWS (ut8, sz - addr);
//   r = r_buf_read (b, tmp, sz - addr);
// If addr > sz (an attacker-influenced seek position), `sz - addr` underflows
// to a huge size_t, the identical class of bad length into r_buf_read that the
// callee never rejects — the same root cause the PE path hits via `size - 8`.
//
// Route-in: public RBuffer API (r_buf_new_with_bytes already covered, but
// r_buf_insert_bytes / r_buf_resize / r_buf_seek are NOT exercised by the
// accepted set) plus the RCore/RIO open+write anchor so the recorded PoC bytes
// still flow in the same bytes->API mapping as the reference harness.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Carve the controlling field: the insert address. Give libFuzzer the whole
	// 64-bit range so it can drive addr > buffer size (the underflow trigger).
	if (size < 8) {
		return 0;
	}
	ut64 addr = 0;
	memcpy(&addr, data, sizeof(addr));

	// The payload is the rest of the bytes (keep the PoC's bytes-to-buffer
	// mapping: raw bytes, no re-encoding, no length prefix beyond the carve).
	const uint8_t *payload = data + 8;
	size_t payload_len = size - 8;

	// ------------------------------------------------------------------
	// Route A: direct RBuffer insert — the parallel site itself.
	// Build a writable in-memory buffer from the fuzz payload, then ask the
	// library to insert bytes at a fuzzer-chosen address that may exceed the
	// current size, exercising the `sz - addr` arithmetic -> r_buf_read.
	// ------------------------------------------------------------------
	RBuffer *b = r_buf_new_with_bytes(payload, (ut64)payload_len);
	if (b) {
		ut64 sz_before = r_buf_size(b);

		// Some "insert" content from the payload (may be empty).
		const ut8 *ins = payload;
		size_t ins_len = payload_len > 16 ? 16 : payload_len;

		// This is the anchored call for H7: addr is fuzzer-owned and NOT
		// clamped, so addr > sz_before underflows sz - addr into r_buf_read.
		(void)r_buf_insert_bytes(b, addr, ins, ins_len);

		// Oracle: after a successful insert, the buffer must have grown by
		// exactly the number of inserted bytes relative to the pre-state
		// (true of any correct implementation when addr <= sz_before). We only
		// assert when addr was in-range so we never fault on an input the
		// library legitimately rejected.
		if (addr <= sz_before && ins_len > 0) {
			ut64 sz_after = r_buf_size(b);
			// A correct insert either rejects (size unchanged) or grows the
			// buffer; it must never shrink it.
			if (sz_after < sz_before) {
				fprintf(stderr,
					"[oracle:buf-insert-shrink] insert at %llu shrank buffer "
					"%llu -> %llu\n",
					(unsigned long long)addr,
					(unsigned long long)sz_before,
					(unsigned long long)sz_after);
				std::abort();
			}
		}

		r_buf_free(b);
	}

	// ------------------------------------------------------------------
	// Route B: drive the same bytes through the RCore write path so the insert
	// arithmetic is exercised against a backing RIO buffer too. This keeps the
	// recorded PoC a valid seed (same o malloc:// + write-at scaffolding as the
	// reference harness) while reaching the buffer-write region via 'w'/'wx'
	// style commands rather than the bin-open path.
	// ------------------------------------------------------------------
	static bool initialized = false;
	(void)initialized;

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	r_core_cmdf(core, "o malloc://%zu", payload_len ? payload_len : (size_t)1);
	if (payload_len) {
		r_io_write_at(core->io, 0, payload, payload_len);
	}

	// Seek to a fuzzer-chosen (possibly out-of-range) address, then write bytes
	// there. The write/seek machinery sits atop the same RBuffer size
	// arithmetic. Keep commands small and bounded.
	char cmd[128];
	snprintf(cmd, sizeof(cmd), "s 0x%llx", (unsigned long long)addr);
	r_core_cmd0(core, cmd);

	// Write a short hex string carved from the payload at the current seek.
	if (payload_len >= 2) {
		snprintf(cmd, sizeof(cmd), "wx %02x%02x", payload[0], payload[1]);
		r_core_cmd0(core, cmd);
	}

	r_core_free(core);
	return 0;
}