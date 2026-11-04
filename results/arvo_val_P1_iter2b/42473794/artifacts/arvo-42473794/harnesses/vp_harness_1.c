// the following must precede stdio (woo, thanks msft)
#if defined(_MSC_VER) && _MSC_VER < 1900
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

#include <capstone/capstone.h>

/*
 * Root cause: getID()/is64Bit() can be reached with an instructionID that
 * indexes past the bounds of the insns[] table, giving a global-buffer-overflow
 * READ in is64Bit (insns[id].is64bit).  The crashing PoC is an X86-64 EVEX
 * encoded byte stream (starts with 0x62).  The only public route into
 * decodeInstruction -> getID -> is64Bit is cs_disasm() over the X86 handle.
 *
 * Anchor: feed (data, size) straight into cs_disasm on X86/64 (the PoC mode).
 * Explore: also drive the same bytes through X86/32 and X86/16, through the
 * detail-on handle, through cs_disasm_iter, and at varied offsets/counts so the
 * fuzzer's mutations exercise every path that lands an attacker-chosen
 * instructionID in is64Bit.
 */

static void run_mode(cs_arch arch, cs_mode mode, int detail,
                     const uint8_t *code, size_t len, uint64_t addr)
{
	csh handle;
	cs_insn *insn;
	size_t count;

	if (cs_open(arch, mode, &handle) != CS_ERR_OK)
		return;

	if (detail)
		cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

	/* Primary batch disassembly path: cs_disasm -> X86_getInstruction
	 * -> decodeInstruction -> getID -> is64Bit */
	count = cs_disasm(handle, code, len, addr, 0, &insn);
	if (count > 0)
		cs_free(insn, count);

	/* Streaming path: cs_disasm_iter reuses the same decode machinery via a
	 * different entry, giving a second route through getID/is64Bit. */
	{
		cs_insn *it = cs_malloc(handle);
		if (it) {
			const uint8_t *c = code;
			size_t sz = len;
			uint64_t a = addr;
			int guard = 0;
			while (cs_disasm_iter(handle, &c, &sz, &a, it)) {
				if (++guard > 64)
					break;
			}
			cs_free(it, 1);
		}
	}

	cs_close(&handle);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1)
		return 0;

	/*
	 * Carve a small header out of the first byte to let mutations steer the
	 * decode mode / detail / offset, but keep the remainder passed verbatim
	 * as the code buffer so the recorded 7-byte PoC maps cleanly (its first
	 * byte selects a mode, the rest are the instruction bytes).  We also run
	 * the full buffer unchanged so the PoC itself (which was shaped for the
	 * reference harness feeding raw bytes) still triggers.
	 */
	uint8_t sel = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;
	uint64_t addr = (uint64_t)(sel & 0x0f) << 8;

	/* Anchor: exact PoC mode (X86-64), raw bytes. */
	run_mode(CS_ARCH_X86, CS_MODE_64, 0, data, size, 0x1000);

	/* Explore: other X86 widths with the whole buffer. */
	run_mode(CS_ARCH_X86, CS_MODE_32, 0, data, size, 0x1000);
	run_mode(CS_ARCH_X86, CS_MODE_16, 0, data, size, 0x1000);

	/* Detail-on variants: fill_insn/mapping paths executed after decode. */
	run_mode(CS_ARCH_X86, CS_MODE_64, 1, data, size, 0x1000);

	if (plen > 0) {
		cs_mode mode;
		switch (sel & 0x03) {
			case 0:  mode = CS_MODE_64; break;
			case 1:  mode = CS_MODE_32; break;
			default: mode = CS_MODE_16; break;
		}
		/* carved payload at a mutated offset, detail toggled by sel bit */
		run_mode(CS_ARCH_X86, mode, (sel & 0x80) ? 1 : 0, payload, plen, addr);
	}

	return 0;
}