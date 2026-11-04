#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <inttypes.h>

#include <capstone/capstone.h>

/*
 * Root-cause harness for the X86 is64Bit / getID global-buffer-overflow.
 *
 * Crash path (from the report):
 *   cs_disasm -> X86_getInstruction -> decodeInstruction -> getID -> is64Bit
 *
 * is64Bit() does `insns[id].is64bit` with an instructionID computed in getID()
 * via the attribute-mask / context tables. A crafted EVEX/VEX prefix stream
 * can drive getID() to produce an instructionID that indexes past the `insns[]`
 * table bounds, so is64Bit() reads out of bounds. The PoC (00 62 f1 fd 20 ...)
 * starts with 0x62 (EVEX prefix) in 64-bit mode.
 *
 * The reference harness picks a platform index and feeds the rest of the bytes
 * to cs_disasm(). We keep the exact bytes-to-API mapping for the X86-64 anchor
 * (the mode the PoC was shaped for), but EXPLORE by:
 *   - driving the same bytes through BOTH X86-64 and X86-32 (sibling context),
 *   - toggling detail mode (exercises fill_insn / insn_id post-processing),
 *   - running a second, re-entrant disassembly pass at a shifted offset,
 *   - optionally routing through cs_disasm_ex (sibling public entry point).
 *
 * We do NOT hard-code the PoC; mutations drive new instructionID values.
 */

static void run_one(cs_arch arch, cs_mode mode, bool detail,
                    const uint8_t *code, size_t code_len, uint64_t addr)
{
    csh handle;
    if (cs_open(arch, mode, &handle) != CS_ERR_OK)
        return;

    cs_option(handle, CS_OPT_DETAIL, detail ? CS_OPT_ON : CS_OPT_OFF);

    cs_insn *insn = NULL;
    size_t count = cs_disasm(handle, code, code_len, addr, 0, &insn);
    if (count > 0 && insn)
        cs_free(insn, count);

    /* Sibling entry point: deprecated cs_disasm_ex drives the same region. */
    insn = NULL;
    count = cs_disasm_ex(handle, code, code_len, addr, 1, &insn);
    if (count > 0 && insn)
        cs_free(insn, count);

    cs_close(&handle);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    /*
     * Anchor: pass (data, size) straight to the X86 disassembler the same way
     * the reference harness would after selecting an X86 platform. No length
     * prefix, no re-encoding -- the raw bytes ARE the code stream.
     *
     * The first byte is used only to vary the exploration knobs so mutations
     * can reach different contexts; the full buffer is still handed to the
     * disassembler as the code stream (the PoC's 0x62 EVEX prefix survives at
     * offset 0 of the primary pass).
     */
    const uint8_t *code = data;
    size_t code_len = size;

    uint8_t knob = data[0];

    /* Primary anchor path: X86-64, where the PoC's EVEX stream is decoded. */
    run_one(CS_ARCH_X86, CS_MODE_64, (knob & 1) != 0, code, code_len, 0x1000);

    /* Sibling context: same bytes, 32-bit mode -> different attrMask/context,
       same getID/is64Bit table lookup. */
    run_one(CS_ARCH_X86, CS_MODE_32, (knob & 2) != 0, code, code_len, 0x1000);

    /* Sibling context: 16-bit mode exercises the MODE_16BIT branches in getID. */
    run_one(CS_ARCH_X86, CS_MODE_16, (knob & 4) != 0, code, code_len, 0x1000);

    /*
     * Re-entrant / shifted pass: feed the stream starting one byte in, so a
     * different byte becomes the (potential) EVEX prefix and getID is driven
     * from a different starting opcode alignment.
     */
    if (code_len > 1) {
        run_one(CS_ARCH_X86, CS_MODE_64, (knob & 8) != 0,
                code + 1, code_len - 1, 0x2000);
    }

    return 0;
}