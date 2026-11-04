#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <inttypes.h>
#include <string.h>

#include <capstone/capstone.h>

/*
 * Root cause under analysis:
 *   is64Bit(uint16_t id) does `return insns[id].is64bit;` with no bound check
 *   on `id`. `id` comes from getID() -> getIDWithAttrMask() -> decode(),
 *   i.e. a table lookup indexed by decoded opcode/context. A malformed
 *   (notably EVEX/VEX) instruction stream can drive the decode tables to an
 *   instructionID that is out of range (or that otherwise lands on an entry
 *   that then gets indexed into insns[]), producing a global-buffer-overflow
 *   READ inside is64Bit().
 *
 * The recorded PoC bytes (00 62 f1 fd 20 15 20) begin an EVEX-prefixed
 * sequence (0x62 is the EVEX escape) in X86-64 mode. The reference harness
 * feeds the raw fuzz bytes straight into cs_disasm() with no re-encoding,
 * so we keep exactly that bytes->API mapping for the anchor path:
 * X86 / 64-bit, buffer = data, size = size.
 *
 * To EXPLORE around the anchor (and hit getID/is64Bit along paths the fix
 * did not harden), we also drive the same bytes through:
 *   - several X86 modes (16/32/64) whose different attrMask bits select
 *     different decode-table contexts feeding the same insns[] index,
 *   - detail on/off (exercises fill_insn / printer and re-entrant decode),
 *   - cs_disasm_ex (the deprecated sibling entry point that shares cs_disasm),
 *   - a sweeping offset so relative/branch handling varies.
 * The first byte of the fuzz input selects the configuration, so the fuzzer
 * can mutate the PoC to reach all of them; the remaining bytes are the raw
 * code buffer, preserving the PoC's byte-to-API mapping.
 */

static void run_one(cs_arch arch, cs_mode mode, int detail, int use_ex,
                    uint64_t offset, const uint8_t *code, size_t len)
{
    csh handle;
    cs_insn *insn = NULL;
    size_t count;

    if (cs_open(arch, mode, &handle) != CS_ERR_OK)
        return;

    if (detail)
        cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    if (use_ex)
        count = cs_disasm_ex(handle, code, len, offset, 0, &insn);
    else
        count = cs_disasm(handle, code, len, offset, 0, &insn);

    if (count > 0 && insn)
        cs_free(insn, count);

    cs_close(&handle);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    /* First byte selects the exploration configuration; the rest is the
     * raw instruction buffer handed verbatim to the disassembler. */
    uint8_t sel = data[0];
    const uint8_t *code = data + 1;
    size_t len = size - 1;

    /* The anchor path: X86-64, exactly as the reference harness would feed
     * the PoC. Always exercise it so the seed reproduces regardless of sel. */
    run_one(CS_ARCH_X86, CS_MODE_64, 0, 0, 0, code, len);

    /* Explore sibling configurations driven by the mutated selector byte. */
    switch (sel & 0x07) {
        case 0:
            run_one(CS_ARCH_X86, CS_MODE_32, 0, 0, 0, code, len);
            break;
        case 1:
            run_one(CS_ARCH_X86, CS_MODE_16, 0, 0, 0, code, len);
            break;
        case 2:
            run_one(CS_ARCH_X86, CS_MODE_64, 1, 0, 0, code, len);
            break;
        case 3:
            run_one(CS_ARCH_X86, CS_MODE_32, 1, 0, 0, code, len);
            break;
        case 4:
            run_one(CS_ARCH_X86, CS_MODE_64, 0, 1, 0, code, len);
            break;
        case 5:
            run_one(CS_ARCH_X86, CS_MODE_32, 0, 1,
                    ((uint64_t)sel << 8), code, len);
            break;
        case 6:
            /* re-entrant: same bytes through detail+ex in 64-bit mode */
            run_one(CS_ARCH_X86, CS_MODE_64, 1, 1, 0x1000, code, len);
            break;
        case 7:
            /* feed the WHOLE input (including selector) as code in 64-bit,
             * preserving the exact PoC byte stream when sel==0x00... */
            run_one(CS_ARCH_X86, CS_MODE_64, 0, 0, 0, data, size);
            break;
    }

    return 0;
}