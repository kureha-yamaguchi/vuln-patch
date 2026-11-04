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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/*
 * Root cause under analysis:
 *   is64Bit(uint16_t id) { return insns[id].is64bit; }
 * getID() can hand is64Bit() an instruction ID that indexes past the
 * global insns[] table, producing a global-buffer-overflow READ.
 *
 * The PoC (62 f1 fd 20 15 20 ...) is an EVEX-prefixed x86-64 instruction;
 * the EVEX decode path in getID() is what yields the bad ID. We drive the
 * fuzzed bytes directly into cs_disasm on x86, the same byte->buffer mapping
 * the reference harness uses (whole input is the code buffer, no prefix),
 * then explore sibling routes into getID()/is64Bit():
 *   - 64-bit mode (anchor: ATTR_64BIT path),
 *   - 32-bit mode (no ATTR_64BIT: different attrMask -> different ID),
 *   - detail enabled (different cs_disasm allocation / fill_insn path).
 */

static void run_mode(cs_arch arch, cs_mode mode, int detail,
                     const uint8_t *data, size_t size)
{
    csh handle;
    cs_insn *insn = NULL;
    size_t count;

    if (cs_open(arch, mode, &handle) != CS_ERR_OK)
        return;

    if (detail)
        cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    /* Same bytes->API mapping as the reference harness: the entire input
     * buffer is the code stream. No length prefix, no re-encoding. */
    count = cs_disasm(handle, data, size, 0x1000, 0, &insn);

    if (count > 0 && insn)
        cs_free(insn, count);

    cs_close(&handle);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* Anchor: the exact mode the PoC was shaped for. */
    run_mode(CS_ARCH_X86, CS_MODE_64, 0, data, size);

    /* Sibling route 1: same bytes, 64-bit mode with detail -> different
     * cs_disasm allocation / fill_insn path, same getID()/is64Bit() core. */
    run_mode(CS_ARCH_X86, CS_MODE_64, 1, data, size);

    /* Sibling route 2: 32-bit mode. getID() builds attrMask without
     * ATTR_64BIT, so decode() reaches a different InstrUID -> another way
     * the instruction ID fed to is64Bit() can go out of range. */
    run_mode(CS_ARCH_X86, CS_MODE_32, 0, data, size);

    /* Sibling route 3: 16-bit mode, another attrMask shape into getID(). */
    run_mode(CS_ARCH_X86, CS_MODE_16, 0, data, size);

    return 0;
}