#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <capstone/capstone.h>

#include <stdint.h>
#include <stddef.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size);

/*
 * H2: drive getID()/is64Bit() through the X86 decoder with the handle opened
 * in CS_MODE_32 (and neighbouring X86 modes), so the non-64-bit attrMask
 * branches of getID compute the instructionID that is64Bit dereferences.
 *
 * Byte 0 keeps the reference harness's role as "platform selector":
 *   0 -> X86 32 (Intel syntax), same as the reference harness's item 0,
 *        so the recorded PoC lands on the same handle configuration.
 *   1 -> X86 16
 *   2 -> X86 64
 *   3 -> X86 32 (AT&T syntax)
 * Bit 2 of byte 0 additionally enables a sliding re-decode, starting the
 * decoder at each of the first few offsets, so the EVEX/VEX escape can be
 * hit with different preceding bytes and cursor states.
 * The rest (Data+1, Size-1) is passed verbatim to cs_disasm.
 */

#define NUM_HANDLES 4

static csh handles[NUM_HANDLES];
static int handle_ok[NUM_HANDLES];
static int initialized = 0;

static void init_handles(void)
{
    static const cs_mode modes[NUM_HANDLES] = {
        CS_MODE_32, CS_MODE_16, CS_MODE_64, CS_MODE_32
    };
    int i;

    for (i = 0; i < NUM_HANDLES; i++) {
        handle_ok[i] = 0;
        if (cs_open(CS_ARCH_X86, modes[i], &handles[i]) != CS_ERR_OK)
            continue;
        cs_option(handles[i], CS_OPT_DETAIL, CS_OPT_ON);
        if (i == 3) {
            /* AT&T may be compiled out; ignore failure */
            cs_option(handles[i], CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT);
        }
        handle_ok[i] = 1;
    }
    initialized = 1;
}

static void consume_insns(csh h, cs_insn *insn, size_t count)
{
    size_t j;
    volatile unsigned sink = 0;

    for (j = 0; j < count; j++) {
        const char *name = cs_insn_name(h, insn[j].id);
        if (name)
            sink += (unsigned)name[0];
        sink += insn[j].size;
        if (insn[j].detail) {
            sink += insn[j].detail->x86.op_count;
            sink += insn[j].detail->x86.opcode[0];
        }
    }
    (void)sink;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    cs_insn *all_insn = NULL;
    size_t count;
    unsigned sel;
    csh h;
    const uint8_t *code;
    size_t code_size;

    if (Size < 1)
        return 0;
    if (Size > 0x1000)
        Size = 0x1000;

    if (!initialized)
        init_handles();

    sel = Data[0] & 0x03;
    if (!handle_ok[sel])
        return 0;
    h = handles[sel];

    code = Data + 1;
    code_size = Size - 1;
    if (code_size == 0)
        return 0;

    /* Primary pass: same bytes-to-API mapping as the reference harness. */
    count = cs_disasm(h, code, code_size, 0x1000, 0, &all_insn);
    if (count > 0 && all_insn) {
        consume_insns(h, all_insn, count);
        cs_free(all_insn, count);
    }
    all_insn = NULL;

    /* Exploration: re-start the decoder at successive offsets, one insn each,
     * so the malformed prefix sequence is decoded under varied lead-in bytes. */
    if (Data[0] & 0x04) {
        size_t off;
        size_t max_off = code_size < 16 ? code_size : 16;
        for (off = 0; off < max_off; off++) {
            count = cs_disasm(h, code + off, code_size - off,
                              0x1000 + off, 1, &all_insn);
            if (count > 0 && all_insn) {
                consume_insns(h, all_insn, count);
                cs_free(all_insn, count);
            }
            all_insn = NULL;
        }
    }

    /* Also run the same stream through the 32-bit handle when another mode
     * was selected, so every input sees the MODE_32BIT getID branch. */
    if (sel != 0 && handle_ok[0]) {
        count = cs_disasm(handles[0], code, code_size, 0x1000, 0, &all_insn);
        if (count > 0 && all_insn) {
            consume_insns(handles[0], all_insn, count);
            cs_free(all_insn, count);
        }
        all_insn = NULL;
    }

    return 0;
}