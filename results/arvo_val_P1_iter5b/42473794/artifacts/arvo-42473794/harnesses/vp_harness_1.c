#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <capstone/capstone.h>

#include <stdint.h>
#include <stddef.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size);

/*
 * H2 route: X86 32-bit decode path -> cs_disasm -> X86_getInstruction ->
 * decodeInstruction -> getID -> is64Bit(insns[id]).
 *
 * Byte mapping kept compatible with the reference harness:
 *   Data[0] selects the platform (0x00 => X86 32-bit, as in the reference
 *   harness's platform table), and Data+1 / Size-1 go to cs_disasm unchanged.
 */

static csh handles[3];
static int handle_ok[3];
static int inited = 0;

static void init_once(void)
{
    static const cs_mode modes[3] = { CS_MODE_32, CS_MODE_64, CS_MODE_16 };
    int i;
    if (inited)
        return;
    inited = 1;
    for (i = 0; i < 3; i++) {
        handle_ok[i] = (cs_open(CS_ARCH_X86, modes[i], &handles[i]) == CS_ERR_OK);
        if (handle_ok[i])
            cs_option(handles[i], CS_OPT_DETAIL, CS_OPT_ON);
    }
}

static volatile unsigned sink;

static void run(csh h, const uint8_t *buf, size_t len, size_t count)
{
    cs_insn *insn = NULL;
    size_t n, j;

    if (len == 0)
        return;
    n = cs_disasm(h, buf, len, 0x1000, count, &insn);
    if (n == 0 || insn == NULL)
        return;
    for (j = 0; j < n; j++) {
        sink += insn[j].id + insn[j].size;
        if (insn[j].detail) {
            cs_x86 *x = &insn[j].detail->x86;
            uint8_t k;
            sink += x->op_count;
            for (k = 0; k < x->op_count && k < 8; k++)
                sink += (unsigned)x->operands[k].type + x->operands[k].size;
        }
    }
    cs_free(insn, n);
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    uint8_t sel;
    unsigned mi;
    csh h;

    if (Size < 1)
        return 0;
    init_once();

    sel = Data[0];
    mi = (unsigned)(sel % 3);   /* 0x00 -> 32-bit, same as reference item 0 */
    if (!handle_ok[mi])
        return 0;
    h = handles[mi];

    cs_option(h, CS_OPT_SYNTAX,
              (sel & 0x40) ? CS_OPT_SYNTAX_ATT : CS_OPT_SYNTAX_INTEL);
    cs_option(h, CS_OPT_DETAIL, (sel & 0x80) ? CS_OPT_OFF : CS_OPT_ON);

    /* 1) Anchor: same bytes-to-API mapping as the reference harness. */
    run(h, Data + 1, Size - 1, 0);

    /* 2) Always also drive the 32-bit decoder on the same bytes (H2). */
    if (mi != 0 && handle_ok[0]) {
        cs_option(handles[0], CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
        cs_option(handles[0], CS_OPT_DETAIL, CS_OPT_ON);
        run(handles[0], Data + 1, Size - 1, 0);
    }

    /*
     * 3) Container for the 32-bit vector-extension dialect: force an
     * EVEX/VEX3/VEX2/XOP escape byte and set the top two bits of the next
     * byte so 32-bit mode treats it as a vector prefix instead of
     * BOUND/LES/LDS/POP. The remaining prefix payload, opcode and modrm
     * bytes come straight from the fuzzer, unclamped.
     */
    if (handle_ok[0] && Size >= 3) {
        static const uint8_t esc[4] = { 0x62, 0xC4, 0xC5, 0x8F };
        uint8_t buf[16];
        size_t plen = Size - 1;
        if (plen > sizeof(buf) - 1)
            plen = sizeof(buf) - 1;
        buf[0] = esc[(sel >> 3) & 3];
        memcpy(buf + 1, Data + 1, plen);
        buf[1] |= 0xC0;
        cs_option(handles[0], CS_OPT_DETAIL,
                  (sel & 0x20) ? CS_OPT_OFF : CS_OPT_ON);
        run(handles[0], buf, plen + 1, 1);
    }

    return 0;
}