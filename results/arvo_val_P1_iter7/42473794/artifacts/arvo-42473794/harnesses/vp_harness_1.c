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
 * H2 harness: getID via VEX-3B / VEX-2B / XOP prefixes in X86 64-bit mode.
 *
 * Root cause: getID() computes an instructionID by indexing decode tables
 * keyed on decoded opcode/attribute bytes, then is64Bit() indexes insns[id]
 * assuming id stays within bounds. The EVEX path (0x62) is the recorded PoC;
 * this harness drives the SIBLING VEX/XOP branches (TYPE_VEX_3B /
 * TYPE_VEX_2B / TYPE_XOP in getID) that read vectorExtensionPrefix and feed
 * the same table-lookup machinery.
 *
 * Anchor: we keep the reference harness's byte mapping -- (data,size) is
 * passed straight to cs_disasm as the instruction byte stream, no length
 * prefix, no re-encoding. The recorded PoC (62 f1 fd 20 15 20 ...) stays a
 * valid seed: its EVEX prefix flows through unchanged into the decoder.
 *
 * Explore: we splice a fuzz-chosen VEX/XOP prefix byte (0xC4 / 0xC5 / 0x8F)
 * in front of the raw payload so the fuzzer starts inside the VEX/XOP
 * dialect, and we sweep that decision with one carved selector byte while
 * leaving all the prefix/opcode payload bytes fully fuzzer-controlled (never
 * clamped to "safe" values).
 */

static csh handle_64 = 0;
static int inited = 0;

static void init_once(void)
{
    if (inited)
        return;
    inited = 1;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle_64) != CS_ERR_OK)
        handle_64 = 0;
    /* Keep detail off for speed; the OOB read is in the decoder, not the
     * detail builder. */
}

/* Run one buffer through cs_disasm on the X86/64-bit handle. */
static void run_stream(const uint8_t *buf, size_t len)
{
    cs_insn *insn = NULL;
    size_t count;

    if (!handle_64 || len == 0)
        return;

    count = cs_disasm(handle_64, buf, len, 0x1000, 0, &insn);
    if (insn)
        cs_free(insn, count);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();
    if (!handle_64)
        return 0;

    if (size < 1)
        return 0;

    /*
     * Pass 1 -- ANCHOR: feed the raw bytes straight through, exactly as the
     * reference harness does. This keeps the recorded EVEX PoC working and
     * lets the fuzzer reach getID along whatever prefix path the bytes encode.
     */
    run_stream(data, size);

    /*
     * Pass 2 -- EXPLORE: carve one selector byte and splice a VEX/XOP
     * prefix in front of the remaining payload so the decoder is forced
     * into the TYPE_VEX_3B / TYPE_VEX_2B / TYPE_XOP branches of getID.
     *
     * Byte layout of the carve:
     *   data[0]          -> selector (which prefix dialect)
     *   data[1 .. size-1]-> payload: prefix-remainder + opcode + operands,
     *                        all fuzzer-owned (vectorExtensionPrefix bytes,
     *                        opcode, modrm) that feed the table lookup.
     */
    {
        uint8_t sel = data[0];
        const uint8_t *payload = data + 1;
        size_t payload_len = size - 1;

        /* Build: [prefix byte] + payload. Max prefix is 1 byte here; the
         * decoder itself consumes the following bytes as the VEX/XOP
         * continuation + opcode. */
        uint8_t *buf = (uint8_t *)malloc(payload_len + 1);
        if (!buf)
            return 0;

        switch (sel & 0x03) {
            case 0: buf[0] = 0xC4; break; /* 3-byte VEX  -> TYPE_VEX_3B */
            case 1: buf[0] = 0xC5; break; /* 2-byte VEX  -> TYPE_VEX_2B */
            case 2: buf[0] = 0x8F; break; /* XOP         -> TYPE_XOP    */
            default: buf[0] = 0xC4; break;
        }
        if (payload_len)
            memcpy(buf + 1, payload, payload_len);

        run_stream(buf, payload_len + 1);

        free(buf);
    }

    return 0;
}