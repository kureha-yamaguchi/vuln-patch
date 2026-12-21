#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

enum {
#define OPCODE(name, format) OP_##name,
#include "mruby/ops.h"
#undef OPCODE
};

/* Public API signature shown in src/load.c. */
MRB_API mrb_value mrb_load_irep(mrb_state *mrb, const uint8_t *bin);

static void put16(uint8_t *p, size_t n)
{
    p[0] = (uint8_t)(n >> 8);
    p[1] = (uint8_t)n;
}

static void put32(uint8_t *p, size_t n)
{
    p[0] = (uint8_t)(n >> 24);
    p[1] = (uint8_t)(n >> 16);
    p[2] = (uint8_t)(n >> 8);
    p[3] = (uint8_t)n;
}

static uint16_t crc16(const uint8_t *p, size_t n)
{
    uint16_t crc = 0;
    size_t i;
    int bit;

    for (i = 0; i < n; ++i) {
        crc ^= (uint16_t)p[i] << 8;
        for (bit = 0; bit < 8; ++bit)
            crc = (uint16_t)((crc << 1) ^ ((crc & 0x8000) ? 0x1021 : 0));
    }
    return crc;
}

static void run_irep(const uint8_t *bin)
{
    mrb_state *mrb = mrb_open();
    if (mrb) {
        mrb_load_irep(mrb, bin);
        mrb_close(mrb);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t bin[128];
    size_t p = 0, section, record, sym_len, total;
    uint16_t crc;
    char *code;
    mrb_state *mrb;

    if (size < 1 || size == (size_t)-1)
        return 0;

    /*
     * Construct a RITE image containing one interned symbol and an
     * instruction that references it. The symbol-table index is the
     * unmodified first fuzz byte: values 0 through 255 are all reachable
     * even though the constructed table has only one entry.
     */
    sym_len = size > 3 ? size - 3 : 0;
    if (sym_len > 24)
        sym_len = 24;

    memcpy(bin + p, "RITE0300", 8); p += 8;
    p += 2;                         /* checksum, filled below */
    p += 4;                         /* binary size */
    memcpy(bin + p, "MATZ0000", 8); p += 8;

    section = p;
    memcpy(bin + p, "IREP", 4); p += 4;
    p += 4;                         /* section size */
    memcpy(bin + p, "0300", 4); p += 4;

    record = p;
    p += 4;                         /* record size */
    put16(bin + p, 1); p += 2;      /* nlocals */
    put16(bin + p, 2); p += 2;      /* nregs */
    put16(bin + p, 0); p += 2;      /* child ireps */
    put16(bin + p, 0); p += 2;      /* catch handlers */
    put32(bin + p, 5); p += 4;      /* instruction bytes */

    bin[p++] = OP_LOADSYM;
    bin[p++] = 1;
    bin[p++] = data[0];
    bin[p++] = OP_RETURN;
    bin[p++] = 1;

    put16(bin + p, 0); p += 2;      /* pool entries */
    put16(bin + p, 1); p += 2;      /* symbol entries */
    put16(bin + p, sym_len); p += 2;
    if (sym_len) {
        memcpy(bin + p, data + 3, sym_len);
        p += sym_len;
    }
    bin[p++] = 0;

    put32(bin + record, p - record);
    put32(bin + section + 4, p - section);

    memcpy(bin + p, "END\0", 4); p += 4;
    put32(bin + p, 8); p += 4;
    total = p;
    put32(bin + 10, total);

    /* Exercise the binary route before the recorded source-code anchor. */
    crc = crc16(bin + 22, total - 22);
    put16(bin + 8, crc);
    run_irep(bin);

    /* Also accommodate RITE readers that checksum from the size field. */
    {
        uint16_t other = crc16(bin + 10, total - 10);
        if (other != crc) {
            put16(bin + 8, other);
            run_irep(bin);
        }
    }

    /* Preserve the reference harness's exact bytes-to-source mapping. */
    code = (char *)malloc(size + 1);
    if (!code)
        return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }
    free(code);
    return 0;
}