#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include "mruby/ops.h"

MRB_API mrb_value mrb_load_irep_cxt(mrb_state *mrb, const uint8_t *bin,
                                     mrbc_context *c);

enum {
#define OPCODE(name, format) OP_##name,
#include "mruby/ops.h"
#undef OPCODE
};

static void put16(uint8_t *p, unsigned int v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint16_t crc16(const uint8_t *p, size_t n)
{
    uint16_t crc = 0;
    size_t i;

    for (i = 0; i < n; ++i) {
        unsigned int bit;
        crc ^= (uint16_t)p[i] << 8;
        for (bit = 0; bit < 8; ++bit)
            crc = (uint16_t)((crc << 1) ^ ((crc & 0x8000) ? 0x1021 : 0));
    }
    return crc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t image[128];
    size_t n, section, record, name_len, crc_start;
    char *code;
    mrb_state *mrb;
    mrbc_context context;
    mrb_value result;

    if (size < 1 || size > 1024 * 1024)
        return 0;

    /* Preserve the reference target's source-byte mapping for the anchor. */
    code = malloc(size + 1);
    if (!code)
        return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    if (size >= 3) {
        /*
         * One-symbol RITE irep. The instruction's symbol operand is the
         * unmodified first fuzz byte: every byte value, including indices
         * beyond the one-entry symbol table, can reach the VM.
         */
        name_len = size - 2;
        if (name_len > 32)
            name_len = 32;

        n = 0;
        memcpy(image + n, "RITE0300", 8); n += 8;
        n += 2;                         /* CRC, filled below */
        n += 4;                         /* binary size */
        memcpy(image + n, "MATZ0000", 8); n += 8;

        section = n;
        memcpy(image + n, "IREP", 4); n += 4;
        n += 4;                         /* section size */
        memcpy(image + n, "0300", 4); n += 4;

        record = n;
        n += 4;                         /* record size */
        put16(image + n, 1); n += 2;   /* nlocals */
        put16(image + n, 2); n += 2;   /* nregs */
        put16(image + n, 0); n += 2;   /* child ireps */
        put16(image + n, 0); n += 2;   /* catch handlers */
        put32(image + n, 5); n += 4;   /* instruction bytes */

        switch (data[1] & 3) {
        case 1: image[n++] = OP_GETGV; break;
        case 2: image[n++] = OP_GETIV; break;
        case 3: image[n++] = OP_GETCONST; break;
        default: image[n++] = OP_LOADSYM; break;
        }
        image[n++] = 1;                 /* destination register */
        image[n++] = data[0];           /* fuzz-controlled symbol index */
        image[n++] = OP_RETURN;
        image[n++] = 1;

        put16(image + n, 0); n += 2;   /* pool entries */
        put16(image + n, 1); n += 2;   /* symbol entries */
        put16(image + n, (unsigned int)name_len); n += 2;
        memcpy(image + n, data + 2, name_len); n += name_len;
        image[n++] = 0;

        put32(image + record, n - record);
        put32(image + section + 4, n - section);

        memcpy(image + n, "END\0", 4); n += 4;
        put32(image + n, 8); n += 4;
        put32(image + 10, n);

        memset(&context, 0, sizeof(context));
        context.no_exec = 0;

        /*
         * RITE revisions have used both checksum spans. A rejected image
         * returns undef; execute only the first span the loader accepts.
         */
        for (crc_start = 22; crc_start >= 10; crc_start -= 12) {
            put16(image + 8, crc16(image + crc_start, n - crc_start));
            result = mrb_load_irep_cxt(mrb, image, &context);
            if (mrb_type(result) != MRB_TT_UNDEF)
                break;
            mrb->exc = NULL;
            if (crc_start == 10)
                break;
        }
        mrb->exc = NULL;
    }

    mrb_load_string(mrb, code);
    mrb_close(mrb);
    free(code);
    return 0;
}