#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdio.h>

enum {
#define OPCODE(name, format) FUZZ_OP_##name,
#include "mruby/ops.h"
#undef OPCODE
};

extern mrb_value mrb_load_irep(mrb_state *mrb, const uint8_t *bin);
extern mrb_value mrb_load_detect_file_cxt(mrb_state *mrb, FILE *fp,
                                           mrbc_context *c);

static void put16(uint8_t *p, size_t *pos, unsigned int v)
{
    p[(*pos)++] = (uint8_t)(v >> 8);
    p[(*pos)++] = (uint8_t)v;
}

static void put32(uint8_t *p, size_t *pos, unsigned int v)
{
    p[(*pos)++] = (uint8_t)(v >> 24);
    p[(*pos)++] = (uint8_t)(v >> 16);
    p[(*pos)++] = (uint8_t)(v >> 8);
    p[(*pos)++] = (uint8_t)v;
}

static void set32(uint8_t *p, size_t at, unsigned int v)
{
    p[at]     = (uint8_t)(v >> 24);
    p[at + 1] = (uint8_t)(v >> 16);
    p[at + 2] = (uint8_t)(v >> 8);
    p[at + 3] = (uint8_t)v;
}

static unsigned int crc16(const uint8_t *p, size_t n)
{
    unsigned int crc = 0;
    while (n--) {
        unsigned int i;
        crc ^= (unsigned int)*p++ << 8;
        for (i = 0; i < 8; i++) {
            crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) : (crc << 1);
            crc &= 0xffff;
        }
    }
    return crc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char hex[] = "0123456789abcdef";
    uint8_t bin[128];
    char ruby[2 + 16 * 2 + 2];
    char *code;
    mrb_state *mrb;
    size_t pos = 0, section_at, record_at, i, name_len;
    unsigned int opcode;
    FILE *fp;

    if (size < 1 || size == (size_t)-1) return 0;

    /* Preserve the reference target's exact bytes-to-source mapping. */
    code = (char *)malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    name_len = 1 + (data[2 % size] & 15);
    switch (data[0] & 3) {
    case 0:  opcode = FUZZ_OP_LOADSYM; break;
    case 1:  opcode = FUZZ_OP_GETGV;   break;
    case 2:  opcode = FUZZ_OP_GETSV;   break;
    default: opcode = FUZZ_OP_GETIV;   break;
    }

    memcpy(bin + pos, "RITE0300", 8); pos += 8;
    put16(bin, &pos, 0);                 /* Filled in after construction. */
    put32(bin, &pos, 0);                 /* Total binary size. */
    memcpy(bin + pos, "MATZ0000", 8); pos += 8;

    section_at = pos;
    memcpy(bin + pos, "IREP", 4); pos += 4;
    put32(bin, &pos, 0);                 /* IREP section size. */
    memcpy(bin + pos, "0300", 4); pos += 4;

    record_at = pos;
    put32(bin, &pos, 0);                 /* IREP record size. */
    put16(bin, &pos, 1);                 /* nlocals */
    put16(bin, &pos, 2);                 /* nregs: self and result */
    put16(bin, &pos, 0);                 /* child ireps */
    put16(bin, &pos, 0);                 /* catch handlers */
    put32(bin, &pos, 5);                 /* instruction bytes */
    bin[pos++] = (uint8_t)opcode;
    bin[pos++] = 1;
    bin[pos++] = data[1 % size];         /* Entire 8-bit symbol-index range. */
    bin[pos++] = FUZZ_OP_RETURN;
    bin[pos++] = 1;
    put16(bin, &pos, 0);                 /* pool entries */
    put16(bin, &pos, 1);                 /* one interned symbol */
    put16(bin, &pos, (unsigned int)name_len);
    for (i = 0; i < name_len; i++)
        bin[pos++] = data[(4 + i) % size];
    bin[pos++] = 0;

    set32(bin, record_at, (unsigned int)(pos - record_at));
    set32(bin, section_at + 4, (unsigned int)(pos - section_at));
    memcpy(bin + pos, "END\0", 4); pos += 4;
    put32(bin, &pos, 8);
    set32(bin, 10, (unsigned int)pos);
    i = 8;
    put16(bin, &i, crc16(bin + 10, pos - 10));

    /* Exercise a distinct compile-and-execute entry point before the
       context-free RITE loader or the recorded source-code anchor. */
    ruby[0] = ':';
    ruby[1] = '"';
    for (i = 0; i < name_len; i++) {
        uint8_t b = data[(4 + i) % size];
        ruby[2 + 2 * i] = hex[b >> 4];
        ruby[3 + 2 * i] = hex[b & 15];
    }
    ruby[2 + 2 * name_len] = '"';
    ruby[3 + 2 * name_len] = '\n';

    mrb = mrb_open();
    if (mrb) {
        fp = tmpfile();
        if (fp) {
            size_t ruby_len = 4 + 2 * name_len;
            if (fwrite(ruby, 1, ruby_len, fp) == ruby_len &&
                fseek(fp, 0, SEEK_SET) == 0) {
                (void)mrb_load_detect_file_cxt(mrb, fp, NULL);
            }
            fclose(fp);
        }
        (void)mrb_load_irep(mrb, bin);
        mrb_close(mrb);
    }

    /* A fresh state keeps the recorded PoC's original execution path intact. */
    mrb = mrb_open();
    if (mrb) {
        (void)mrb_load_string(mrb, code);
        mrb_close(mrb);
    }
    free(code);
    return 0;
}