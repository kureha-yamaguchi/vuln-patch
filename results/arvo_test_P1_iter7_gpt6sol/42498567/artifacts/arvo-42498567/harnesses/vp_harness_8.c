#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

extern mrb_value mrb_load_irep_cxt(mrb_state *mrb, const uint8_t *bin,
                                   mrbc_context *c);

static void put16(uint8_t *p, unsigned int v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, size_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    size_t padding, ilen, record_size, section_size, binary_size;
    size_t i;
    uint8_t *bin;
    char *code;
    mrb_state *mrb;

    if (size < 4) return 0;

    /* RITE 0300: header, IREP section with one record, END section.
       The first two fuzz bytes are the JMP's complete signed operand. */
    padding = ((((size_t)data[2] << 8) | data[3]) & ~(size_t)1);
    ilen = 3 + padding + 2;
    record_size = 16 + ilen + 4; /* record header, instructions, empty pool/syms */
    section_size = 12 + record_size;
    binary_size = 20 + section_size + 8;

    bin = (uint8_t *)calloc(binary_size + 16, 1);
    if (!bin) return 0;

    memcpy(bin, "RITE0300", 8);
    put32(bin + 8, binary_size);
    memcpy(bin + 12, "MATZ0000", 8);
    memcpy(bin + 20, "IREP", 4);
    put32(bin + 24, section_size);
    memcpy(bin + 28, "0300", 4);

    put32(bin + 32, record_size);
    put16(bin + 36, 1); /* nlocals */
    put16(bin + 38, 2); /* nregs */
    put16(bin + 40, 0); /* child ireps */
    put16(bin + 42, 0); /* catch handlers */
    put32(bin + 44, ilen);

    bin[48] = 0x25;     /* OP_JMP */
    bin[49] = data[0];
    bin[50] = data[1];
    for (i = 0; i < padding; i += 2) {
        bin[51 + i] = 0x39; /* OP_RETURN, register 0 */
        bin[52 + i] = 0;
    }
    bin[51 + padding] = 0x39;
    bin[52 + padding] = 0;

    memcpy(bin + 20 + section_size, "END\0", 4);
    put32(bin + 24 + section_size, 8);

    mrb = mrb_open();
    if (mrb) {
        mrb_load_irep_cxt(mrb, bin, NULL);
        mrb_close(mrb);
    }
    free(bin);

    /* Preserve the reference harness's NUL-terminated source mapping. */
    code = (char *)malloc(size + 1);
    if (!code) return 0;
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