#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/proc.h>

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

static unsigned int rite_crc(const uint8_t *p, size_t n)
{
    unsigned int crc = 0;

    while (n--) {
        unsigned int bit;
        crc ^= (unsigned int)*p++ << 8;
        for (bit = 0; bit < 8; bit++) {
            crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) : (crc << 1);
            crc &= 0xffff;
        }
    }
    return crc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *code;
    mrb_state *mrb;
    mrbc_context *ctx;

    if (size < 2 || size > 1024 * 1024) return 0;

    /* Preserve the reference target's source-byte mapping for the seed. */
    code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    ctx = mrbc_context_new(mrb);
    if (ctx) {
        mrb_value template_value;

        /* Obtain a valid terminating instruction sequence from the compiler. */
        ctx->no_exec = TRUE;
        template_value = mrb_load_string_cxt(mrb, "nil", ctx);
        ctx->no_exec = FALSE;

        if (!mrb->exc && mrb_type(template_value) == MRB_TT_PROC) {
            const struct RProc *template_proc =
                (const struct RProc *)mrb_obj_ptr(template_value);
            const mrb_irep *template_irep = template_proc->body.irep;
            size_t template_len = template_irep->ilen;

            if (template_len > 0 && template_len <= 128) {
                uint8_t image[4096] = {0};
                size_t name_len = size - 1;
                size_t section, record, pos = 0;
                size_t instructions = template_len + 3;

                if (name_len > 32) name_len = 32;

                memcpy(image + pos, "RITE0300", 8);
                pos += 8;
                pos += 2;                 /* CRC, filled below */
                pos += 4;                 /* binary size */
                memcpy(image + pos, "MATZ0000", 8);
                pos += 8;

                section = pos;
                memcpy(image + pos, "IREP", 4);
                pos += 4;
                pos += 4;                 /* section size */
                memcpy(image + pos, "0300", 4);
                pos += 4;

                record = pos;
                pos += 4;                 /* record size */
                put16(image + pos, 1);    /* nlocals */
                pos += 2;
                put16(image + pos, 2);    /* nregs: self and R1 */
                pos += 2;
                put16(image + pos, 0);    /* child records */
                pos += 2;
                put16(image + pos, 0);    /* catch handlers */
                pos += 2;
                put32(image + pos, instructions);
                pos += 4;

                /*
                 * OP_LOADSYM R1, index. The entire operand range comes
                 * directly from the input, including indices beyond the
                 * single symbol record below.
                 */
                image[pos++] = 16;
                image[pos++] = 1;
                image[pos++] = data[0];
                memcpy(image + pos, template_irep->iseq, template_len);
                pos += template_len;

                put16(image + pos, 0);    /* pool entries */
                pos += 2;
                put16(image + pos, 1);    /* symbol entries */
                pos += 2;
                put16(image + pos, (unsigned int)name_len);
                pos += 2;
                memcpy(image + pos, data + 1, name_len);
                pos += name_len;

                put32(image + record, pos - record);
                put32(image + section + 4, pos - section);

                memcpy(image + pos, "END\0", 4);
                pos += 4;
                put32(image + pos, 8);
                pos += 4;

                put32(image + 10, pos);
                put16(image + 8, rite_crc(image + 10, pos - 10));

                /* Execute the fuzz-controlled symbol operand via H3 first. */
                mrb_load_irep_cxt(mrb, image, ctx);
            }
        }

        mrbc_context_free(mrb, ctx);
    }

    /* Retain the original seed's exact NUL-terminated source entry point. */
    mrb->exc = NULL;
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}