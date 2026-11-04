#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* obj_string_stream is declared in decode.h / decode_r2007 interface; it is
   listed as a project function already linkable in this build. */
extern int obj_string_stream (Bit_Chain *restrict dat, Dwg_Object *restrict obj,
                              Bit_Chain *restrict str);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need some bytes to carve a bitsize plus leave payload. */
    if (size < 16)
        return 0;

    /* ---- Route 1: drive the real AC1021 (R2007) decode path. ----
       This exercises decode_R2007 -> read_2007_section_header ->
       dwg_decode_header_variables and, per-object, obj_string_stream,
       so on the FIXED build the whole R2007 route is explored from the
       fuzzer's mutated input. We force the magic to AC1021 so the fuzzer
       starts inside the right dialect regardless of the carved prefix. */
    {
        size_t n = size;
        unsigned char *buf = (unsigned char *)malloc (n);
        if (buf)
        {
            Dwg_Data dwg;
            Bit_Chain dat = { NULL, 0, 0, 0, 0 };
            memcpy (buf, data, n);
            /* Splice the R2007 version magic into the first 6 bytes. */
            if (n >= 6)
                memcpy (buf, "AC1021", 6);
            memset (&dwg, 0, sizeof (dwg));
            dat.chain = buf;
            dat.size  = n;
            dat.byte  = 0;
            dat.bit   = 0;
            if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
            {
                (void)dwg_decode (&dat, &dwg);
            }
            dwg_free (&dwg);
            free (buf);
        }
    }

    /* ---- Route 2: direct interrogation of obj_string_stream's root cause. ----
       obj_string_stream computes str positions from obj->bitsize and then
       calls bit_read_B(str) after only a partial overflow check. We give the
       fuzzer full control over bitsize and over the str chain size, so it can
       place str->byte at/past the buffer end exactly like the header path. */
    {
        /* Carve a 32-bit bitsize from the leading bytes (no clamping). */
        BITCODE_RL bitsize =
            (BITCODE_RL)((uint32_t)data[0]
                         | ((uint32_t)data[1] << 8)
                         | ((uint32_t)data[2] << 16)
                         | ((uint32_t)data[3] << 24));

        /* Carve a str buffer size so the guard arithmetic is fuzzer-driven. */
        uint32_t str_len = ((uint32_t)data[4] | ((uint32_t)data[5] << 8));
        /* The payload is the remainder of the input. */
        const uint8_t *payload = data + 6;
        size_t payload_len = size - 6;

        if (str_len == 0)
            str_len = 1;
        if (str_len > payload_len)
            str_len = (uint32_t)payload_len;
        if (str_len == 0)
            return 0;

        {
            unsigned char *strbuf = (unsigned char *)malloc (str_len);
            if (strbuf)
            {
                Dwg_Object obj;
                Bit_Chain str = { NULL, 0, 0, 0, 0 };

                memcpy (strbuf, payload, str_len);

                memset (&obj, 0, sizeof (obj));
                obj.bitsize = bitsize;          /* fuzzer owns this */
                obj.size    = str_len;
                obj.has_strings = 0;

                str.chain = strbuf;
                str.size  = str_len;
                /* Start str->byte somewhere inside the buffer, fuzzer-controlled,
                   so old_byte varies and the guard relation is stressed. */
                str.byte  = (unsigned long)(data[6 < size ? (size - 1) : 0] % str_len);
                str.bit   = 0;

                {
                    unsigned long size_before = str.size;
                    int rc = obj_string_stream (&str, &obj, &str);

                    /* Metamorphic oracle: when obj_string_stream reports success
                       (rc == 0) it has, by its own contract, validated the string
                       stream position and must leave str->byte strictly within the
                       (possibly updated) str->size. Any correct implementation that
                       returns success must not have advanced the read cursor past
                       the end of the backing buffer. If it did, a subsequent
                       bit_read_* would over-read -- the very class of bug under
                       analysis -- even if ASan did not fire on this particular
                       allocation. */
                    if (rc == 0)
                    {
                        if (str.byte > str.size)
                        {
                            fprintf (stderr,
                                     "[oracle:strstream-pos] obj_string_stream "
                                     "returned success but str->byte=%lu > "
                                     "str->size=%lu (before=%lu, bitsize=%u)\n",
                                     (unsigned long)str.byte,
                                     (unsigned long)str.size,
                                     size_before,
                                     (unsigned)bitsize);
                            abort ();
                        }
                    }
                }

                free (strbuf);
            }
        }
    }

    return 0;
}