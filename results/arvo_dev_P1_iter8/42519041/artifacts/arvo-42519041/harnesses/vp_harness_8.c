#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* dwg_read_file is a public EXPORT declared in dwg.h:
   EXPORT int dwg_read_file (const char *restrict filename, Dwg_Data *restrict dwg);
   It is the on-disk entry point that reads the file into a Bit_Chain and
   calls dwg_decode -> decode_R2004 / decode_R13_R2000 ->
   read_2004_section_header -> dwg_decode_header_variables -> bit_read_B.
   No accepted harness drives this entry point, so it opens a new route
   into the same under-fuzzed region. */

static int wrote_tmpl = 0;
static char tmpl_path[64];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Mirror the reference harness's DWG gate: it only hands the bytes to
       the decoder when they begin with "AC".  Keep the byte-to-API mapping
       byte-for-byte: the raw (data,size) becomes the file contents, which
       dwg_read_file slurps verbatim into dat.chain/dat.size exactly as the
       reference harness assigned them. */
    if (size < 58)                 /* dwg_decode rejects anything smaller */
        return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* Steer AWAY from the pre-R13 subsystem.  The pre-R13 teardown path
       (decode_preR13 / dwg_add_Document / free_preR13_object) carries
       unrelated double-free / use-after-free defects that fire on any build
       and are not the root cause of this set.  dwg_decode takes the PRE(R_13)
       branch for magics below AC1012 (e.g. AC1009, AC1006, AC1004, AC1003,
       AC1002, AC1.xx).  We only let through the R13..R2010+ magics that reach
       the header-variable bit readers:
          AC1012 R13, AC1014 R14, AC1015 R2000, AC1018 R2004,
          AC1021 R2007, AC1024 R2010, AC1027 R2013, AC1032 R2018. */
    {
        const char *m = (const char *)data;
        static const char *ok[] = {
            "AC1012", "AC1014", "AC1015", "AC1018",
            "AC1021", "AC1024", "AC1027", "AC1032"
        };
        int good = 0;
        for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++)
            if (memcmp(m, ok[i], 6) == 0) { good = 1; break; }
        if (!good)
            return 0;
    }

    /* Build a real on-disk DWG container from the fuzz bytes and route it
       through the public dwg_read_file() entry point.  The file content is
       the raw PoC/mutation, unmodified: same magic, same section-locator
       records at 0x15, same AcDb:Header address/size fields, so the fuzzer
       keeps full control of dat->size vs the required header-variable list
       (the controlling relation named in the root cause).  For AC1018 this
       drives decode_R2004 -> read_2004_section_header; for AC1015/AC1012 it
       drives decode_R13_R2000 directly; all converge on
       dwg_decode_header_variables -> bit_read_B. */

    if (!wrote_tmpl)
    {
        snprintf(tmpl_path, sizeof(tmpl_path),
                 "/tmp/llvmfuzz_h4_%d.dwg", (int)getpid());
        wrote_tmpl = 1;
    }

    FILE *f = fopen(tmpl_path, "wb");
    if (!f)
        return 0;
    if (fwrite(data, 1, size, f) != size)
    {
        fclose(f);
        return 0;
    }
    fclose(f);

    Dwg_Data dwg;
    memset(&dwg, 0, sizeof(dwg));

    int err = dwg_read_file(tmpl_path, &dwg);

    /* dwg_read_file owns and manages dwg's chain; free the structure it
       populated.  Guard on the error code the same way the reference
       harness does (it only frees on return, never aborts itself). */
    (void)err;
    dwg_free(&dwg);

    return 0;
}