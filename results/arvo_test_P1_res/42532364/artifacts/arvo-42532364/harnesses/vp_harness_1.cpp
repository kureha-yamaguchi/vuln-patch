/* Copyright 2023 Google LLC
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at
      http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "../src/headers.h"
#include "../src/conf.h"
#include "../src/file.h"
#include "../src/packmast.h"

// ANCHOR, THEN EXPLORE.
//
// The recorded crash is in PackLinuxElf32::unpack(), reached via the "-t"
// (CMD_TEST) path:  upx_main -> do_files -> do_one_file -> PackMaster::test
// -> Packer::doTest -> ... -> PackLinuxElf32::unpack -> get_le32 -> get_ne32.
//
// The root cause is an out-of-bounds READ inside unpack(): the function reads
// (via get_le32/get_ne32) past the end of a buffer whose size was derived
// from attacker-controlled ELF header / b_info fields (allocation at
// p_lx_elf.cpp:8332). Any UPX command that drives the file into the ELF
// unpack/inspection machinery can hit the same under-validated reads.
//
// This first harness establishes the MOST DIRECT path: it keeps the reference
// harness's bytes->file->(argv) mapping exactly (so the PoC stays a valid
// seed), and drives the fuzzer's input through the -t (test/unpack) command
// — the exact command used in the original crash — while also leaving the door
// open for later harnesses to take the -d / -l / --fileinfo routes into the
// same PackLinuxElf32 region by varying the command selector from the input.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Write the fuzz input verbatim to a temp file — identical byte->file
    // mapping to the reference harness, so the recorded PoC stays valid.
    char infilename[256];
    char outfilename[256];
    snprintf(infilename, sizeof(infilename), "/tmp/libfuzzer.%d", (int) getpid());
    snprintf(outfilename, sizeof(outfilename), "/tmp/libfuzzer.%d.decompressed",
             (int) getpid());

    FILE *fp = fopen(infilename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    // Primary, most-direct route into the crash region: the exact command the
    // original PoC used, "-t" (CMD_TEST), which calls Packer::doTest() ->
    // PackLinuxElf32::unpack().
    {
        char argv_progname[] = "upx";
        char argv_cmd[] = "-t";
        char *argv_data[] = {argv_progname, argv_cmd, infilename};
        try {
            upx_main(3, argv_data);
        } catch (...) {
        }
    }

    // EXPLORE: derive a secondary command from the input so mutations can also
    // steer the SAME parsed ELF state through sibling unpack/inspection entry
    // points (list / fileinfo). These all walk the same PackLinuxElf32 header
    // machinery that performs the under-validated get_le32 reads, but along
    // different call paths than CMD_TEST. We only do this when there is spare
    // input so the anchor remains cheap and dominant.
    if (size >= 1) {
        const char *alt_cmd = nullptr;
        switch (data[size - 1] & 0x03) {
        case 0:
            alt_cmd = "-l"; // CMD_LIST
            break;
        case 1:
            alt_cmd = "--fileinfo"; // CMD_FILEINFO
            break;
        case 2:
            alt_cmd = "-t"; // CMD_TEST again (re-entrant serial reuse)
            break;
        default:
            alt_cmd = nullptr;
            break;
        }
        if (alt_cmd) {
            char argv_progname[] = "upx";
            char altbuf[32];
            snprintf(altbuf, sizeof(altbuf), "%s", alt_cmd);
            char *argv_data[] = {argv_progname, altbuf, infilename};
            try {
                upx_main(3, argv_data);
            } catch (...) {
            }
        }
    }

    unlink(infilename);
    unlink(outfilename);
    return 0;
}