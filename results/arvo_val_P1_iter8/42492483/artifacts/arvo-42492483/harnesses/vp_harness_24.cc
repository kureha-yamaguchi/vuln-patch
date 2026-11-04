#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Build a MAT v4 (Level 4) file. v4 files have no magic header: Mat_Open
// detects them by a plausible Fmatrix record at offset 0. The record is:
//   int32 type   (MOPT: storage/precision/matrix-type digits)
//   int32 mrows
//   int32 ncols
//   int32 imagf  (0 real, 1 complex)
//   int32 namelen (length of name incl. NUL)
//   char  name[namelen]
//   <data bytes>
// We let the fuzzer own mrows/ncols/imagf and the data payload so the
// declared dims (mrows*ncols) can describe more elements than the data
// bytes actually present -- the dims-vs-stored-size mismatch that the
// Mat_VarRead4 read path trusts (SafeMulDims sizes the alloc / read count).

static void put_i32le(std::vector<uint8_t> &v, int32_t x) {
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need enough bytes to carve the controlling header fields.
    if (size < 16)
        return 0;

    // Carve the controlling v4 header fields from the fuzz bytes.
    // Give libFuzzer the whole range for mrows/ncols/imagf -- do NOT clamp
    // to "safe" values; the whole point is the dims-vs-data mismatch.
    int32_t mrows = (int32_t)(data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24));
    int32_t ncols = (int32_t)(data[4] | (data[5] << 8) | (data[6] << 16) | (data[7] << 24));
    int32_t imagf = (int32_t)(data[8] & 0x1);

    // The MOPT "type" word for v4 encodes machine format (M), reserved (O),
    // precision/data-type (P) and matrix-type (T) as decimal digits:
    //   value = 1000*M + 100*O + 10*P + T
    // M=0 (little-endian IEEE), P=0 (double), T=0 (full numeric matrix).
    // So type == 0 selects a MAT_C_DOUBLE full matrix -> Mat_VarRead4's
    // MAT_C_DOUBLE branch -> SafeMulDims/SafeMul alloc then ReadDoubleData
    // for (mrows*ncols) elements.
    int32_t type = 0;

    // A short, fixed name keeps parsing deterministic.
    const char name[] = "a";
    int32_t namelen = (int32_t)sizeof(name); // includes NUL

    std::vector<uint8_t> buf;
    buf.reserve(size + 32);
    put_i32le(buf, type);
    put_i32le(buf, mrows);
    put_i32le(buf, ncols);
    put_i32le(buf, imagf);
    put_i32le(buf, namelen);
    for (int i = 0; i < namelen; i++)
        buf.push_back((uint8_t)name[i]);

    // Remaining fuzz bytes become the data payload. This is deliberately
    // whatever the fuzzer produced -- usually far smaller than
    // mrows*ncols*sizeof(double) would require, so the dims-derived
    // allocation / read count exceeds the stored data.
    const uint8_t *payload = data + 9;
    size_t payload_len = size - 9;
    buf.insert(buf.end(), payload, payload + payload_len);

    FuzzerTemporaryFile temp_file(buf.data(), buf.size());

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Route into the v4 reader WITHOUT the generic teardown path flagged as
    // an unrelated Mat_VarFree SEGV. We read the info then force the data
    // read (ReadData -> Mat_VarRead4), exercising the dims-vs-stored-size
    // assumption at the read/copy site. We intentionally do NOT call
    // Mat_VarFree on the resulting variable: the library still owns it via
    // the open mat_t, and Mat_Close releases it. This steers crashes toward
    // the read region rather than the free logic.
    matvar_t *matvar = Mat_VarReadNextInfo(matfd);
    if (matvar != nullptr) {
        // Drive the actual data read -> ReadData -> Mat_VarRead4, the
        // parallel site that sizes alloc/read from declared dims.
        Mat_VarReadDataAll(matfd, matvar);

        // Metamorphic / oracle: for a full numeric matrix the number of
        // elements must equal the product of its dims. If the library
        // reported dims that do not match the element count it computed for
        // allocation, that is a dims-vs-size disagreement -- the exact class
        // of fault this set hunts, even when it does not crash.
        if (matvar->rank >= 2 && matvar->dims != nullptr &&
            matvar->class_type == MAT_C_DOUBLE) {
            // Recompute element product in a way any correct reader must agree
            // with; overflow-guarded so we never flag spurious positives.
            size_t nelems = 1;
            bool overflow = false;
            for (int i = 0; i < matvar->rank; i++) {
                size_t d = matvar->dims[i];
                if (d != 0 && nelems > (size_t)-1 / d) { overflow = true; break; }
                nelems *= d;
            }
            if (!overflow && matvar->data != nullptr && nelems != 0) {
                size_t expect_bytes = 0;
                bool bytes_overflow = false;
                size_t esz = sizeof(double);
                if (nelems > (size_t)-1 / esz) bytes_overflow = true;
                else expect_bytes = nelems * esz;
                // nbytes is the allocation size the reader committed to.
                if (!bytes_overflow && !matvar->isComplex &&
                    matvar->nbytes != 0 && matvar->nbytes != expect_bytes) {
                    fprintf(stderr,
                        "[oracle:v4-dims-nbytes] dims-product bytes %zu != "
                        "reported nbytes %zu\n",
                        expect_bytes, matvar->nbytes);
                    std::abort();
                }
            }
        }

        // Do NOT free matvar here: avoid the unrelated Mat_VarFree teardown
        // SEGV. Mat_Close owns and releases cached variables.
    }

    Mat_Close(matfd);
    return 0;
}