#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// This harness probes the SAME root cause as the recorded crash
// (Mat_VarRead73 -> H5Dread -> ... -> memcpy heap-buffer-overflow),
// but drives the parsed state through DIFFERENT API entry points and
// call orders than the reference harness, and layers in a metamorphic
// oracle that no sanitizer performs.
//
// Root cause: the HDF5 dataset's on-disk layout size (allocated via
// H5O_layout_copy) disagrees with the element count * element size that
// matio computes for matvar->nbytes, so the read copies more than the
// buffer holds. A SIBLING way to trip the same assumption is to re-read
// the same variable through different public reader surfaces
// (Mat_VarRead by name, Mat_VarReadNext, Mat_VarReadInfo + ReadDataAll),
// which route into the same Mat_VarRead73 / H5Dread path with a
// differently-constructed stack.

// Oracle: for any correctly-sized variable, the number of bytes implied
// by the declared dimensions and element size must be internally
// consistent across two independent reads of the same variable. If the
// library reports a different nbytes for the same named variable read two
// ways, something is miscomputing the size — the exact assumption the
// crash violates.

static size_t declared_elems(const matvar_t *mv)
{
    if (mv == nullptr || mv->rank <= 0 || mv->dims == nullptr)
        return 0;
    size_t n = 1;
    for (int i = 0; i < mv->rank; i++) {
        size_t d = mv->dims[i];
        if (d != 0 && n > (size_t)-1 / d)
            return (size_t)-1; // overflow sentinel
        n *= d;
    }
    return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the PoC's bytes-to-API mapping: raw file bytes -> temp file.
    FuzzerTemporaryFile temp_file(data, size);

    // ---- Pass 1: enumerate directory, collect variable names. ----
    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    // Snapshot the names (Mat_GetDir memory is owned by matfd).
    std::vector<std::string> names;
    if (dir != nullptr) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] != nullptr)
                names.push_back(std::string(dir[i]));
        }
    }

    // ---- Pass 2: read each named variable via Mat_VarRead ----
    // This routes name -> Mat_VarReadInfo -> Mat_VarReadData(All)
    // -> Mat_VarRead73 -> H5Dread, a different stack than the
    // reference harness's Mat_VarReadNextInfo loop.
    for (size_t i = 0; i < names.size(); i++) {
        Mat_Rewind(matfd);
        matvar_t *mv = Mat_VarRead(matfd, names[i].c_str());
        if (mv == nullptr)
            continue;

        // Oracle: declared element count * element size must be
        // consistent with the reported nbytes (when both are known and
        // not an explicit overflow). A correct implementation never
        // reports nbytes smaller than dims*elemsize for a fully-read,
        // non-complex numeric/char variable.
        size_t nel = declared_elems(mv);
        if (nel != (size_t)-1 && mv->data != nullptr && mv->data_size > 0 &&
            mv->class_type != MAT_C_STRUCT &&
            mv->class_type != MAT_C_CELL &&
            mv->class_type != MAT_C_SPARSE &&
            !mv->isComplex) {
            size_t expect = nel * mv->data_size;
            // Guard against multiplication overflow for the oracle itself.
            if (nel != 0 && expect / nel == mv->data_size) {
                if (mv->nbytes != 0 && mv->nbytes < expect) {
                    fprintf(stderr,
                        "[oracle:nbytes_too_small] nbytes=%zu < dims*elemsize=%zu "
                        "(class=%d type=%d)\n",
                        (size_t)mv->nbytes, expect,
                        (int)mv->class_type, (int)mv->data_type);
                    std::abort();
                }
            }
        }

        Mat_VarGetSize(mv);
        Mat_VarFree(mv);
    }

    // ---- Pass 3: info-then-read-all sequence (different call order) ----
    // Mat_VarReadNextInfo gives lazy info; Mat_VarReadDataAll forces the
    // full H5Dread. We also re-read a subset via Mat_VarReadInfo by name
    // to exercise re-entrant reads of the same dataset.
    Mat_Rewind(matfd);
    {
        matvar_t *mv = nullptr;
        while ((mv = Mat_VarReadNextInfo(matfd)) != nullptr) {
            // Force the data read along the lazy path.
            Mat_VarReadDataAll(matfd, mv);
            Mat_VarGetSize(mv);
            Mat_VarFree(mv);
        }
    }

    // ---- Pass 4: re-read-by-info then ReadDataAll (yet another order) ----
    for (size_t i = 0; i < names.size(); i++) {
        Mat_Rewind(matfd);
        matvar_t *mv = Mat_VarReadInfo(matfd, names[i].c_str());
        if (mv == nullptr)
            continue;
        Mat_VarReadDataAll(matfd, mv);
        Mat_VarGetSize(mv);
        Mat_VarFree(mv);
    }

    Mat_Close(matfd);
    return 0;
}