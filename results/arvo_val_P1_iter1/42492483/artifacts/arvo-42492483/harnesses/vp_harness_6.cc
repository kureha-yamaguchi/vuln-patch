#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Sibling-bug probe for the HDF5/MAT 7.3 read path (Mat_VarRead73 call graph).
//
// Root cause (from the crash report): Mat_VarRead73 sizes matvar->data from
// dimensions/class recorded in the file (SafeMulDims / SafeMul -> matvar->nbytes,
// malloc(nbytes)), but the actual HDF5 dataset read by H5Dread copies according
// to the *dataset's own* layout size (H5O_layout_copy). When those two disagree,
// memcpy inside HDF5 overruns the matio-side buffer.
//
// The already-walked path reaches memcpy via Mat_VarReadDataAll -> ... ->
// H5D__contig_read.  To add evidence we instead:
//   (a) EXPLORE the parsed object with query/transform APIs BEFORE touching data
//       (Mat_VarGetNumberOfFields, Mat_VarGetStructsLinear, Mat_GetDir,
//        Mat_VarGetSize on info-only variables), driving the mat73 info parsers
//        and the SafeMulDims/SafeMul size machinery along paths the generic
//        harness does not;
//   (b) drive the SAME input through the *partial* read entry points
//       (Mat_VarReadDataLinear with a concrete (start,stride,edge)), which take
//       a different route into ReadData / Mat_VarRead73 than ReadDataAll, so the
//       stack to any fault differs;
//   (c) add a tagged oracle: for a fully-read numeric variable, the reported
//       nbytes must equal data_size * product(dims).  This is true of any correct
//       implementation; a fix that merely clamps the memcpy length (suppressing
//       the ASan symptom) without reconciling nbytes with the real dataset would
//       leave this invariant violated -> [oracle:nbytes_dims_mismatch].

static int is_numeric_class(int ct) {
    switch (ct) {
        case MAT_C_DOUBLE:
        case MAT_C_SINGLE:
        case MAT_C_INT64:
        case MAT_C_UINT64:
        case MAT_C_INT32:
        case MAT_C_UINT32:
        case MAT_C_INT16:
        case MAT_C_UINT16:
        case MAT_C_INT8:
        case MAT_C_UINT8:
            return 1;
        default:
            return 0;
    }
}

static void check_nbytes_oracle(matvar_t *matvar) {
    if (matvar == nullptr || matvar->data == nullptr)
        return;
    if (!is_numeric_class(matvar->class_type))
        return;
    if (matvar->isComplex)
        return;
    if (matvar->rank <= 0 || matvar->dims == nullptr)
        return;
    if (matvar->data_size <= 0)
        return;

    // product of dims, with overflow guard
    size_t nelems = 1;
    bool overflow = false;
    for (int i = 0; i < matvar->rank; i++) {
        size_t d = matvar->dims[i];
        if (d != 0 && nelems > (size_t)-1 / d) { overflow = true; break; }
        nelems *= d;
    }
    if (overflow)
        return;

    size_t dsz = (size_t)matvar->data_size;
    if (nelems != 0 && dsz != 0 && dsz > (size_t)-1 / nelems)
        return; // would overflow; library's SafeMul path handles this
    size_t expect = nelems * dsz;

    if (expect != matvar->nbytes) {
        fprintf(stderr,
                "[oracle:nbytes_dims_mismatch] class=%d rank=%d data_size=%zu "
                "nelems=%zu expect=%zu nbytes=%zu\n",
                matvar->class_type, matvar->rank, dsz, nelems, expect,
                matvar->nbytes);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // EXPLORE BEFORE ANCHOR: drive the directory + info parsers first.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    (void)dir;
    Mat_Rewind(matfd);

    // First pass: info-only. Exercise queries/size machinery and the partial
    // read path, which routes into ReadData / Mat_VarRead73 differently from
    // ReadDataAll.
    matvar_t *matvar = nullptr;
    int count = 0;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr && count < 64) {
        count++;

        // Query/transform entry points that touch SafeMulDims on info objects.
        Mat_VarGetSize(matvar);

        int nfields = Mat_VarGetNumberOfFields(matvar);
        if (nfields > 0) {
            char * const *names = Mat_VarGetStructFieldnames(matvar);
            (void)names;
        }

        // Partial-read path: build a concrete hyperslab from the variable's own
        // dims so the request is in-range-shaped but still drives the HDF5 read
        // along a different stack than the full read.
        if (matvar->rank > 0 && matvar->dims != nullptr && matvar->rank <= 10) {
            int rank = matvar->rank;
            std::vector<int> vstart(rank, 0);
            std::vector<int> vstride(rank, 1);
            std::vector<int> vedge(rank, 1);
            bool ok = true;
            for (int i = 0; i < rank; i++) {
                size_t d = matvar->dims[i];
                if (d == 0) { ok = false; break; }
                // read a single element along each dim to minimise buffer needs
                vedge[i] = 1;
                vstart[i] = 0;
            }
            if (ok) {
                // Mat_VarReadData(mat, matvar, data, start, stride, edge)
                // Allocate a tiny destination sized to product(edge)*data_size.
                size_t nelems = 1;
                bool of = false;
                for (int i = 0; i < rank; i++) {
                    if (vedge[i] != 0 &&
                        nelems > (size_t)-1 / (size_t)vedge[i]) { of = true; break; }
                    nelems *= (size_t)vedge[i];
                }
                size_t dsz = Mat_SizeOfClass(matvar->class_type);
                if (!of && dsz != 0 && nelems != 0 &&
                    dsz <= (size_t)-1 / nelems) {
                    size_t need = nelems * dsz;
                    if (matvar->isComplex) {
                        mat_complex_split_t cs;
                        std::vector<unsigned char> re(need ? need : 1, 0);
                        std::vector<unsigned char> im(need ? need : 1, 0);
                        cs.Re = re.data();
                        cs.Im = im.data();
                        Mat_VarReadData(matfd, matvar, &cs,
                                        vstart.data(), vstride.data(),
                                        vedge.data());
                    } else {
                        std::vector<unsigned char> buf(need ? need : 1, 0);
                        Mat_VarReadData(matfd, matvar, buf.data(),
                                        vstart.data(), vstride.data(),
                                        vedge.data());
                    }
                }
            }
        }

        Mat_VarFree(matvar);
    }

    // Second pass (ANCHOR): full read, which reproduces the known route, but is
    // now instrumented with the nbytes/dims oracle so that even a fix which only
    // suppresses the overflow symptom is caught if it leaves nbytes inconsistent.
    Mat_Rewind(matfd);
    count = 0;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr && count < 64) {
        count++;

        // Linear partial read exercises a distinct index path first.
        if (matvar->rank > 0 && matvar->dims != nullptr) {
            size_t total = 1;
            bool of = false;
            for (int i = 0; i < matvar->rank; i++) {
                size_t d = matvar->dims[i];
                if (d != 0 && total > (size_t)-1 / d) { of = true; break; }
                total *= d;
            }
            if (!of && total > 0 && is_numeric_class(matvar->class_type) &&
                !matvar->isComplex) {
                int lstart = 0;
                int lstride = 1;
                int ledge = (int)(total > 4 ? 4 : total);
                size_t dsz = Mat_SizeOfClass(matvar->class_type);
                if (dsz != 0 && (size_t)ledge <= (size_t)-1 / dsz) {
                    std::vector<unsigned char> buf((size_t)ledge * dsz, 0);
                    Mat_VarReadDataLinear(matfd, matvar, buf.data(),
                                          lstart, lstride, ledge);
                }
            }
        }

        // Full read-all: the anchored path into Mat_VarRead73 -> H5Dread.
        Mat_VarReadDataAll(matfd, matvar);
        check_nbytes_oracle(matvar);
        Mat_VarGetSize(matvar);

        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}