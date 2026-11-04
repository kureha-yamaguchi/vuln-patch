#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H8: Mat_VarPrint route.
//
// Root cause under analysis: the MAT v7.3 read/print paths trust attacker-set
// class_type / data_type / dims / num_fields fields parsed from the container
// without validating them against the allocated backing arrays or the fixed
// descriptor tables. Mat_VarPrint indexes class_type_desc[matvar->class_type]
// and data_type_desc[matvar->data_type] (fixed-size 18 / 25 entry tables) and
// loops nelems_x_nfields over fields[i] using SafeMulDims/num_fields-derived
// counts, with no bounds check against the tables or the fields array.
//
// This harness opens a NEW ROUTE: no accepted harness calls Mat_VarPrint.
// We drive the fuzzed bytes through Mat_Open + Mat_VarReadInfo /
// Mat_VarReadNextInfo (metadata parse that fills in class_type, data_type,
// dims, num_fields) and then hand the resulting matvar to Mat_VarPrint with
// printdata=1 to exercise the unchecked table indexing / field iteration.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Anchor: keep the reference harness's bytes-to-API mapping exactly --
    // the whole input is the MAT file, written verbatim to a temp file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Walk the directory so names are populated, then rewind.
    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    // NEW ROUTE: iterate metadata-only variables and feed each to
    // Mat_VarPrint, which no accepted harness exercises. This runs the
    // unchecked class_type/data_type table indexing and the
    // nelems_x_nfields struct-field iteration on fuzzer-controlled fields
    // without ever reading the (possibly overflowing) bulk data first, so on
    // the fixed build the whole path is explorable.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Print metadata only (printdata=0): indexes class_type_desc[],
        // data_type_desc[], and iterates struct fields[] using the
        // dims/num_fields counts straight out of the parsed metadata.
        Mat_VarPrint(matvar, 0);

        // Print with data: forces the read path (ReadData -> Mat_VarRead73)
        // for the same metadata, then re-walks the field arrays. This
        // combines the H8 print route with a data read on the same trusted
        // dims, exercising the table/field indexing after allocation.
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarPrint(matvar, 1);

        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}