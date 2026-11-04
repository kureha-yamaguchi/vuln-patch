#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H8: drive the fuzzed MAT (v7.3 / HDF5) container into Mat_VarPrint, the
// library's diagnostic routine. Mat_VarPrint indexes class_type_desc[] and
// data_type_desc[] with matvar->class_type / matvar->data_type and iterates
// nelems_x_nfields over the struct field array using counts from SafeMulDims /
// num_fields -- all taken from attacker-controlled metadata without validation
// against the allocated arrays. This exercises the same "trust the parsed
// dims / counts / type tags" root cause as the PoC, but through the print path
// instead of the HDF5 read path.
//
// Route novelty vs. the accepted set: we call Mat_VarPrint (not in the
// already-called list) after reading variable info, giving the print path real
// work on the fuzzed input before any crash site.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Anchor: keep the reference harness's bytes->API mapping exactly --
    // the raw (data, size) become the MAT file contents, no re-encoding.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Carve one control byte from the tail to decide whether to drive the
    // "info only" (metadata) print or the "with data" print. Both routes feed
    // attacker-controlled class_type/data_type/dims/num_fields into
    // Mat_VarPrint; the data path additionally populates the field array.
    const uint8_t mode = data[size - 1];

    // Walk every variable in the file via the info reader so we get matvar
    // structs whose class_type / data_type / dims / num_fields come straight
    // from the fuzzed metadata.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // For the data-populating variant, optionally read the data so that
        // the MAT_C_STRUCT field-array iteration inside Mat_VarPrint has real
        // (and possibly mismatched) pointers to traverse. This can itself hit
        // the HDF5 read region, but that is a different, already-covered route;
        // the primary target of this harness is the print path below.
        if (mode & 0x01) {
            Mat_VarReadDataAll(matfd, matvar);
        }

        // THE TARGET: Mat_VarPrint. printdata != 0 exercises both the
        // descriptor-table indexing and the struct field-array traversal.
        Mat_VarPrint(matvar, (mode & 0x02) ? 1 : 0);

        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}