#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Preserve the reference harness's byte-to-API mapping exactly:
    // the recorded PoC (a MAT 7.3 / HDF5 file beginning with "MATLAB 7.3")
    // must be handed to Mat_Open verbatim so it still anchors the known crash.
    //
    // For inputs that do NOT already look like a MATLAB 7.x header, we splice
    // the fuzz bytes into a minimal MAT v5 container so the fuzzer starts
    // inside the v5 dialect (route to Mat_VarRead5, H4).

    const char magic5[] = "MATLAB 5.0 MAT-file";   // triggers version detect in Mat_Open
    const char magic7[] = "MATLAB 7.";

    bool looks_like_matlab = false;
    if ( size >= 10 ) {
        if ( memcmp(data, "MATLAB", 6) == 0 )
            looks_like_matlab = true;
    }

    std::vector<uint8_t> buf;

    if ( looks_like_matlab ) {
        // Anchor: feed the PoC bytes through completely unchanged.
        buf.assign(data, data + size);
    } else {
        // Build a MAT v5 container around the fuzz bytes.
        // 128-byte header: 116 text + 8 subsys offset + 2 version + 2 endian.
        buf.resize(128, 0);
        size_t hlen = sizeof(magic5) - 1;
        if ( hlen > 116 ) hlen = 116;
        memcpy(buf.data(), magic5, hlen);
        for ( size_t i = hlen; i < 116; i++ )
            buf[i] = ' ';
        // subsys data offset (bytes 116..123) left zero
        // version field (bytes 124..125) = 0x0100
        buf[124] = 0x00;
        buf[125] = 0x01;
        // endian indicator (bytes 126..127) = "IM" -> stored as 'I','M'
        buf[126] = 'I';
        buf[127] = 'M';

        // Carve controlling fields from the fuzz input, then let the rest be
        // the matrix element body so the fuzzer owns dims and tag lengths.
        // We do NOT clamp dims/tag lengths: the whole point is to let the
        // declared-dims vs stored-byte-count mismatch surface in Mat_VarRead5.
        if ( size > 0 ) {
            buf.insert(buf.end(), data, data + size);
        }
    }

    FuzzerTemporaryFile temp_file(buf.data(), buf.size());

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if ( matfd == nullptr )
        return 0;

    // NEW ROUTE: Mat_VarReadNext reads info AND data in a single call, routing
    // through ReadData -> Mat_VarRead5 (v5) / Mat_VarRead73 (v7.3). This public
    // entry point is NOT used by the accepted harness set (which uses
    // Mat_VarReadNextInfo + Mat_VarReadDataAll). Driving the same bytes through
    // it exercises the dims-vs-stored-size assumption on a different path.
    Mat_Rewind(matfd);
    {
        matvar_t *mv = nullptr;
        int guard = 0;
        while ( (mv = Mat_VarReadNext(matfd)) != nullptr && guard < 64 ) {
            Mat_VarGetSize(mv);
            Mat_VarFree(mv);
            guard++;
        }
    }

    // Also exercise the directory + named-read path (Mat_VarRead by name),
    // another public route into ReadData/Mat_VarRead5 distinct from the
    // reference harness's info-only traversal.
    Mat_Rewind(matfd);
    {
        size_t n = 0;
        char **dir = Mat_GetDir(matfd, &n);
        if ( dir != nullptr ) {
            for ( size_t i = 0; i < n && i < 32; i++ ) {
                if ( dir[i] == nullptr )
                    continue;
                matvar_t *mv = Mat_VarRead(matfd, dir[i]);
                if ( mv != nullptr ) {
                    Mat_VarGetSize(mv);
                    Mat_VarFree(mv);
                }
            }
        }
    }

    // Finally keep the reference harness's generic anchor path so the recorded
    // PoC still reaches the known Mat_VarRead73 / H5Dread site unchanged.
    Mat_Rewind(matfd);
    {
        matvar_t *matvar = nullptr;
        int guard = 0;
        while ( (matvar = Mat_VarReadNextInfo(matfd)) != nullptr && guard < 64 ) {
            Mat_VarReadDataAll(matfd, matvar);
            Mat_VarGetSize(matvar);
            Mat_VarFree(matvar);
            guard++;
        }
    }

    Mat_Close(matfd);
    return 0;
}