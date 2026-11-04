#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H4: PLYReader::objInfoCallback (num_cols / num_rows) interacting with
// 'element vertex N' so that num_cols*num_rows != N, overwriting
// cloud_->width/height after the vertex element sizing.
//
// Route-in: pcl::PLYReader::read -> readHeader -> parse -> ply_parser::parse
//           -> parse_scalar_property<float> -> vertexScalarPropertyCallback<float>
//
// Byte-to-API mapping is preserved from the reference harness: the raw
// (data,size) bytes are written to a temp file and handed to reader.read().
// If the fuzz input already begins with "ply" (as the recorded PoC does),
// we pass it through verbatim so the anchored crash still reproduces.
// Otherwise we synthesise the obj_info variant container from the fuzz bytes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_plyobjinfo.%d", (int)getpid());

    // Decide the dialect: if the raw input already looks like a PLY header,
    // feed it through unchanged (keeps the recorded PoC's mapping intact so
    // the known crash still reproduces on the vulnerable build). Otherwise
    // build the obj_info variant and splice fuzz bytes into the fields.
    bool raw_is_ply = (size >= 3 && data[0] == 'p' && data[1] == 'l' && data[2] == 'y');

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;

    if (raw_is_ply) {
        // Verbatim passthrough: same bytes-to-API mapping as reference harness.
        if (size)
            fwrite(data, 1, size, fp);
    } else {
        // Carve controlling fields from the fuzz bytes. Give libFuzzer the
        // whole range for N / num_cols / num_rows -- do NOT clamp to safe.
        unsigned int vtx_n   = 1;
        unsigned int ncols   = 1;
        unsigned int nrows   = 1;
        const uint8_t *body  = data;
        size_t body_len      = size;

        if (size >= 6) {
            vtx_n = ((unsigned int)data[0]) | ((unsigned int)data[1] << 8);
            ncols = data[2];
            nrows = data[3];
            // byte 4,5 add high bits to vtx_n so the fuzzer can push it far
            vtx_n |= ((unsigned int)data[4] << 16);
            // keep vtx_n within a bounded-but-still-dangerous range; the
            // overflow comes from the width/height vs element-count mismatch,
            // not from an astronomically large allocation.
            vtx_n %= 100000u;
            body     = data + 6;
            body_len = size - 6;
        }

        // Header: 'element vertex N' sizes the buffer; the later obj_info
        // num_cols/num_rows overwrite cloud_->width/height so that
        // row_step = point_step * width can disagree with the allocation.
        char header[512];
        int hlen = snprintf(header, sizeof(header),
                            "ply\n"
                            "format ascii 1.0\n"
                            "obj_info num_cols %u\n"
                            "obj_info num_rows %u\n"
                            "element vertex %u\n"
                            "property float x\n"
                            "property float y\n"
                            "property float z\n"
                            "end_header\n",
                            ncols, nrows, vtx_n);
        if (hlen > 0)
            fwrite(header, 1, (size_t)hlen, fp);

        // Body: the fuzzer owns the vertex values. Feed the remaining bytes
        // straight through so ascii lexical parsing consumes them as the
        // per-vertex float stream that drives vertexScalarPropertyCallback.
        if (body_len)
            fwrite(body, 1, body_len, fp);

        // Make sure there is at least some whitespace-terminated numeric
        // content so the ascii scalar parser actually fires callbacks.
        static const char tail[] = "\n0 0 0\n1 1 1\n2 2 2\n3 3 3\n";
        fwrite(tail, 1, sizeof(tail) - 1, fp);
    }
    fclose(fp);

    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}