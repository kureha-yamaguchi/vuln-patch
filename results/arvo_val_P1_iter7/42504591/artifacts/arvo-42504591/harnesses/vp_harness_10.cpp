#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H6: drive the FULL read() path (readHeader + body re-walk) through the
// public pcl::PLYReader::read entry point. The root cause: the cloud buffer is
// sized from header-declared vertex count * point_step, but the body stream can
// yield more scalar values than that, overflowing cloud.data on write in
// vertexScalarPropertyCallback. read() re-walks the body after allocation, so
// it reaches the same unchecked callback via a distinct public entry point.
//
// We synthesize a PLY container whose header is well-formed enough to take the
// vertex/scalar-property branch, then splice fuzz-controlled bytes into the
// fields that matter (declared vertex count, and the body token stream). We let
// libFuzzer own those fields across the whole range rather than clamping them.
//
// We deliberately do NOT call fromPCLPointCloud2 / any downstream consumer:
// that stage produced an unrelated container-overflow in conversions.h which is
// out of this set's scope. We only inspect the PCLPointCloud2 directly.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Carve a declared vertex count from the first 4 bytes, mod a modest range
    // so the allocation stays small but the body can out-run it.
    unsigned int raw = (static_cast<unsigned int>(data[0])      ) |
                       (static_cast<unsigned int>(data[1]) <<  8) |
                       (static_cast<unsigned int>(data[2]) << 16) |
                       (static_cast<unsigned int>(data[3]) << 24);
    unsigned int declared = raw % 2048u; // keep allocation bounded, full low range

    // Remaining bytes become the body payload (whitespace-separated tokens for
    // the ascii path). We pass them through verbatim so mutations of the PoC's
    // body stream flow straight into parse_scalar_property / the callback.
    const uint8_t *body = data + 4;
    size_t body_len = size - 4;

    // Build an ascii PLY: header declares `declared` vertices with two float32
    // scalar properties (point_step = 8). The body supplies however many tokens
    // the fuzzer provides -- which may exceed declared*2, overflowing the buffer
    // along the read() re-walk path.
    std::string ply;
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    ply += std::to_string(declared);
    ply += "\n";
    ply += "property float32 x\n";
    ply += "property float32 y\n";
    ply += "end_header\n";

    // Append fuzz body. Translate raw bytes into token-ish content: keep digits,
    // signs, dots and whitespace as-is; map other bytes to spaces so the stream
    // stays parseable as a sequence of float tokens.
    ply.reserve(ply.size() + body_len + 1);
    for (size_t i = 0; i < body_len; ++i) {
        unsigned char c = body[i];
        if ((c >= '0' && c <= '9') || c == '.' || c == '-' || c == '+' ||
            c == 'e' || c == 'E' || c == ' ' || c == '\n' || c == '\t' ||
            c == '\r') {
            ply += static_cast<char>(c);
        } else {
            ply += ' ';
        }
    }
    ply += "\n";

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/ply_h6_%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(ply.data(), 1, ply.size(), fp);
    fclose(fp);

    // NEW ROUTE: full read() path via PLYReader::read (not readHeader-only).
    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    int ret = reader.read(filename, cloud);
    unlink(filename);

    // Oracle: the root-cause invariant that any correct implementation must
    // preserve -- the data buffer must be large enough to hold every point that
    // the reported dimensions claim. If read() succeeded but left a cloud whose
    // declared size exceeds its allocation, the unchecked write region produced
    // an inconsistent cloud without tripping ASan (a fix that merely suppressed
    // the overflow symptom but left dimensions lying would be caught here).
    if (ret == 0) {
        std::uint64_t need = static_cast<std::uint64_t>(cloud.point_step) *
                             static_cast<std::uint64_t>(cloud.width) *
                             static_cast<std::uint64_t>(cloud.height);
        if (need > cloud.data.size()) {
            fprintf(stderr,
                    "[oracle:ply-dim-vs-alloc] declared point_step*width*height=%llu "
                    "exceeds data.size()=%zu\n",
                    static_cast<unsigned long long>(need), cloud.data.size());
            std::abort();
        }
        // row_step must also be consistent with point_step*width.
        std::uint64_t rs = static_cast<std::uint64_t>(cloud.point_step) *
                           static_cast<std::uint64_t>(cloud.width);
        if (cloud.width != 0 && cloud.point_step != 0 &&
            static_cast<std::uint64_t>(cloud.row_step) != rs) {
            fprintf(stderr,
                    "[oracle:ply-rowstep] row_step=%u != point_step*width=%llu\n",
                    cloud.row_step, static_cast<unsigned long long>(rs));
            std::abort();
        }
    }

    // Intentionally stop here: do NOT run fromPCLPointCloud2 or any downstream
    // consumer (unrelated container-overflow lives there, out of scope).
    return 0;
}