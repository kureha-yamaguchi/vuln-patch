#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/console/print.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <Eigen/Core>
#include <Eigen/Geometry>

// H10: drive the malformed-header error path so that
// pcl::console::print(level, FILE*, format, ...) and the parser
// warning/error callbacks (which build messages from file-derived
// element/property names) are reached. Enable verbosity so print() is
// not short-circuited by isVerbosityLevelEnabled(), then feed headers
// whose format/property lines carry printf metacharacters.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One-time init: crank verbosity up so console::print paths actually run
    // (otherwise print() returns immediately and the error/warning routes are
    // never materialised). This is the whole point of exercising H10.
    static bool inited = false;
    if (!inited) {
        pcl::console::setVerbosityLevel(pcl::console::L_VERBOSE);
        inited = true;
    }

    if (size < 1)
        return 0;

    // Build a PLY container in the harness that forces the parser into the
    // header-parsing branch, then splice the fuzz bytes into the parts of the
    // header that flow into warning/error messages (property/element/format
    // lines). The fuzzer owns the remainder; we do not clamp its bytes.
    //
    // We construct TWO flavours from the same fuzz payload:
    //   (A) a header that is structurally plausible ("ply\n...") but whose
    //       format / property fields are the raw fuzz bytes -> drives the
    //       "not handled" warning_callback and header error reporting;
    //   (B) the raw fuzz bytes verbatim -> keeps the recorded PoC valid as a
    //       seed (same bytes-to-API mapping as the reference harness).

    // --- Flavour A: synthesised malformed header around the fuzz bytes ---
    {
        // Carve a small control byte to vary where the fuzz payload lands.
        uint8_t mode = data[0];
        const uint8_t *payload = data + 1;
        size_t plen = size - 1;

        std::string hdr;
        hdr.reserve(plen + 128);
        hdr += "ply\n";

        // Splice fuzz bytes into the format line (file-derived string that the
        // "problem parsing header" error path and warning callbacks surface).
        switch (mode & 0x3) {
            case 0:
                hdr += "format ";
                hdr.append(reinterpret_cast<const char *>(payload), plen);
                hdr += " 1.0\n";
                break;
            case 1:
                // Valid format, fuzz bytes become a property type/name which
                // the uchar/unknown scalar branch reports via warning_callback.
                hdr += "format ascii 1.0\n";
                hdr += "element vertex 1\n";
                hdr += "property ";
                hdr.append(reinterpret_cast<const char *>(payload), plen);
                hdr += "\nend_header\n";
                break;
            case 2:
                // Fuzz bytes become an element name, again surfaced in messages.
                hdr += "format ascii 1.0\n";
                hdr += "element ";
                hdr.append(reinterpret_cast<const char *>(payload), plen);
                hdr += " 1\n";
                hdr += "property float x\n";
                hdr += "end_header\n";
                break;
            default:
                // Fuzz bytes become arbitrary header body: lets the fuzzer
                // discover unknown-type / malformed-line error routes.
                hdr += "format ascii 1.0\n";
                hdr.append(reinterpret_cast<const char *>(payload), plen);
                hdr += "\nend_header\n";
                break;
        }

        char filename[256];
        std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h10a.%d", (int)getpid());
        FILE *fp = std::fopen(filename, "wb");
        if (fp) {
            std::fwrite(hdr.data(), 1, hdr.size(), fp);
            std::fclose(fp);

            pcl::PCLPointCloud2 cloud;
            Eigen::Vector4f origin = Eigen::Vector4f::Zero();
            Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
            int ply_version = 0;
            int data_type = 0;
            unsigned int data_idx = 0;

            pcl::PLYReader reader;
            // readHeader is the error-reporting entry point (it calls PCL_ERROR
            // -> console::print on parse failure) and is not exercised by the
            // read()-only harnesses in this set.
            reader.readHeader(std::string(filename), cloud, origin, orientation,
                              ply_version, data_type, data_idx, 0);

            std::remove(filename);
        }
    }

    // --- Flavour B: verbatim fuzz bytes through read(), preserving the
    //     reference harness bytes-to-API mapping so the recorded PoC stays a
    //     valid seed and the anchored crash site remains reachable. ---
    {
        char filename[256];
        std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h10b.%d", (int)getpid());
        FILE *fp = std::fopen(filename, "wb");
        if (fp) {
            std::fwrite(data, 1, size, fp);
            std::fclose(fp);

            pcl::PCLPointCloud2 cloud_blob;
            pcl::PLYReader reader;
            reader.read(std::string(filename), cloud_blob);

            std::remove(filename);
        }
    }

    return 0;
}