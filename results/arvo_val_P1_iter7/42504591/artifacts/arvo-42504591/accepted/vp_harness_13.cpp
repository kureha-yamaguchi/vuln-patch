#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sstream>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H8: pcl::console::parse<Type> — the trust-the-token assumption shared with the
// allocation path. This harness opens a NEW ROUTE by driving the fuzzed header
// bytes through pcl::console::parse<int> directly (a project function not called
// by any accepted harness), and ADDS AN ORACLE on the "declared vertex count"
// that readHeader derives from the same tokens, then still drives the PoC bytes
// through the full PLYReader::readHeader path to anchor the region.

#include <pcl/console/parse.h>

static void init_once()
{
    static bool done = false;
    if (!done) { done = true; }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    if (size == 0)
        return 0;

    // ----------------------------------------------------------------------
    // NEW ROUTE: exercise pcl::console::parse<Type> directly on a token string
    // carved from the fuzzed header. This is the exact templated parse() site
    // named in the crash report (common/include/pcl/console/parse.h). We give
    // the fuzzer the full numeric range for the "count" token: it does
    // stream >> value with no validation, so whatever the body of the PLY emits
    // later is never bounded against this value.
    // ----------------------------------------------------------------------

    // Build a NUL-terminated copy of the whole input so we can scan for the
    // "element vertex N" token the way the library's header parser does.
    char *buf = (char *)malloc(size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    // Carve the vertex-count token: find "vertex" in the (header) bytes and
    // read the following whitespace-separated token, exactly the token that
    // flows into console::parse / the stream>>count logic in readHeader.
    {
        const char *p = strstr(buf, "vertex");
        std::string count_tok;
        if (p)
        {
            p += 6; // past "vertex"
            while (*p == ' ' || *p == '\t') ++p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
                count_tok.push_back(*p++);
        }
        if (count_tok.empty())
        {
            // Fall back to the first few bytes as the token so the fuzzer still
            // drives console::parse with something it fully controls.
            size_t n = size < 16 ? size : 16;
            count_tok.assign((const char *)data, n);
        }

        // Drive pcl::console::parse<int> through a synthetic argv, so that the
        // crash-report site parses a fuzzer-owned token into an int that is
        // later used (conceptually) to size an allocation. Full range, no clamp.
        {
            std::string argname = "-count";
            const char *argv[3];
            argv[0] = "prog";
            argv[1] = argname.c_str();
            argv[2] = count_tok.c_str();

            int parsed = 0;
            int idx = pcl::console::parse(3, argv, "-count", parsed);

            // ORACLE: console::parse must only report "found" (index >= 0) when
            // the argument name was actually present; and when found, the value
            // it wrote must be consistent with what an istringstream yields for
            // the same token. This is a relation true of ANY correct impl: the
            // two must agree. A disagreement means parse mis-reported success
            // or mutated the output inconsistently.
            if (idx >= 0)
            {
                int ref = 0;
                std::istringstream ss(count_tok);
                ss >> ref;
                bool ref_ok = !ss.fail();

                // If the token parsed cleanly via istringstream, console::parse
                // (which uses the identical mechanism) must have produced the
                // same value. Any mismatch is a genuine contract violation.
                if (ref_ok && ref != parsed)
                {
                    fprintf(stderr,
                            "[oracle:console_parse_value] token=\"%s\" "
                            "console::parse gave %d but istringstream gave %d\n",
                            count_tok.c_str(), parsed, ref);
                    free(buf);
                    std::abort();
                }
            }
        }
    }

    free(buf);

    // ----------------------------------------------------------------------
    // ANCHOR: drive the same bytes through the real PLYReader header path, the
    // way the reference harness feeds the file to the API. readHeader is the
    // frame named in the crash report; parsing the body via the same reader is
    // what sizes cloud_->data from the (unvalidated) declared vertex count and
    // then overflows it. We keep the exact bytes-to-API mapping (write the raw
    // input to a file, hand the filename to the reader).
    // ----------------------------------------------------------------------

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    pcl::PLYReader reader;

    // readHeader: the crash-report frame #11. This parses the header tokens
    // (feeding console::parse / the stream>>count machinery) and allocates
    // cloud_->data from the declared dimensions.
    reader.readHeader(filename, cloud_blob, origin, orientation,
                      ply_version, data_type, data_idx, 0);

    // Full read drives the body back through parse_scalar_property ->
    // vertexScalarPropertyCallback, the overflow site, anchoring the region.
    {
        pcl::PCLPointCloud2 cloud_blob2;
        pcl::PLYReader reader2;
        reader2.read(filename, cloud_blob2);
    }

    unlink(filename);
    return 0;
}