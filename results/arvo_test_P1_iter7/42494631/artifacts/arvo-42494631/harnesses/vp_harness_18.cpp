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
#include <pcl/console/print.h>

// H10: drive the malformed-header error-reporting path so that
// pcl::console::print(level, FILE*, format, ...) is exercised on
// file-derived error/warning messages. The route is PLYReader::readHeader
// on headers that fail to parse (bad format / unknown type lines, no
// end_header), with verbosity turned up so print() is not short-circuited.
//
// We deliberately shape the input so parsing fails/terminates in the HEADER
// stage and never reaches the per-vertex body / list-content callbacks
// (the unrelated container-overflow in vertexListPropertyContentCallback).

static void init_once()
{
    static bool done = false;
    if (!done)
    {
        // Make sure the error/warning reporting path in console::print is
        // actually taken (otherwise print() returns immediately).
        pcl::console::setVerbosityLevel(pcl::console::L_VERBOSE);
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    if (size < 1)
        return 0;

    // Cap input size to keep each execution fast and to discourage the
    // fuzzer from building out a large valid body section.
    if (size > 4096)
        size = 4096;

    // Build a header-focused PLY container in the harness. We emit the
    // fixed magic that makes the library enter the PLY header parser, then
    // splice the fuzz bytes into the header fields (format line / property
    // and element lines) that drive the error-reporting path. We do NOT
    // append "end_header\n" followed by well-formed body data, so the parse
    // stays in / fails during the header stage rather than reaching the
    // list-content body callbacks.
    std::string ply;
    ply.reserve(size + 32);
    ply += "ply\n";

    // Carve a selector byte to vary which malformed-header dialect we feed.
    const uint8_t sel = data[0];
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    // Treat the remaining fuzz bytes as raw header-line content. The fuzzer
    // owns these entirely (printf metacharacters, bad format tokens, unknown
    // scalar types, truncated lines, etc.), which is exactly what we want to
    // push through the warning/error -> console::print path.
    std::string carved(reinterpret_cast<const char *>(body), body_len);

    switch (sel & 0x03)
    {
        case 0:
            // Corrupt / fuzzer-controlled format line -> "problem parsing
            // header" error path. Prefix "format " so the parser recognizes
            // the keyword then chokes on the (fuzzed) rest.
            ply += "format ";
            ply += carved;
            ply += "\n";
            break;
        case 1:
            // Declare a vertex element then a fuzzer-controlled property line
            // (unknown scalar type / unhandled property -> warning path that
            // formats a message from the file-derived property & element
            // names). No end_header -> no body parsing.
            ply += "format ascii 1.0\n";
            ply += "element vertex 0\n";
            ply += "property ";
            ply += carved;
            ply += "\n";
            break;
        case 2:
            // Fuzzer-controlled element line -> malformed element definition
            // reporting path.
            ply += "format ascii 1.0\n";
            ply += "element ";
            ply += carved;
            ply += "\n";
            break;
        default:
            // Raw fuzzer bytes directly after the magic: arbitrary garbage
            // header lines, truncated input, no end_header. Exercises the
            // generic "problem parsing header" / line-number error messages.
            ply += carved;
            ply += "\n";
            break;
    }

    // Write to a temp file (readHeader/read consume a filename).
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h10.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(ply.data(), 1, ply.size(), fp);
    fclose(fp);

    // New route into the region: call the public readHeader entry point
    // directly (not the generic read() the reference harness uses), so the
    // header-only / error-reporting path is driven without proceeding into
    // the body-content stage. readHeader() internally calls parse() ->
    // ply_parser warning/error callbacks -> PCL_WARN/PCL_ERROR ->
    // console::print.
    {
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        pcl::PLYReader reader;
        reader.readHeader(filename, cloud, origin, orientation,
                          ply_version, data_type, data_idx, 0);
    }

    unlink(filename);
    return 0;
}