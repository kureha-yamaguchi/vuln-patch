#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/console/print.h>

// H9: pcl::console::print format-string path via the PLY warning/error
// reporting machinery. The parser emits file-derived property/element names
// into warning_callback_ -> PCL_WARN -> pcl::console::print. By enabling
// L_VERBOSE / L_DEBUG verbosity we force those messages to actually be
// printed through vfprintf, exercising the formatter on file-controlled
// strings. We also drive the same bytes through a *different* public entry
// point -- PLYReader::readHeader -- which no accepted harness calls, before
// the full read() that reproduces the known amendProperty path.

static void init_once()
{
    static bool done = false;
    if (!done)
    {
        done = true;
        // Route all warning/error reporting messages through vfprintf.
        pcl::console::setVerbosityLevel (pcl::console::L_VERBOSE);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    if (size == 0)
        return 0;

    // Write the fuzz bytes verbatim to a temp file -- same bytes->API mapping
    // as the reference harness, so the recorded PoC remains a valid seed.
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h9.%d", (int)getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(data, 1, size, fp);
    std::fclose(fp);

    const std::string fname(filename);

    // NEW ROUTE: enter the parse/warning-report region through readHeader,
    // a public entry point that no accepted harness exercises. This drives
    // the file-derived property/element names through the warning_callback_
    // -> PCL_WARN -> pcl::console::print formatting path while verbosity is
    // enabled, before the known amendProperty-reaching read() path runs.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero ();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity ();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        // readHeader stops after the header, so unhandled-property warnings
        // are emitted and printed through the console formatter here.
        reader.readHeader (fname, cloud, origin, orientation,
                           ply_version, data_type, data_idx, 0);
    }

    // Also drive the same bytes through the full read() entry point so that on
    // the fixed build the fuzzer continues to explore deeper state after the
    // header-only route above.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        reader.read (fname, cloud_blob);
    }

    std::remove(filename);
    return 0;
}