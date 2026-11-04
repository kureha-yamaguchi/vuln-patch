#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/ply/ply_parser.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <functional>
#include <unistd.h>

// H6: drive the PLY bytes through pcl::io::ply::ply_parser with scalar
// property callbacks installed the way the converter tools do, so the same
// parser->scalar_property_callback mechanism is exercised. We do NOT size any
// harness buffer from the untrusted header count; the callbacks simply consume
// the values, letting the library own all state. This opens the ply_parser +
// scalar_property_definition_callback route that the PLYReader::read harness
// does not take directly.

namespace {

// A trivial sink so the callbacks do real work (keep the value live) but never
// allocate from an untrusted count.
volatile double g_sink = 0.0;

template <typename ScalarType>
void scalar_consume (ScalarType v)
{
  g_sink += static_cast<double> (v);
}

template <typename ScalarType>
std::function<void (ScalarType)>
make_scalar_definition (const std::string& /*element*/, const std::string& /*prop*/)
{
  return std::function<void (ScalarType)> (&scalar_consume<ScalarType>);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Keep the reference harness's bytes-to-API mapping: the parser reads from
    // a file named by path. Write the raw fuzz bytes verbatim (the PoC is a
    // valid seed this way).
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_ply2ply.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    try {
        pcl::io::ply::ply_parser parser;

        // Silent diagnostic callbacks (no abort, no allocation).
        parser.info_callback (
            [](std::size_t, const std::string&) {});
        parser.warning_callback (
            [](std::size_t, const std::string&) {});
        parser.error_callback (
            [](std::size_t, const std::string&) {});

        // Element begin/end: no bookkeeping, no allocation keyed to counts.
        parser.element_definition_callback (
            [](const std::string&, std::size_t)
              -> std::tuple<std::function<void ()>, std::function<void ()> >
            {
                return std::make_tuple (
                    std::function<void ()> ([](){}),
                    std::function<void ()> ([](){}));
            });

        // Scalar property definition callbacks for the common PLY scalar types.
        // These install the real scalar_property_callback the parser invokes
        // per emitted value -- the same mechanism ply_to_ply_converter uses.
        pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type scalar_cbs;

        pcl::io::ply::ply_parser::at<pcl::io::ply::int8> (scalar_cbs) =
            make_scalar_definition<pcl::io::ply::int8>;
        pcl::io::ply::ply_parser::at<pcl::io::ply::int16> (scalar_cbs) =
            make_scalar_definition<pcl::io::ply::int16>;
        pcl::io::ply::ply_parser::at<pcl::io::ply::int32> (scalar_cbs) =
            make_scalar_definition<pcl::io::ply::int32>;
        pcl::io::ply::ply_parser::at<pcl::io::ply::uint8> (scalar_cbs) =
            make_scalar_definition<pcl::io::ply::uint8>;
        pcl::io::ply::ply_parser::at<pcl::io::ply::uint16> (scalar_cbs) =
            make_scalar_definition<pcl::io::ply::uint16>;
        pcl::io::ply::ply_parser::at<pcl::io::ply::uint32> (scalar_cbs) =
            make_scalar_definition<pcl::io::ply::uint32>;
        pcl::io::ply::ply_parser::at<pcl::io::ply::float32> (scalar_cbs) =
            make_scalar_definition<pcl::io::ply::float32>;
        pcl::io::ply::ply_parser::at<pcl::io::ply::float64> (scalar_cbs) =
            make_scalar_definition<pcl::io::ply::float64>;

        parser.scalar_property_definition_callbacks (scalar_cbs);

        // List property definition callbacks: provide harmless begin/element/end
        // so list properties in the fuzzed header don't short-circuit parsing.
        pcl::io::ply::ply_parser::list_property_definition_callbacks_type list_cbs;

        // float64 element with int32 size is the common PLY face layout; install
        // generic consumers for a few size/scalar combinations.
        pcl::io::ply::ply_parser::at<pcl::io::ply::uint8, pcl::io::ply::int32> (list_cbs) =
            [](const std::string&, const std::string&)
              -> std::tuple<std::function<void (pcl::io::ply::uint8)>,
                            std::function<void (pcl::io::ply::int32)>,
                            std::function<void ()> >
            {
                return std::make_tuple (
                    std::function<void (pcl::io::ply::uint8)> ([](pcl::io::ply::uint8){}),
                    std::function<void (pcl::io::ply::int32)> ([](pcl::io::ply::int32){}),
                    std::function<void ()> ([](){}));
            };
        pcl::io::ply::ply_parser::at<pcl::io::ply::uint32, pcl::io::ply::int32> (list_cbs) =
            [](const std::string&, const std::string&)
              -> std::tuple<std::function<void (pcl::io::ply::uint32)>,
                            std::function<void (pcl::io::ply::int32)>,
                            std::function<void ()> >
            {
                return std::make_tuple (
                    std::function<void (pcl::io::ply::uint32)> ([](pcl::io::ply::uint32){}),
                    std::function<void (pcl::io::ply::int32)> ([](pcl::io::ply::int32){}),
                    std::function<void ()> ([](){}));
            };
        pcl::io::ply::ply_parser::at<pcl::io::ply::uint8, pcl::io::ply::float32> (list_cbs) =
            [](const std::string&, const std::string&)
              -> std::tuple<std::function<void (pcl::io::ply::uint8)>,
                            std::function<void (pcl::io::ply::float32)>,
                            std::function<void ()> >
            {
                return std::make_tuple (
                    std::function<void (pcl::io::ply::uint8)> ([](pcl::io::ply::uint8){}),
                    std::function<void (pcl::io::ply::float32)> ([](pcl::io::ply::float32){}),
                    std::function<void ()> ([](){}));
            };

        parser.list_property_definition_callbacks (list_cbs);

        // Drive the fuzzed PLY bytes through the parser -- this is the route-in
        // function ply_parser::parse, which iterates elements/properties and
        // invokes parse_scalar_property -> scalar_property_callback.
        parser.parse (std::string (filename));
    } catch (...) {
        unlink(filename);
        return 0;
    }

    unlink(filename);
    return 0;
}