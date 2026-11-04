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

#include <pcl/io/ply/ply_parser.h>

// H5: drive the fuzz bytes directly through pcl::io::ply::ply_parser::parse,
// a route no accepted harness takes (they all go through PLYReader::read).
// We install our own callbacks through the ply_parser's public member API so
// that the parser's element/property iteration and parse_scalar_property run
// on an input whose declared vertex count / property layout is fuzzer-owned.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Keep the reference harness's byte-to-API mapping exactly: write the raw
    // bytes to a temp file and hand the filename to the PLY parser.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_plyparser.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    try {
        pcl::io::ply::ply_parser parser;

        // Diagnostic callbacks (string-typed) — these member setters are the
        // stable public surface of ply_parser.
        parser.info_callback (
            [](std::size_t, const std::string&) {});
        parser.warning_callback (
            [](std::size_t, const std::string&) {});
        parser.error_callback (
            [](std::size_t, const std::string&) {});

        // Magic / format / comment / obj_info callbacks.
        parser.magic_callback ([]() {});
        parser.format_callback (
            [](pcl::io::ply::format_type, const std::string&) {});
        parser.comment_callback (
            [](const std::string&) {});
        parser.obj_info_callback (
            [](const std::string&) {});

        // Element definition callback: returns a pair of begin/end element
        // callbacks. We supply trivial ones so the parser walks every declared
        // element (e.g. "element vertex N") and its property list.
        parser.element_definition_callback (
            [](const std::string&, std::size_t)
                -> std::tuple<std::function<void()>, std::function<void()>> {
                return std::make_tuple(
                    std::function<void()>([]() {}),
                    std::function<void()>([]() {}));
            });

        // Scalar property definition callbacks: for every scalar type the
        // parser may encounter, hand back a no-op scalar callback. This makes
        // parse_scalar_property<T> actually invoke a callback, exercising the
        // full scalar-parse path (ascii and binary branches) for the H5 route
        // without re-using PLYReader's overflowing vertexScalarPropertyCallback.
        pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type scalar_cbs;

        pcl::io::ply::ply_parser::at<pcl::io::ply::int8>(scalar_cbs) =
            [](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::int8)> {
                return [](pcl::io::ply::int8) {};
            };
        pcl::io::ply::ply_parser::at<pcl::io::ply::int16>(scalar_cbs) =
            [](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::int16)> {
                return [](pcl::io::ply::int16) {};
            };
        pcl::io::ply::ply_parser::at<pcl::io::ply::int32>(scalar_cbs) =
            [](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::int32)> {
                return [](pcl::io::ply::int32) {};
            };
        pcl::io::ply::ply_parser::at<pcl::io::ply::uint8>(scalar_cbs) =
            [](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::uint8)> {
                return [](pcl::io::ply::uint8) {};
            };
        pcl::io::ply::ply_parser::at<pcl::io::ply::uint16>(scalar_cbs) =
            [](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::uint16)> {
                return [](pcl::io::ply::uint16) {};
            };
        pcl::io::ply::ply_parser::at<pcl::io::ply::uint32>(scalar_cbs) =
            [](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::uint32)> {
                return [](pcl::io::ply::uint32) {};
            };
        pcl::io::ply::ply_parser::at<pcl::io::ply::float32>(scalar_cbs) =
            [](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::float32)> {
                return [](pcl::io::ply::float32) {};
            };
        pcl::io::ply::ply_parser::at<pcl::io::ply::float64>(scalar_cbs) =
            [](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::float64)> {
                return [](pcl::io::ply::float64) {};
            };

        parser.scalar_property_definition_callbacks (scalar_cbs);

        // List property definition callbacks: handle any "property list ..."
        // declarations the fuzzer produces, so those paths are also walked.
        pcl::io::ply::ply_parser::list_property_definition_callbacks_type list_cbs;
        parser.list_property_definition_callbacks (list_cbs);

        // Primary H5 entry point: the low-level parser consuming the fuzz bytes.
        parser.parse (std::string(filename));
    } catch (...) {
        unlink(filename);
        return 0;
    }

    // Also exercise the high-level reader on the same bytes (anchor), so the
    // recorded PoC still reaches the originally-crashing site when relevant.
    try {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read (std::string(filename), cloud_blob);
    } catch (...) {
        // swallow
    }

    unlink(filename);
    return 0;
}