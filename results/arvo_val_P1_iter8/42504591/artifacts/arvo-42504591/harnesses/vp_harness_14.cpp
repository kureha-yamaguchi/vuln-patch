#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <functional>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/ply/ply_parser.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping: write the raw bytes
    // to a temp file and feed that filename to the parser (PLY APIs take a path).
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_ply_parser.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    // NEW ROUTE: drive the raw bytes through the low-level public
    // pcl::io::ply::ply_parser rather than through PLYReader. This reaches
    // parse_scalar_property<...> via ply_parser::parse(filename) without the
    // PLYReader cloud-sizing machinery. We install our own callbacks and run
    // a metamorphic oracle on the declared-vs-actual scalar count.
    try {
        pcl::io::ply::ply_parser parser;

        // State shared across callbacks for the oracle.
        // declared_count: last element's declared instance count
        // props_per_elem: number of scalar properties declared in current element
        // scalar_calls:  number of scalar property values actually fed
        static thread_local std::size_t declared_count;
        static thread_local std::size_t props_per_elem;
        static thread_local std::size_t scalar_calls;
        declared_count = 0;
        props_per_elem = 0;
        scalar_calls = 0;

        // Swallow parse errors so a malformed header doesn't abort the harness.
        parser.error_callback(
            [](std::size_t, const std::string&) {});
        parser.warning_callback(
            [](std::size_t, const std::string&) {});

        // Element definition: record declared count & reset per-element prop count.
        parser.element_definition_callback(
            [&](const std::string& /*element_name*/, std::size_t count)
                -> std::tuple<std::function<void()>, std::function<void()> >
            {
                declared_count = count;
                props_per_elem = 0;
                scalar_calls = 0;

                auto begin = [&]() {};
                auto end = [&]() {
                    // After finishing an element, verify we did not emit more
                    // scalar values than the header's declared count permits.
                    if (props_per_elem > 0 && declared_count != static_cast<std::size_t>(-1)) {
                        std::size_t max_allowed = declared_count * props_per_elem;
                        if (scalar_calls > max_allowed) {
                            fprintf(stderr,
                                "[oracle:ply_count_mismatch] scalar values=%zu "
                                "exceed declared_count*props=%zu*%zu=%zu\n",
                                scalar_calls, declared_count, props_per_elem,
                                max_allowed);
                            std::abort();
                        }
                    }
                };
                return std::make_tuple(begin, end);
            });

        // Scalar property definition: count the property and install a callback
        // that increments the number of scalar values seen.
        pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type
            scalar_cbs;

        pcl::io::ply::at<float>(scalar_cbs) =
            [&](const std::string&, const std::string&)
                -> std::function<void(float)>
            {
                props_per_elem++;
                return [&](float) { scalar_calls++; };
            };
        pcl::io::ply::at<double>(scalar_cbs) =
            [&](const std::string&, const std::string&)
                -> std::function<void(double)>
            {
                props_per_elem++;
                return [&](double) { scalar_calls++; };
            };
        pcl::io::ply::at<pcl::io::ply::int8>(scalar_cbs) =
            [&](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::int8)>
            {
                props_per_elem++;
                return [&](pcl::io::ply::int8) { scalar_calls++; };
            };
        pcl::io::ply::at<pcl::io::ply::uint8>(scalar_cbs) =
            [&](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::uint8)>
            {
                props_per_elem++;
                return [&](pcl::io::ply::uint8) { scalar_calls++; };
            };
        pcl::io::ply::at<pcl::io::ply::int16>(scalar_cbs) =
            [&](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::int16)>
            {
                props_per_elem++;
                return [&](pcl::io::ply::int16) { scalar_calls++; };
            };
        pcl::io::ply::at<pcl::io::ply::uint16>(scalar_cbs) =
            [&](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::uint16)>
            {
                props_per_elem++;
                return [&](pcl::io::ply::uint16) { scalar_calls++; };
            };
        pcl::io::ply::at<pcl::io::ply::int32>(scalar_cbs) =
            [&](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::int32)>
            {
                props_per_elem++;
                return [&](pcl::io::ply::int32) { scalar_calls++; };
            };
        pcl::io::ply::at<pcl::io::ply::uint32>(scalar_cbs) =
            [&](const std::string&, const std::string&)
                -> std::function<void(pcl::io::ply::uint32)>
            {
                props_per_elem++;
                return [&](pcl::io::ply::uint32) { scalar_calls++; };
            };

        parser.scalar_property_definition_callbacks(scalar_cbs);

        // Drive the parse over the raw PoC bytes.
        parser.parse(std::string(filename));
    } catch (...) {
        unlink(filename);
        return 0;
    }

    // Second route: also run the raw bytes through the high-level PLYReader
    // so mutations that need the full cloud-sizing path still exercise the
    // original region, but via a reader we construct independently.
    try {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(std::string(filename), cloud_blob);
    } catch (...) {
        unlink(filename);
        return 0;
    }

    unlink(filename);
    return 0;
}